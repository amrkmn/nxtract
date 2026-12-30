use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};

use crate::switch::bktr::{
    CompressedReader, CompressionTable, PatchedRomfsReader, RelocationTable, SubsectionTable,
};
use crate::switch::cnmt::Cnmt;
use crate::switch::crypto::{
    AesCtrReader, aes_ecb_decrypt_block, decrypt_xts_switch, sha256_bytes,
};
use crate::switch::io::{
    BoolErr, StrErr, SubReader, hex_lower, le_u16, le_u32, le_u64, read_exact_at, stream_len,
};
use crate::switch::keys::{KeyAreaKeyType, KeySet};
use crate::switch::pfs::Pfs0;
use crate::switch::romfs::RomFs;
use crate::switch::ticket::TitleKeyStore;

pub const NCA_HEADER_SIZE: usize = 0xC00;
const NCA_SECTOR_SIZE: usize = 0x200;
const MAX_HASH_TABLE_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NcaMagic {
    Nca3,
    Nca2,
    Dnca,
}

impl NcaMagic {
    pub fn label(self) -> &'static str {
        ["NCA3", "NCA2", "DNCA"][self as usize]
    }
}

macro_rules! u8_enum {
    ($name:ident { $($val:literal => $variant:ident),* $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name { $($variant,)* Unknown(u8) }
        impl $name {
            fn from_u8(value: u8) -> Self { match value { $($val => Self::$variant,)* _ => Self::Unknown(value) } }
        }
    };
}

u8_enum!(DistributionType { 0 => Download, 1 => GameCard });
u8_enum!(NcaContentType { 0 => Program, 1 => Meta, 2 => Control, 3 => Manual, 4 => Data, 5 => PublicData });
u8_enum!(FsType { 0 => RomFs, 1 => PartitionFs });
u8_enum!(HashType { 0 => Auto, 1 => None, 2 => HierarchicalSha256, 3 => HierarchicalIntegrity });
u8_enum!(EncryptionType { 0 => Auto, 1 => None, 2 => AesXts, 3 => AesCtr, 4 => AesCtrEx });

impl NcaContentType {
    pub fn label(self) -> &'static str {
        match self {
            Self::Program => "Program",
            Self::Meta => "Meta",
            Self::Control => "Control",
            Self::Manual => "Manual",
            Self::Data => "Data",
            Self::PublicData => "PublicData",
            Self::Unknown(_) => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionEntry {
    pub media_start_offset: u32,
    pub media_end_offset: u32,
    pub enabled: u8,
}

impl SectionEntry {
    pub fn is_present(self) -> bool {
        self.media_end_offset > self.media_start_offset
    }
    pub fn byte_offset(self) -> u64 {
        u64::from(self.media_start_offset) * 0x200
    }
    pub fn byte_end(self) -> u64 {
        u64::from(self.media_end_offset) * 0x200
    }
    pub fn byte_len(self) -> u64 {
        self.byte_end().saturating_sub(self.byte_offset())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HierarchicalSha256Info {
    pub master_hash: [u8; 32],
    pub block_size: u32,
    pub layer_count: u32,
    pub hash_table_offset: u64,
    pub hash_table_size: u64,
    pub pfs0_offset: u64,
    pub pfs0_size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IvfcLevel {
    pub logical_offset: u64,
    pub hash_data_size: u64,
    pub block_size_log2: u32,
}

impl IvfcLevel {
    pub fn block_size(self) -> Result<u64, String> {
        (1..=30)
            .contains(&self.block_size_log2)
            .or_err("Invalid IVFC block_size_log2")?;
        Ok(1u64 << self.block_size_log2)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IvfcInfo {
    pub version: u32,
    pub master_hash_size: u32,
    pub max_layers: u32,
    pub levels: Vec<IvfcLevel>,
    pub master_hash: [u8; 32],
}

impl IvfcInfo {
    pub fn data_level(&self) -> Option<&IvfcLevel> {
        self.levels.last()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BktrPatchInfo {
    pub relocation_offset: u64,
    pub relocation_size: u64,
    pub relocation_magic: [u8; 4],
    pub subsection_offset: u64,
    pub subsection_size: u64,
    pub subsection_magic: [u8; 4],
}

impl BktrPatchInfo {
    pub fn is_valid(&self) -> bool {
        &self.relocation_magic == b"BKTR" && &self.subsection_magic == b"BKTR"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparseInfo {
    pub bucket_offset: u64,
    pub bucket_size: u64,
    pub magic: [u8; 4],
    pub physical_offset: u64,
    pub generation: u16,
}

impl SparseInfo {
    pub fn is_valid(&self) -> bool {
        &self.magic == b"BKTR" && self.generation != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionInfo {
    pub bucket_offset: u64,
    pub bucket_size: u64,
    pub magic: [u8; 4],
    pub version: u32,
    pub entry_count: u32,
}

impl CompressionInfo {
    pub fn is_valid(&self) -> bool {
        &self.magic == b"BKTR" && self.bucket_size > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsHeader {
    pub version: u16,
    pub fs_type: FsType,
    pub hash_type: HashType,
    pub encryption_type: EncryptionType,
    pub sha256_info: Option<HierarchicalSha256Info>,
    pub ivfc_info: Option<IvfcInfo>,
    pub bktr_info: Option<BktrPatchInfo>,
    pub sparse_info: Option<SparseInfo>,
    pub compression_info: Option<CompressionInfo>,
    pub section_ctr: [u8; 8],
}

impl FsHeader {
    fn parse(raw: &[u8; 0x200]) -> Result<Self, String> {
        let fs_type = FsType::from_u8(raw[2]);
        let hash_type = HashType::from_u8(raw[3]);
        let encryption_type = EncryptionType::from_u8(raw[4]);
        let hash_data = &raw[8..0x100];

        let sha256_info = (hash_type == HashType::HierarchicalSha256)
            .then(|| -> Result<_, String> {
                let layer_count = le_u32(hash_data, 0x24);
                (layer_count == 2).or_err("Unsupported HierarchicalSha256 layer_count")?;
                Ok(HierarchicalSha256Info {
                    master_hash: hash_data[..0x20].try_into().unwrap(),
                    block_size: le_u32(hash_data, 0x20),
                    layer_count,
                    hash_table_offset: le_u64(hash_data, 0x28),
                    hash_table_size: le_u64(hash_data, 0x30),
                    pfs0_offset: le_u64(hash_data, 0x38),
                    pfs0_size: le_u64(hash_data, 0x40),
                })
            })
            .transpose()?;

        let ivfc_info = (hash_type == HashType::HierarchicalIntegrity)
            .then(|| -> Result<_, String> {
                (&hash_data[..4] == b"IVFC").or_err("Invalid IVFC magic")?;
                let max_layers = le_u32(hash_data, 0x0C);
                (2..=7)
                    .contains(&max_layers)
                    .or_err("Unsupported IVFC max_layers")?;
                let levels = (0..(max_layers - 1) as usize)
                    .map(|idx| {
                        let offset = 0x10 + idx * 24;
                        IvfcLevel {
                            logical_offset: le_u64(hash_data, offset),
                            hash_data_size: le_u64(hash_data, offset + 8),
                            block_size_log2: le_u32(hash_data, offset + 16),
                        }
                    })
                    .collect();
                Ok(IvfcInfo {
                    version: le_u32(hash_data, 4),
                    master_hash_size: le_u32(hash_data, 8),
                    max_layers,
                    levels,
                    master_hash: hash_data[0xC0..0xE0].try_into().unwrap(),
                })
            })
            .transpose()?;

        let patch_raw = &raw[0x100..0x140];
        let reloc_magic: [u8; 4] = patch_raw[0x10..0x14].try_into().unwrap();
        let subsec_magic: [u8; 4] = patch_raw[0x30..0x34].try_into().unwrap();
        let bktr_info = (encryption_type == EncryptionType::AesCtrEx
            || (encryption_type == EncryptionType::None
                && fs_type == FsType::RomFs
                && &reloc_magic == b"BKTR"))
            .then(|| BktrPatchInfo {
                relocation_offset: le_u64(patch_raw, 0),
                relocation_size: le_u64(patch_raw, 8),
                relocation_magic: reloc_magic,
                subsection_offset: le_u64(patch_raw, 0x20),
                subsection_size: le_u64(patch_raw, 0x28),
                subsection_magic: subsec_magic,
            });

        let sparse_raw = &raw[0x148..0x178];
        let sparse_magic: [u8; 4] = sparse_raw[0x10..0x14].try_into().unwrap();
        let sparse_gen = le_u16(sparse_raw, 0x28);
        let sparse_info = (&sparse_magic == b"BKTR" && sparse_gen != 0).then(|| SparseInfo {
            bucket_offset: le_u64(sparse_raw, 0),
            bucket_size: le_u64(sparse_raw, 8),
            magic: sparse_magic,
            physical_offset: le_u64(sparse_raw, 0x20),
            generation: sparse_gen,
        });

        let comp_raw = &raw[0x178..0x1A8];
        let comp_magic: [u8; 4] = comp_raw[0x10..0x14].try_into().unwrap();
        let comp_size = le_u64(comp_raw, 8);
        let compression_info = (&comp_magic == b"BKTR" && comp_size > 0).then(|| CompressionInfo {
            bucket_offset: le_u64(comp_raw, 0),
            bucket_size: comp_size,
            magic: comp_magic,
            version: le_u32(comp_raw, 0x14),
            entry_count: le_u32(comp_raw, 0x18),
        });

        Ok(Self {
            version: le_u16(raw, 0),
            fs_type,
            hash_type,
            encryption_type,
            sha256_info,
            ivfc_info,
            bktr_info,
            sparse_info,
            compression_info,
            section_ctr: le_u64(raw, 0x140).to_be_bytes(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NcaHeader {
    pub magic: NcaMagic,
    pub distribution_type: DistributionType,
    pub content_type: NcaContentType,
    pub key_gen_old: u8,
    pub key_gen_new: u8,
    pub kaek_type: KeyAreaKeyType,
    pub content_size: u64,
    pub program_id: u64,
    pub content_index: u32,
    pub sdk_addon_version: u32,
    pub rights_id: [u8; 16],
    pub section_entries: [SectionEntry; 4],
    pub fs_headers: [Option<FsHeader>; 4],
}

impl NcaHeader {
    pub fn effective_key_generation(&self) -> u8 {
        self.key_gen_old.max(self.key_gen_new)
    }
    pub fn key_index(&self) -> u8 {
        self.effective_key_generation().saturating_sub(1)
    }
    pub fn has_rights_id(&self) -> bool {
        self.rights_id != [0; 16]
    }
    pub fn rights_id_hex(&self) -> String {
        hex_lower(&self.rights_id)
    }
}

macro_rules! fwd_io {
    ($name:ident { $($variant:ident($inner:ty)),* }) => {
        pub enum $name<R> { $($variant($inner),)* }
        impl<R: Read + Seek> Read for $name<R> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self { $(Self::$variant(reader) => reader.read(buf),)* }
            }
        }
        impl<R: Read + Seek> Seek for $name<R> {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                match self { $(Self::$variant(reader) => reader.seek(pos),)* }
            }
        }
    };
}
fwd_io!(NcaSectionReader { Plain(SubReader<R>), Ctr(AesCtrReader<SubReader<R>>) });
fwd_io!(NcaDataReader { Linear(SubReader<R>), Compressed(CompressedReader<SubReader<R>>) });

pub struct PlainPatchedRomfsReader<B: Read + Seek, P: Read + Seek> {
    base: B,
    patch: P,
    relocation: RelocationTable,
    pos: u64,
}

impl<B: Read + Seek, P: Read + Seek> PlainPatchedRomfsReader<B, P> {
    pub fn new(base: B, patch: P, relocation: RelocationTable) -> Self {
        Self {
            base,
            patch,
            relocation,
            pos: 0,
        }
    }
}

impl<B: Read + Seek, P: Read + Seek> Read for PlainPatchedRomfsReader<B, P> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.relocation.total_size {
            return Ok(0);
        }
        let entry = self
            .relocation
            .find(self.pos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "BKTR entry missing"))?;
        let to_read = buf.len().min((entry.virt_end - self.pos) as usize);
        let phys_offset = entry
            .phys_offset
            .checked_add(self.pos - entry.virt_start)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "BKTR overflow"))?;
        let read_len = if entry.is_patch {
            self.patch.seek(SeekFrom::Start(phys_offset))?;
            self.patch.read(&mut buf[..to_read])?
        } else {
            self.base.seek(SeekFrom::Start(phys_offset))?;
            self.base.read(&mut buf[..to_read])?
        };
        self.pos += read_len as u64;
        Ok(read_len)
    }
}

impl<B: Read + Seek, P: Read + Seek> Seek for PlainPatchedRomfsReader<B, P> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = match style {
            SeekFrom::Start(offset) => offset as i128,
            SeekFrom::Current(delta) => self.pos as i128 + delta as i128,
            SeekFrom::End(delta) => self.relocation.total_size as i128 + delta as i128,
        };
        if next < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

pub struct Nca<R> {
    reader: R,
    stream_len: u64,
    header: NcaHeader,
    ctr_key: [u8; 16],
    xts_key: Option<[u8; 32]>,
}

impl<R> fmt::Debug for Nca<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Nca")
            .field("stream_len", &self.stream_len)
            .field("header", &self.header)
            .field("ctr_key", &"<redacted>")
            .field("has_xts_key", &self.xts_key.is_some())
            .finish()
    }
}

fn parse_nca_header(
    raw: &[u8; NCA_HEADER_SIZE],
    total_len: u64,
    magic: NcaMagic,
    require_plain: bool,
) -> Result<NcaHeader, String> {
    let section_entries: [SectionEntry; 4] = std::array::from_fn(|idx| {
        let offset = 0x240 + idx * 0x10;
        SectionEntry {
            media_start_offset: le_u32(raw, offset),
            media_end_offset: le_u32(raw, offset + 4),
            enabled: raw[offset + 8],
        }
    });
    let mut fs_headers: [Option<FsHeader>; 4] = [None, None, None, None];
    for idx in 0..4 {
        let section = section_entries[idx];
        if !section.is_present() {
            continue;
        }
        (section.byte_end() <= total_len)
            .or_err(&format!("NCA section {idx} exceeds stream length"))?;
        let fs_raw: &[u8; 0x200] = raw[0x400 + idx * 0x200..0x600 + idx * 0x200]
            .try_into()
            .unwrap();
        (sha256_bytes(fs_raw).as_slice() == &raw[0x280 + idx * 32..0x2A0 + idx * 32])
            .or_err(&format!("NCA section {idx} FsHeader SHA-256 mismatch"))?;
        let fs_header = FsHeader::parse(fs_raw)?;
        (!require_plain || fs_header.encryption_type == EncryptionType::None)
            .or_err("DNCA section declares encryption")?;
        fs_headers[idx] = Some(fs_header);
    }
    Ok(NcaHeader {
        magic,
        distribution_type: DistributionType::from_u8(raw[0x204]),
        content_type: NcaContentType::from_u8(raw[0x205]),
        key_gen_old: raw[0x206],
        key_gen_new: raw[0x220],
        kaek_type: KeyAreaKeyType::from_u8(raw[0x207])?,
        content_size: le_u64(raw, 0x208),
        program_id: le_u64(raw, 0x210),
        content_index: le_u32(raw, 0x218),
        sdk_addon_version: le_u32(raw, 0x21C),
        rights_id: raw[0x230..0x240].try_into().unwrap(),
        section_entries,
        fs_headers,
    })
}

fn wrap_section<R: Read + Seek>(
    reader: R,
    section: SectionEntry,
    fs_header: &FsHeader,
    key: [u8; 16],
) -> Result<NcaSectionReader<R>, String> {
    let sub = SubReader::new(reader, section.byte_offset(), section.byte_len())
        .ctx("open NCA section")?;
    match fs_header.encryption_type {
        EncryptionType::None => Ok(NcaSectionReader::Plain(sub)),
        EncryptionType::AesCtr => Ok(NcaSectionReader::Ctr(
            AesCtrReader::new(sub, key, fs_header.section_ctr, section.byte_offset())
                .ctx("AES-CTR")?,
        )),
        EncryptionType::AesCtrEx => {
            Err("NCA section uses BKTR (AES-CTR-EX) and requires a base NCA".into())
        }
        other => Err(format!("Unsupported NCA encryption: {other:?}")),
    }
}

fn data_bounds(section: SectionEntry, fs_header: &FsHeader) -> Result<(u64, u64), String> {
    let (offset, size) = match fs_header.hash_type {
        HashType::HierarchicalSha256 => {
            let info = fs_header
                .sha256_info
                .as_ref()
                .ctx("missing HierarchicalSha256")?;
            (info.pfs0_offset, info.pfs0_size)
        }
        HashType::HierarchicalIntegrity => {
            let level = fs_header
                .ivfc_info
                .as_ref()
                .and_then(IvfcInfo::data_level)
                .ctx("missing IVFC data level")?;
            (level.logical_offset, level.hash_data_size)
        }
        HashType::None | HashType::Auto => (0, section.byte_len()),
        other => return Err(format!("Unsupported NCA hash type: {other:?}")),
    };
    offset
        .checked_add(size)
        .is_some_and(|end| end <= section.byte_len())
        .or_err("NCA data region exceeds section")?;
    Ok((offset, size))
}

fn read_compression_table_from<R: Read + Seek>(
    reader: &mut R,
    info: Option<CompressionInfo>,
) -> Result<Option<CompressionTable>, String> {
    let Some(info) = info.filter(CompressionInfo::is_valid) else {
        return Ok(None);
    };
    (info.bucket_size <= MAX_HASH_TABLE_SIZE).or_err("NCA compression table too large")?;
    let mut buf = vec![0u8; info.bucket_size as usize];
    read_exact_at(reader, info.bucket_offset, &mut buf).ctx("read compression table")?;
    CompressionTable::parse(&buf).map(Some)
}

fn wrap_data<R: Read + Seek>(
    sub: SubReader<R>,
    comp_table: Option<CompressionTable>,
) -> NcaDataReader<R> {
    match comp_table {
        Some(table) => NcaDataReader::Compressed(CompressedReader::new(sub, table)),
        None => NcaDataReader::Linear(sub),
    }
}

fn open_romfs_sub<R: Read + Seek>(
    mut sub: SubReader<R>,
    comp_info: Option<CompressionInfo>,
) -> Result<RomFs<NcaDataReader<R>>, String> {
    let comp_table = read_compression_table_from(&mut sub, comp_info)?;
    RomFs::open(wrap_data(sub, comp_table))
}

impl<R: Read + Seek> Nca<R> {
    pub fn open_decrypted(mut reader: R) -> Result<Self, String> {
        let total_len = stream_len(&mut reader).ctx("NCA len")?;
        (total_len >= NCA_HEADER_SIZE as u64).or_err("NCA too small")?;
        let mut raw = [0u8; NCA_HEADER_SIZE];
        read_exact_at(&mut reader, 0, &mut raw).ctx("read DNCA header")?;
        (&raw[0x200..0x204] == b"DNCA").or_err("Expected DNCA magic")?;
        let header = parse_nca_header(&raw, total_len, NcaMagic::Dnca, true)?;
        Ok(Self {
            reader,
            stream_len: total_len,
            header,
            ctr_key: [0; 16],
            xts_key: None,
        })
    }

    pub fn open(mut reader: R, keys: &KeySet, title_keys: &TitleKeyStore) -> Result<Self, String> {
        let total_len = stream_len(&mut reader).ctx("NCA len")?;
        (total_len >= NCA_HEADER_SIZE as u64).or_err("NCA too small")?;
        let header_key = keys.header_key.ctx("Missing header_key in prod.keys")?;
        let mut raw = [0u8; NCA_HEADER_SIZE];
        read_exact_at(&mut reader, 0, &mut raw).ctx("read NCA header")?;
        decrypt_xts_switch(&header_key, 0, NCA_SECTOR_SIZE, &mut raw[..0x400])?;
        let magic = match &raw[0x200..0x204] {
            b"NCA3" => {
                decrypt_xts_switch(&header_key, 2, NCA_SECTOR_SIZE, &mut raw[0x400..0xC00])?;
                NcaMagic::Nca3
            }
            b"NCA2" => {
                for idx in 0..4 {
                    decrypt_xts_switch(
                        &header_key,
                        0,
                        NCA_SECTOR_SIZE,
                        &mut raw[0x400 + idx * 0x200..0x600 + idx * 0x200],
                    )?;
                }
                NcaMagic::Nca2
            }
            _ => {
                return Err("Invalid NCA magic after header decryption — verify header_key".into());
            }
        };
        let header = parse_nca_header(&raw, total_len, magic, false)?;
        let key_index = header.key_index();
        let (ctr_key, xts_key) = if header.has_rights_id() {
            let title_key = title_keys
                .get(&header.rights_id)
                .or_else(|| keys.title_keys.get(&header.rights_id))
                .copied()
                .ok_or_else(|| {
                    format!(
                        "Missing title key for {} (Key Generation {})",
                        header.rights_id_hex(),
                        u32::from(key_index) + 1
                    )
                })?;
            (title_key, None)
        } else {
            let kaek = keys
                .key_area_key(header.kaek_type, key_index)
                .ok_or_else(|| {
                    format!(
                        "Missing {} (Key Generation {}) in prod.keys",
                        header.kaek_type.key_name(key_index),
                        u32::from(key_index) + 1
                    )
                })?;
            let mut slots: [[u8; 16]; 4] = std::array::from_fn(|idx| {
                raw[0x300 + idx * 16..0x310 + idx * 16].try_into().unwrap()
            });
            for slot in &mut slots {
                aes_ecb_decrypt_block(kaek, slot);
            }
            let mut xts = [0u8; 32];
            xts[..16].copy_from_slice(&slots[0]);
            xts[16..].copy_from_slice(&slots[1]);
            (slots[2], Some(xts))
        };
        Ok(Self {
            reader,
            stream_len: total_len,
            header,
            ctr_key,
            xts_key,
        })
    }

    pub fn header(&self) -> &NcaHeader {
        &self.header
    }
    pub fn ctr_key(&self) -> [u8; 16] {
        self.ctr_key
    }
    pub fn xts_key(&self) -> Option<[u8; 32]> {
        self.xts_key
    }
    pub fn into_inner(self) -> R {
        self.reader
    }

    fn section_and_header(&self, idx: usize) -> Result<(SectionEntry, FsHeader), String> {
        let section = self
            .header
            .section_entries
            .get(idx)
            .copied()
            .filter(|sec| sec.is_present())
            .ctx("NCA section not present")?;
        let fs_header = self
            .header
            .fs_headers
            .get(idx)
            .and_then(Option::as_ref)
            .cloned()
            .ctx("NCA section missing FsHeader")?;
        Ok((section, fs_header))
    }

    pub fn has_bktr_patch(&self, idx: usize) -> bool {
        self.header
            .fs_headers
            .get(idx)
            .and_then(Option::as_ref)
            .and_then(|hdr| hdr.bktr_info)
            .is_some_and(|bktr| &bktr.relocation_magic == b"BKTR" && bktr.relocation_size > 0)
    }

    pub fn open_section_encrypted(&mut self, idx: usize) -> Result<SubReader<&mut R>, String> {
        let (section, _) = self.section_and_header(idx)?;
        SubReader::new(&mut self.reader, section.byte_offset(), section.byte_len())
            .ctx("open enc section")
    }

    pub fn open_section_raw(&mut self, idx: usize) -> Result<NcaSectionReader<&mut R>, String> {
        let (section, fs_header) = self.section_and_header(idx)?;
        wrap_section(&mut self.reader, section, &fs_header, self.ctr_key)
    }

    pub fn into_section_raw(self, idx: usize) -> Result<NcaSectionReader<R>, String> {
        let (section, fs_header) = self.section_and_header(idx)?;
        wrap_section(self.reader, section, &fs_header, self.ctr_key)
    }

    pub fn open_section_data(
        &mut self,
        idx: usize,
    ) -> Result<SubReader<NcaSectionReader<&mut R>>, String> {
        let (section, fs_header) = self.section_and_header(idx)?;
        let (offset, size) = data_bounds(section, &fs_header)?;
        SubReader::new(self.open_section_raw(idx)?, offset, size).ctx("open section data")
    }

    pub fn into_section_data(self, idx: usize) -> Result<SubReader<NcaSectionReader<R>>, String> {
        let (section, fs_header) = self.section_and_header(idx)?;
        let (offset, size) = data_bounds(section, &fs_header)?;
        SubReader::new(self.into_section_raw(idx)?, offset, size).ctx("open section data")
    }

    pub fn into_section_data_reader(
        self,
        idx: usize,
        comp_table: Option<CompressionTable>,
    ) -> Result<NcaDataReader<NcaSectionReader<R>>, String> {
        Ok(wrap_data(self.into_section_data(idx)?, comp_table))
    }

    pub fn open_pfs0_section(
        &mut self,
        idx: usize,
    ) -> Result<Pfs0<SubReader<NcaSectionReader<&mut R>>>, String> {
        (self.section_and_header(idx)?.1.fs_type == FsType::PartitionFs)
            .or_err("NCA section is not PartitionFs")?;
        Pfs0::open(self.open_section_data(idx)?)
    }

    pub fn open_romfs_section(
        &mut self,
        idx: usize,
    ) -> Result<RomFs<NcaDataReader<NcaSectionReader<&mut R>>>, String> {
        let fs_header = self.section_and_header(idx)?.1;
        (fs_header.fs_type == FsType::RomFs).or_err("NCA section is not RomFs")?;
        open_romfs_sub(self.open_section_data(idx)?, fs_header.compression_info)
    }

    #[allow(clippy::type_complexity)]
    pub fn open_decrypted_patched_romfs_section<'a, B: Read + Seek>(
        &'a mut self,
        patch_idx: usize,
        base: &'a mut Nca<B>,
        base_idx: usize,
    ) -> Result<
        RomFs<
            NcaDataReader<
                PlainPatchedRomfsReader<NcaSectionReader<&'a mut B>, NcaSectionReader<&'a mut R>>,
            >,
        >,
        String,
    > {
        let fs_header = self.section_and_header(patch_idx)?.1;
        (fs_header.fs_type == FsType::RomFs).or_err("Patch section is not RomFs")?;
        let data_level = *fs_header
            .ivfc_info
            .as_ref()
            .and_then(IvfcInfo::data_level)
            .ctx("missing IVFC data level")?;
        let bktr = fs_header
            .bktr_info
            .filter(|info| &info.relocation_magic == b"BKTR" && info.relocation_size > 0)
            .ctx("invalid BKTR info")?;
        (bktr.relocation_size <= MAX_HASH_TABLE_SIZE).or_err("BKTR table too large")?;
        let mut patch_raw = self.open_section_raw(patch_idx)?;
        let mut reloc_bytes = vec![0u8; bktr.relocation_size as usize];
        read_exact_at(&mut patch_raw, bktr.relocation_offset, &mut reloc_bytes)
            .ctx("read BKTR reloc")?;
        let patched = PlainPatchedRomfsReader::new(
            base.open_section_raw(base_idx)?,
            patch_raw,
            RelocationTable::parse(&reloc_bytes)?,
        );
        open_romfs_sub(
            SubReader::new(
                patched,
                data_level.logical_offset,
                data_level.hash_data_size,
            )
            .ctx("patched RomFS")?,
            fs_header.compression_info,
        )
    }

    #[allow(clippy::type_complexity)]
    fn open_patched_sub<'a, B: Read + Seek>(
        &'a mut self,
        patch_idx: usize,
        base: &'a mut Nca<B>,
        base_idx: usize,
        reloc: RelocationTable,
        subsec: SubsectionTable,
    ) -> Result<
        (
            SubReader<PatchedRomfsReader<NcaSectionReader<&'a mut B>, SubReader<&'a mut R>>>,
            FsHeader,
        ),
        String,
    > {
        let (section, fs_header) = self.section_and_header(patch_idx)?;
        let data_level = *fs_header
            .ivfc_info
            .as_ref()
            .and_then(IvfcInfo::data_level)
            .ctx("missing IVFC data level")?;
        let key = self.ctr_key;
        let patched = PatchedRomfsReader::new(
            base.open_section_raw(base_idx)?,
            self.open_section_encrypted(patch_idx)?,
            key,
            fs_header.section_ctr,
            section.byte_offset(),
            reloc,
            subsec,
        );
        Ok((
            SubReader::new(
                patched,
                data_level.logical_offset,
                data_level.hash_data_size,
            )
            .ctx("patched RomFS")?,
            fs_header,
        ))
    }

    #[allow(clippy::type_complexity)]
    pub fn open_patched_romfs_section<'a, B: Read + Seek>(
        &'a mut self,
        patch_idx: usize,
        base: &'a mut Nca<B>,
        base_idx: usize,
    ) -> Result<
        RomFs<NcaDataReader<PatchedRomfsReader<NcaSectionReader<&'a mut B>, SubReader<&'a mut R>>>>,
        String,
    > {
        let fs_header = self.section_and_header(patch_idx)?.1;
        (fs_header.fs_type == FsType::RomFs
            && fs_header.encryption_type == EncryptionType::AesCtrEx)
            .or_err("Patch section not BKTR RomFs")?;
        let (reloc, subsec) = self.read_bktr_tables(patch_idx)?;
        let (romfs_sub, fs_header) =
            self.open_patched_sub(patch_idx, base, base_idx, reloc, subsec)?;
        open_romfs_sub(romfs_sub, fs_header.compression_info)
    }

    #[allow(clippy::type_complexity)]
    pub fn into_patched_romfs_data<B: Read + Seek>(
        self,
        patch_idx: usize,
        base: Nca<B>,
        base_idx: usize,
        reloc: RelocationTable,
        subsec: SubsectionTable,
        comp_table: Option<CompressionTable>,
    ) -> Result<NcaDataReader<PatchedRomfsReader<NcaSectionReader<B>, SubReader<R>>>, String> {
        let (section, fs_header) = self.section_and_header(patch_idx)?;
        let data_level = *fs_header
            .ivfc_info
            .as_ref()
            .and_then(IvfcInfo::data_level)
            .ctx("missing IVFC data level")?;
        let patch_enc = SubReader::new(self.reader, section.byte_offset(), section.byte_len())
            .ctx("open patch sec")?;
        let patched = PatchedRomfsReader::new(
            base.into_section_raw(base_idx)?,
            patch_enc,
            self.ctr_key,
            fs_header.section_ctr,
            section.byte_offset(),
            reloc,
            subsec,
        );
        Ok(wrap_data(
            SubReader::new(
                patched,
                data_level.logical_offset,
                data_level.hash_data_size,
            )
            .ctx("patched RomFS")?,
            comp_table,
        ))
    }

    pub fn read_patched_compression_table<B: Read + Seek>(
        &mut self,
        patch_idx: usize,
        base: &mut Nca<B>,
        base_idx: usize,
        reloc: RelocationTable,
        subsec: SubsectionTable,
    ) -> Result<Option<CompressionTable>, String> {
        if self
            .section_and_header(patch_idx)?
            .1
            .compression_info
            .filter(CompressionInfo::is_valid)
            .is_none()
        {
            return Ok(None);
        }
        let (mut romfs_sub, fs_header) =
            self.open_patched_sub(patch_idx, base, base_idx, reloc, subsec)?;
        read_compression_table_from(&mut romfs_sub, fs_header.compression_info)
    }

    pub fn read_compression_table(
        &mut self,
        idx: usize,
    ) -> Result<Option<CompressionTable>, String> {
        let comp_info = self.section_and_header(idx)?.1.compression_info;
        if comp_info.filter(CompressionInfo::is_valid).is_none() {
            return Ok(None);
        }
        let mut data = self.open_section_data(idx)?;
        read_compression_table_from(&mut data, comp_info)
    }

    pub fn read_bktr_tables(
        &mut self,
        idx: usize,
    ) -> Result<(RelocationTable, SubsectionTable), String> {
        let (section, fs_header) = self.section_and_header(idx)?;
        let bktr = fs_header
            .bktr_info
            .filter(BktrPatchInfo::is_valid)
            .ctx("invalid BKTR patch_info")?;
        (bktr.relocation_size <= MAX_HASH_TABLE_SIZE
            && bktr.subsection_size <= MAX_HASH_TABLE_SIZE)
            .or_err("BKTR table too large")?;
        let key = self.ctr_key;
        let mut ctr = AesCtrReader::new(
            self.open_section_encrypted(idx)?,
            key,
            fs_header.section_ctr,
            section.byte_offset(),
        )
        .ctx("BKTR CTR")?;
        let mut reloc_bytes = vec![0u8; bktr.relocation_size as usize];
        let mut subsec_bytes = vec![0u8; bktr.subsection_size as usize];
        read_exact_at(&mut ctr, bktr.relocation_offset, &mut reloc_bytes).ctx("read BKTR reloc")?;
        read_exact_at(&mut ctr, bktr.subsection_offset, &mut subsec_bytes)
            .ctx("read BKTR subsec")?;
        Ok((
            RelocationTable::parse(&reloc_bytes)?,
            SubsectionTable::parse(&subsec_bytes)?,
        ))
    }

    pub fn read_cnmt(&mut self) -> Result<Cnmt, String> {
        let mut pfs = self.open_pfs0_section(0)?;
        let (entry_idx, size) = pfs
            .entries()
            .iter()
            .enumerate()
            .find(|(_, entry)| entry.name.to_ascii_lowercase().ends_with(".cnmt"))
            .map(|(idx, entry)| (idx, entry.size))
            .ctx("No .cnmt inside Meta NCA")?;
        (size <= 16 << 20).or_err("CNMT too large")?;
        let mut buf = Vec::with_capacity(size as usize);
        pfs.open_index(entry_idx)?
            .read_to_end(&mut buf)
            .ctx("read CNMT")?;
        Cnmt::parse(&buf)
    }

    pub fn verify_section_sha256(&mut self, idx: usize) -> Result<bool, String> {
        let info = self
            .section_and_header(idx)?
            .1
            .sha256_info
            .ctx("not HierarchicalSha256")?;
        (info.block_size > 0 && info.hash_table_size <= MAX_HASH_TABLE_SIZE)
            .or_err("invalid sha256 info")?;
        let mut raw = self.open_section_raw(idx)?;
        let mut hash_table = vec![0u8; info.hash_table_size as usize];
        read_exact_at(&mut raw, info.hash_table_offset, &mut hash_table).ctx("read hash table")?;
        if sha256_bytes(&hash_table) != info.master_hash {
            return Ok(false);
        }
        raw.seek(SeekFrom::Start(info.pfs0_offset))
            .ctx("seek PFS0")?;
        let (mut buf, mut remaining, mut block_idx) =
            (vec![0u8; info.block_size as usize], info.pfs0_size, 0usize);
        while remaining > 0 {
            let take = (buf.len() as u64).min(remaining) as usize;
            raw.read_exact(&mut buf[..take]).ctx("read PFS0 blk")?;
            let expected = hash_table
                .get(block_idx * 32..block_idx * 32 + 32)
                .ctx("hash table truncated")?;
            if sha256_bytes(&buf[..take]).as_slice() != expected {
                return Ok(false);
            }
            remaining -= take as u64;
            block_idx += 1;
        }
        Ok(true)
    }

    pub fn verify_section_ivfc(&mut self, idx: usize) -> Result<bool, String> {
        let ivfc = self.section_and_header(idx)?.1.ivfc_info.ctx("not IVFC")?;
        (!ivfc.levels.is_empty()).or_err("IVFC has no levels")?;
        let mut raw = self.open_section_raw(idx)?;
        let level0 = ivfc.levels[0];
        level0.block_size()?;
        (level0.hash_data_size <= MAX_HASH_TABLE_SIZE).or_err("IVFC level 0 too large")?;
        let mut parent_hashes = vec![0u8; level0.hash_data_size as usize];
        read_exact_at(&mut raw, level0.logical_offset, &mut parent_hashes).ctx("read IVFC L0")?;
        if sha256_bytes(&parent_hashes) != ivfc.master_hash {
            return Ok(false);
        }

        for (level_idx, &level) in ivfc.levels.iter().enumerate().skip(1) {
            let block_size = level.block_size()? as usize;
            let mut next_parent = if level_idx + 1 < ivfc.levels.len() {
                (level.hash_data_size <= MAX_HASH_TABLE_SIZE).or_err("IVFC level too large")?;
                Some(Vec::with_capacity(level.hash_data_size as usize))
            } else {
                None
            };
            raw.seek(SeekFrom::Start(level.logical_offset))
                .ctx("seek IVFC")?;
            let (mut buf, mut remaining, mut block_idx) =
                (vec![0u8; block_size], level.hash_data_size, 0usize);
            while remaining > 0 {
                let take = (block_size as u64).min(remaining) as usize;
                buf.fill(0);
                raw.read_exact(&mut buf[..take]).ctx("read IVFC blk")?;
                let expected = parent_hashes
                    .get(block_idx * 32..block_idx * 32 + 32)
                    .ctx("IVFC parent truncated")?;
                if sha256_bytes(&buf).as_slice() != expected {
                    return Ok(false);
                }
                if let Some(ref mut next) = next_parent {
                    next.extend_from_slice(&buf[..take]);
                }
                remaining -= take as u64;
                block_idx += 1;
            }
            if let Some(next) = next_parent {
                parent_hashes = next;
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::switch::crypto::{aes_ctr_apply, aes_ecb_encrypt_block, encrypt_xts_switch};
    use crate::switch::pfs::test_helpers::build_pfs0;
    use std::io::Cursor;

    fn put_bytes(buf: &mut [u8], offset: usize, value: &[u8]) {
        buf[offset..offset + value.len()].copy_from_slice(value);
    }

    #[allow(clippy::too_many_arguments)]
    fn build_encrypted_header(
        magic: &[u8; 4],
        content_type: u8,
        program_id: u64,
        rights_id: [u8; 16],
        fs0: &[u8; 0x200],
        header_key: &[u8; 32],
        kaek: &[u8; 16],
        body_key: [u8; 16],
    ) -> ([u8; NCA_HEADER_SIZE], KeySet) {
        let mut hdr = [0u8; NCA_HEADER_SIZE];
        put_bytes(&mut hdr, 0x200, magic);
        (hdr[0x205], hdr[0x206], hdr[0x248]) = (content_type, 1, 1);
        put_bytes(&mut hdr, 0x208, &0x1000u64.to_le_bytes());
        put_bytes(&mut hdr, 0x210, &program_id.to_le_bytes());
        put_bytes(&mut hdr, 0x230, &rights_id);
        put_bytes(&mut hdr, 0x240, &6u32.to_le_bytes());
        put_bytes(&mut hdr, 0x244, &8u32.to_le_bytes());
        put_bytes(&mut hdr, 0x280, &sha256_bytes(fs0));
        let mut enc_slot2 = body_key;
        aes_ecb_encrypt_block(kaek, &mut enc_slot2);
        put_bytes(&mut hdr, 0x320, &enc_slot2);
        put_bytes(&mut hdr, 0x400, fs0);
        if magic == b"NCA3" {
            encrypt_xts_switch(header_key, 0, NCA_SECTOR_SIZE, &mut hdr).unwrap();
        } else {
            encrypt_xts_switch(header_key, 0, NCA_SECTOR_SIZE, &mut hdr[..0x400]).unwrap();
            for idx in 0..4 {
                encrypt_xts_switch(
                    header_key,
                    0,
                    NCA_SECTOR_SIZE,
                    &mut hdr[0x400 + idx * 0x200..0x600 + idx * 0x200],
                )
                .unwrap();
            }
        }
        let mut keyset = KeySet {
            header_key: Some(*header_key),
            ..Default::default()
        };
        keyset.key_area_key_application.insert(0, *kaek);
        (hdr, keyset)
    }

    #[test]
    fn test_nca_sha256_ivfc_and_bktr_fallback() {
        for (magic, use_title_key) in [(b"NCA3", false), (b"NCA3", true), (b"NCA2", false)] {
            let (header_key, kaek, body_key) = ([0x11u8; 32], [0x22u8; 16], [0x33u8; 16]);
            let rights_id = if use_title_key { [0xAB; 16] } else { [0; 16] };
            let mut cnmt = vec![0u8; 0x30];
            put_bytes(&mut cnmt, 0, &0x0100_0000_0001_0000u64.to_le_bytes());
            (cnmt[12], cnmt[14]) = (0x80, 0x10);
            let pfs = build_pfs0(&[("Application_0100000000010000.cnmt", &cnmt)]);
            let hash_table = sha256_bytes(&pfs);
            let mut sec0 = vec![0u8; 0x400];
            put_bytes(&mut sec0, 0, &hash_table);
            put_bytes(&mut sec0, 0x200, &pfs);
            let ctr_le = 0x0000_0001_0000_0002u64;
            aes_ctr_apply(&body_key, ctr_le.to_be_bytes(), 0xC00, &mut sec0);

            let mut fs0 = [0u8; 0x200];
            (fs0[0], fs0[2], fs0[3], fs0[4]) = (2, 1, 2, 3);
            put_bytes(&mut fs0, 8, &sha256_bytes(&hash_table));
            for (offset, val) in [(0x28, 0x1000u32), (0x2C, 2)] {
                put_bytes(&mut fs0, offset, &val.to_le_bytes());
            }
            for (offset, val) in [
                (0x38, 0x20u64),
                (0x40, 0x200),
                (0x48, pfs.len() as u64),
                (0x140, ctr_le),
            ] {
                put_bytes(&mut fs0, offset, &val.to_le_bytes());
            }
            let (hdr, keyset) = build_encrypted_header(
                magic,
                1,
                0x0100_0000_0001_0000,
                rights_id,
                &fs0,
                &header_key,
                &kaek,
                body_key,
            );
            let mut title_keys = TitleKeyStore::new();
            if use_title_key {
                title_keys.insert_decrypted(rights_id, body_key);
            }
            let mut nca = Nca::open(
                Cursor::new([hdr.as_slice(), &sec0].concat()),
                &keyset,
                &title_keys,
            )
            .unwrap();
            assert!(
                nca.header().content_type == NcaContentType::Meta
                    && nca.verify_section_sha256(0).unwrap()
            );
            let parsed = nca.read_cnmt().unwrap();
            assert_eq!(
                (parsed.title_id, parsed.application_id),
                (0x0100_0000_0001_0000, Some(0x0100_0000_0001_0000))
            );
        }

        // IVFC verify & read
        let payload = b"synthetic-romfs-payload-data";
        let mut block = [0u8; 0x200];
        put_bytes(&mut block, 0, payload);
        let level1_hash = sha256_bytes(&block);
        let mut sec0 = vec![0u8; 0x400];
        put_bytes(&mut sec0, 0, &level1_hash);
        put_bytes(&mut sec0, 0x200, payload);
        let mut fs0 = [0u8; 0x200];
        (fs0[0], fs0[3], fs0[4]) = (2, 3, 1);
        let hash_data = &mut fs0[8..0x100];
        put_bytes(hash_data, 0, b"IVFC");
        for (offset, val) in [(4, 0x20000u32), (8, 0x20), (12, 3), (0x20, 9), (0x38, 9)] {
            put_bytes(hash_data, offset, &val.to_le_bytes());
        }
        for (offset, val) in [(0x18, 0x20u64), (0x28, 0x200), (0x30, payload.len() as u64)] {
            put_bytes(hash_data, offset, &val.to_le_bytes());
        }
        put_bytes(hash_data, 0xC0, &sha256_bytes(&level1_hash));
        let (hdr, keyset) = build_encrypted_header(
            b"NCA3",
            4,
            0,
            [0; 16],
            &fs0,
            &[0x44; 32],
            &[0x55; 16],
            [0x66; 16],
        );
        let mut nca = Nca::open(
            Cursor::new([hdr.as_slice(), &sec0].concat()),
            &keyset,
            &TitleKeyStore::new(),
        )
        .unwrap();
        assert!(nca.verify_section_ivfc(0).unwrap());
        let mut actual = Vec::new();
        nca.open_section_data(0)
            .unwrap()
            .read_to_end(&mut actual)
            .unwrap();
        assert_eq!(actual, payload);

        // BKTR fallback only for plaintext RomFS
        let mut raw_fs = [0u8; 0x200];
        (raw_fs[0], raw_fs[3], raw_fs[2], raw_fs[4]) = (2, 1, 0, 1);
        put_bytes(&mut raw_fs, 0x108, &0x40u64.to_le_bytes());
        put_bytes(&mut raw_fs, 0x110, b"BKTR");
        let bktr = FsHeader::parse(&raw_fs).unwrap().bktr_info.unwrap();
        assert!(&bktr.relocation_magic == b"BKTR" && !bktr.is_valid());
        raw_fs[2] = 1;
        assert!(FsHeader::parse(&raw_fs).unwrap().bktr_info.is_none());
        (raw_fs[2], raw_fs[4]) = (0, 3);
        assert!(FsHeader::parse(&raw_fs).unwrap().bktr_info.is_none());
        raw_fs[4] = 4;
        assert!(
            !FsHeader::parse(&raw_fs)
                .unwrap()
                .bktr_info
                .unwrap()
                .is_valid()
        );
        put_bytes(&mut raw_fs, 0x130, b"BKTR");
        assert!(
            FsHeader::parse(&raw_fs)
                .unwrap()
                .bktr_info
                .unwrap()
                .is_valid()
        );
    }
}
