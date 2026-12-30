use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};

use crate::switch::bktr::{
    CompressedReader, CompressionTable, PatchedRomfsReader, RelocationTable, SubsectionTable,
};
use crate::switch::cnmt::Cnmt;
use crate::switch::crypto::{
    AesCtrReader, aes_ecb_decrypt_block, decrypt_xts_switch, sha256_bytes,
};
use crate::switch::io::{SubReader, read_exact_at, stream_len};
use crate::switch::keys::{KeyAreaKeyType, KeySet};
use crate::switch::pfs::Pfs0;
use crate::switch::romfs::RomFs;
use crate::switch::ticket::TitleKeyStore;

pub const NCA_HEADER_SIZE: usize = 0xC00;
const NCA_SECTOR_SIZE: usize = 0x200;
const MEDIA_UNIT_SIZE: u64 = 0x200;
const MAX_HASH_TABLE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_CNMT_SIZE: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NcaMagic {
    Nca3,
    Nca2,
    Dnca,
}

impl NcaMagic {
    pub fn label(self) -> &'static str {
        match self {
            Self::Nca3 => "NCA3",
            Self::Nca2 => "NCA2",
            Self::Dnca => "DNCA",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistributionType {
    Download,
    GameCard,
    Unknown(u8),
}

impl DistributionType {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Download,
            1 => Self::GameCard,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NcaContentType {
    Program,
    Meta,
    Control,
    Manual,
    Data,
    PublicData,
    Unknown(u8),
}

impl NcaContentType {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Program,
            1 => Self::Meta,
            2 => Self::Control,
            3 => Self::Manual,
            4 => Self::Data,
            5 => Self::PublicData,
            other => Self::Unknown(other),
        }
    }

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
pub enum FsType {
    RomFs,
    PartitionFs,
    Unknown(u8),
}

impl FsType {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::RomFs,
            1 => Self::PartitionFs,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashType {
    Auto,
    None,
    HierarchicalSha256,
    HierarchicalIntegrity,
    Unknown(u8),
}

impl HashType {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Auto,
            1 => Self::None,
            2 => Self::HierarchicalSha256,
            3 => Self::HierarchicalIntegrity,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionType {
    Auto,
    None,
    AesXts,
    AesCtr,
    AesCtrEx,
    Unknown(u8),
}

impl EncryptionType {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Auto,
            1 => Self::None,
            2 => Self::AesXts,
            3 => Self::AesCtr,
            4 => Self::AesCtrEx,
            other => Self::Unknown(other),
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
        u64::from(self.media_start_offset) * MEDIA_UNIT_SIZE
    }

    pub fn byte_end(self) -> u64 {
        u64::from(self.media_end_offset) * MEDIA_UNIT_SIZE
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
        if self.block_size_log2 == 0 || self.block_size_log2 > 30 {
            return Err(format!(
                "Invalid IVFC block_size_log2: {}",
                self.block_size_log2
            ));
        }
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
    /// Bottom data level (contains the RomFS image).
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
    /// Upper 8 bytes of the AES-128-CTR counter (big-endian `secure_value || generation`).
    pub section_ctr: [u8; 8],
}

impl FsHeader {
    fn parse(raw: &[u8; 0x200]) -> Result<Self, String> {
        let version = u16::from_le_bytes(raw[0x00..0x02].try_into().unwrap());
        let fs_type = FsType::from_u8(raw[0x02]);
        let hash_type = HashType::from_u8(raw[0x03]);
        let encryption_type = EncryptionType::from_u8(raw[0x04]);

        let hash_data = &raw[0x08..0x100];
        let sha256_info = if hash_type == HashType::HierarchicalSha256 {
            let mut master_hash = [0u8; 32];
            master_hash.copy_from_slice(&hash_data[0x00..0x20]);
            let block_size = u32::from_le_bytes(hash_data[0x20..0x24].try_into().unwrap());
            let layer_count = u32::from_le_bytes(hash_data[0x24..0x28].try_into().unwrap());
            if layer_count != 2 {
                return Err(format!(
                    "Unsupported HierarchicalSha256 layer_count: {layer_count} (expected 2)"
                ));
            }
            let hash_table_offset = u64::from_le_bytes(hash_data[0x28..0x30].try_into().unwrap());
            let hash_table_size = u64::from_le_bytes(hash_data[0x30..0x38].try_into().unwrap());
            let pfs0_offset = u64::from_le_bytes(hash_data[0x38..0x40].try_into().unwrap());
            let pfs0_size = u64::from_le_bytes(hash_data[0x40..0x48].try_into().unwrap());
            Some(HierarchicalSha256Info {
                master_hash,
                block_size,
                layer_count,
                hash_table_offset,
                hash_table_size,
                pfs0_offset,
                pfs0_size,
            })
        } else {
            None
        };

        let ivfc_info = if hash_type == HashType::HierarchicalIntegrity {
            if &hash_data[0x00..0x04] != b"IVFC" {
                return Err(format!(
                    "Invalid IVFC magic: {:?}",
                    String::from_utf8_lossy(&hash_data[0x00..0x04])
                ));
            }
            let ivfc_version = u32::from_le_bytes(hash_data[0x04..0x08].try_into().unwrap());
            let master_hash_size = u32::from_le_bytes(hash_data[0x08..0x0C].try_into().unwrap());
            let max_layers = u32::from_le_bytes(hash_data[0x0C..0x10].try_into().unwrap());
            if !(2..=7).contains(&max_layers) {
                return Err(format!("Unsupported IVFC max_layers: {max_layers}"));
            }
            let level_count = (max_layers - 1) as usize;
            let mut levels = Vec::with_capacity(level_count);
            for i in 0..level_count {
                let off = 0x10 + i * 24;
                let logical_offset =
                    u64::from_le_bytes(hash_data[off..off + 8].try_into().unwrap());
                let hash_data_size =
                    u64::from_le_bytes(hash_data[off + 8..off + 16].try_into().unwrap());
                let block_size_log2 =
                    u32::from_le_bytes(hash_data[off + 16..off + 20].try_into().unwrap());
                levels.push(IvfcLevel {
                    logical_offset,
                    hash_data_size,
                    block_size_log2,
                });
            }
            let mut master_hash = [0u8; 32];
            master_hash.copy_from_slice(&hash_data[0xC0..0xE0]);
            Some(IvfcInfo {
                version: ivfc_version,
                master_hash_size,
                max_layers,
                levels,
                master_hash,
            })
        } else {
            None
        };

        let patch = &raw[0x100..0x140];
        let relocation_magic: [u8; 4] = patch[0x10..0x14].try_into().unwrap();
        let subsection_magic: [u8; 4] = patch[0x30..0x34].try_into().unwrap();
        let bktr_info = if encryption_type == EncryptionType::AesCtrEx
            || (encryption_type == EncryptionType::None
                && fs_type == FsType::RomFs
                && &relocation_magic == b"BKTR")
        {
            let relocation_offset = u64::from_le_bytes(patch[0x00..0x08].try_into().unwrap());
            let relocation_size = u64::from_le_bytes(patch[0x08..0x10].try_into().unwrap());
            let subsection_offset = u64::from_le_bytes(patch[0x20..0x28].try_into().unwrap());
            let subsection_size = u64::from_le_bytes(patch[0x28..0x30].try_into().unwrap());
            Some(BktrPatchInfo {
                relocation_offset,
                relocation_size,
                relocation_magic,
                subsection_offset,
                subsection_size,
                subsection_magic,
            })
        } else {
            None
        };

        let ctr_u64 = u64::from_le_bytes(raw[0x140..0x148].try_into().unwrap());
        let section_ctr = ctr_u64.to_be_bytes();

        let sp = &raw[0x148..0x178];
        let sp_magic: [u8; 4] = sp[0x10..0x14].try_into().unwrap();
        let sp_gen = u16::from_le_bytes(sp[0x28..0x2A].try_into().unwrap());
        let sparse_info = if &sp_magic == b"BKTR" && sp_gen != 0 {
            Some(SparseInfo {
                bucket_offset: u64::from_le_bytes(sp[0x00..0x08].try_into().unwrap()),
                bucket_size: u64::from_le_bytes(sp[0x08..0x10].try_into().unwrap()),
                magic: sp_magic,
                physical_offset: u64::from_le_bytes(sp[0x20..0x28].try_into().unwrap()),
                generation: sp_gen,
            })
        } else {
            None
        };

        let ci = &raw[0x178..0x1A8];
        let ci_magic: [u8; 4] = ci[0x10..0x14].try_into().unwrap();
        let ci_size = u64::from_le_bytes(ci[0x08..0x10].try_into().unwrap());
        let compression_info = if &ci_magic == b"BKTR" && ci_size > 0 {
            Some(CompressionInfo {
                bucket_offset: u64::from_le_bytes(ci[0x00..0x08].try_into().unwrap()),
                bucket_size: ci_size,
                magic: ci_magic,
                version: u32::from_le_bytes(ci[0x14..0x18].try_into().unwrap()),
                entry_count: u32::from_le_bytes(ci[0x18..0x1C].try_into().unwrap()),
            })
        } else {
            None
        };

        Ok(Self {
            version,
            fs_type,
            hash_type,
            encryption_type,
            sha256_info,
            ivfc_info,
            bktr_info,
            sparse_info,
            compression_info,
            section_ctr,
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

    /// 0-based master/key-area/titlekek index (`max(old, new).saturating_sub(1)`).
    pub fn key_index(&self) -> u8 {
        self.effective_key_generation().saturating_sub(1)
    }

    pub fn has_rights_id(&self) -> bool {
        self.rights_id != [0u8; 16]
    }

    pub fn rights_id_hex(&self) -> String {
        hex_lower(&self.rights_id)
    }
}

/// Streaming reader for a decrypted NCA section (`Plain` or `AES-128-CTR`).
pub enum NcaSectionReader<R> {
    Plain(SubReader<R>),
    Ctr(AesCtrReader<SubReader<R>>),
}

impl<R: Read + Seek> Read for NcaSectionReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(r) => r.read(buf),
            Self::Ctr(r) => r.read(buf),
        }
    }
}

impl<R: Read + Seek> Seek for NcaSectionReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::Plain(r) => r.seek(pos),
            Self::Ctr(r) => r.seek(pos),
        }
    }
}

/// Streaming reader for an NCA section's data payload (either linear or LZ4-compressed).
pub enum NcaDataReader<R> {
    Linear(SubReader<R>),
    Compressed(CompressedReader<SubReader<R>>),
}

impl<R: Read + Seek> Read for NcaDataReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Linear(r) => r.read(buf),
            Self::Compressed(r) => r.read(buf),
        }
    }
}

impl<R: Read + Seek> Seek for NcaDataReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::Linear(r) => r.seek(pos),
            Self::Compressed(r) => r.seek(pos),
        }
    }
}

/// Streaming Nintendo Switch NCA (`NCA3` / `NCA2`) reader.
///
/// `Debug` redacts all decrypted section keys.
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

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Streaming reader for a plaintext BKTR-patched RomFS section inside a decrypted (`DNCA`) NCA.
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
        let Some(entry) = self.relocation.find(self.pos) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("No BKTR relocation entry covering offset 0x{:X}", self.pos),
            ));
        };
        let within = self.pos - entry.virt_start;
        let avail = (entry.virt_end - self.pos) as usize;
        let to_read = buf.len().min(avail);
        let phys = entry
            .phys_offset
            .checked_add(within)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "BKTR offset overflow"))?;
        let n = if entry.is_patch {
            self.patch.seek(SeekFrom::Start(phys))?;
            self.patch.read(&mut buf[..to_read])?
        } else {
            self.base.seek(SeekFrom::Start(phys))?;
            self.base.read(&mut buf[..to_read])?
        };
        self.pos += n as u64;
        Ok(n)
    }
}

impl<B: Read + Seek, P: Read + Seek> Seek for PlainPatchedRomfsReader<B, P> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = match style {
            SeekFrom::Start(off) => off as i128,
            SeekFrom::Current(delta) => self.pos as i128 + delta as i128,
            SeekFrom::End(delta) => self.relocation.total_size as i128 + delta as i128,
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to a negative position",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

impl<R: Read + Seek> Nca<R> {
    /// Open an already-decrypted (`DNCA`) NCA stream without `prod.keys`.
    pub fn open_decrypted(mut reader: R) -> Result<Self, String> {
        let total_len =
            stream_len(&mut reader).map_err(|e| format!("Failed to determine NCA size: {e}"))?;
        if total_len < NCA_HEADER_SIZE as u64 {
            return Err(format!("NCA too small ({total_len} bytes)"));
        }

        let mut raw = [0u8; NCA_HEADER_SIZE];
        read_exact_at(&mut reader, 0, &mut raw)
            .map_err(|e| format!("Failed to read NCA header: {e}"))?;

        if &raw[0x200..0x204] != b"DNCA" {
            return Err(format!(
                "Expected decrypted DNCA header magic, got {:?}",
                String::from_utf8_lossy(&raw[0x200..0x204])
            ));
        }

        let distribution_type = DistributionType::from_u8(raw[0x204]);
        let content_type = NcaContentType::from_u8(raw[0x205]);
        let key_gen_old = raw[0x206];
        let kaek_type = KeyAreaKeyType::from_u8(raw[0x207])?;
        let content_size = u64::from_le_bytes(raw[0x208..0x210].try_into().unwrap());
        let program_id = u64::from_le_bytes(raw[0x210..0x218].try_into().unwrap());
        let content_index = u32::from_le_bytes(raw[0x218..0x21C].try_into().unwrap());
        let sdk_addon_version = u32::from_le_bytes(raw[0x21C..0x220].try_into().unwrap());
        let key_gen_new = raw[0x220];

        let mut rights_id = [0u8; 16];
        rights_id.copy_from_slice(&raw[0x230..0x240]);

        let mut section_entries = [SectionEntry {
            media_start_offset: 0,
            media_end_offset: 0,
            enabled: 0,
        }; 4];
        for (i, entry) in section_entries.iter_mut().enumerate() {
            let off = 0x240 + i * 0x10;
            let media_start_offset = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
            let media_end_offset = u32::from_le_bytes(raw[off + 4..off + 8].try_into().unwrap());
            let enabled = raw[off + 8];
            *entry = SectionEntry {
                media_start_offset,
                media_end_offset,
                enabled,
            };
        }

        let mut fs_headers: [Option<FsHeader>; 4] = [None, None, None, None];
        for (i, fs_slot) in fs_headers.iter_mut().enumerate() {
            let sec = section_entries[i];
            if !sec.is_present() {
                continue;
            }
            if sec.byte_end() > total_len {
                return Err(format!(
                    "NCA section {i} (0x{:X}..0x{:X}) exceeds stream length 0x{total_len:X}",
                    sec.byte_offset(),
                    sec.byte_end()
                ));
            }
            let hash_off = 0x280 + i * 32;
            let expected_hash = &raw[hash_off..hash_off + 32];
            let fs_off = 0x400 + i * 0x200;
            let fs_raw: &[u8; 0x200] = raw[fs_off..fs_off + 0x200].try_into().unwrap();
            let actual_hash = sha256_bytes(fs_raw);
            if actual_hash.as_slice() != expected_hash {
                return Err(format!("NCA section {i} FsHeader SHA-256 mismatch"));
            }
            let fs_hdr = FsHeader::parse(fs_raw)?;
            if fs_hdr.encryption_type != EncryptionType::None {
                return Err(format!(
                    "DNCA section {i} declares non-plaintext encryption ({:?})",
                    fs_hdr.encryption_type
                ));
            }
            *fs_slot = Some(fs_hdr);
        }

        let header = NcaHeader {
            magic: NcaMagic::Dnca,
            distribution_type,
            content_type,
            key_gen_old,
            key_gen_new,
            kaek_type,
            content_size,
            program_id,
            content_index,
            sdk_addon_version,
            rights_id,
            section_entries,
            fs_headers,
        };

        Ok(Self {
            reader,
            stream_len: total_len,
            header,
            ctr_key: [0u8; 16],
            xts_key: None,
        })
    }

    /// True if section `idx` carries a valid BKTR patch relocation table.
    pub fn has_bktr_patch(&self, idx: usize) -> bool {
        self.header
            .fs_headers
            .get(idx)
            .and_then(|h| h.as_ref())
            .and_then(|h| h.bktr_info)
            .is_some_and(|b| &b.relocation_magic == b"BKTR" && b.relocation_size > 0)
    }

    /// Open a BKTR-patched `RomFS` section from decrypted (`DNCA`) patch and base NCAs.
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
        let fs_hdr = self
            .header
            .fs_headers
            .get(patch_idx)
            .and_then(|h| h.as_ref())
            .cloned()
            .ok_or_else(|| format!("Patch NCA section {patch_idx} has no FsHeader"))?;
        if fs_hdr.fs_type != FsType::RomFs {
            return Err(format!(
                "Patch NCA section {patch_idx} is {:?}, not RomFs",
                fs_hdr.fs_type
            ));
        }
        let ivfc = fs_hdr
            .ivfc_info
            .as_ref()
            .ok_or_else(|| format!("Patch NCA section {patch_idx} is missing IVFC info"))?;
        let data_level = *ivfc
            .data_level()
            .ok_or_else(|| format!("Patch NCA section {patch_idx} IVFC has no data level"))?;
        let bktr = fs_hdr
            .bktr_info
            .filter(BktrPatchInfo::is_valid)
            .ok_or_else(|| format!("Patch NCA section {patch_idx} has invalid BKTR patch_info"))?;
        if bktr.relocation_size > MAX_HASH_TABLE_SIZE {
            return Err("BKTR relocation table exceeds maximum allowed size".to_string());
        }

        let mut patch_raw = self.open_section_raw(patch_idx)?;
        let mut rel = vec![0u8; bktr.relocation_size as usize];
        read_exact_at(&mut patch_raw, bktr.relocation_offset, &mut rel)
            .map_err(|e| format!("Failed to read plaintext BKTR relocation table: {e}"))?;
        let relocation = RelocationTable::parse(&rel)?;

        let base_raw = base.open_section_raw(base_idx)?;
        let patched = PlainPatchedRomfsReader::new(base_raw, patch_raw, relocation);
        let mut romfs_sub = SubReader::new(
            patched,
            data_level.logical_offset,
            data_level.hash_data_size,
        )
        .map_err(|e| format!("Failed to open patched RomFS data region: {e}"))?;

        if let Some(ci) = fs_hdr.compression_info.filter(CompressionInfo::is_valid) {
            if ci.bucket_size > MAX_HASH_TABLE_SIZE {
                return Err("NCA compression table exceeds maximum allowed size".to_string());
            }
            let mut buf = vec![0u8; ci.bucket_size as usize];
            read_exact_at(&mut romfs_sub, ci.bucket_offset, &mut buf)
                .map_err(|e| format!("Failed to read patched NCA compression table: {e}"))?;
            let ct = CompressionTable::parse(&buf)?;
            RomFs::open(NcaDataReader::Compressed(CompressedReader::new(
                romfs_sub, ct,
            )))
        } else {
            RomFs::open(NcaDataReader::Linear(romfs_sub))
        }
    }

    /// Open and decrypt the header of an NCA3 or NCA2 stream.
    pub fn open(mut reader: R, keys: &KeySet, title_keys: &TitleKeyStore) -> Result<Self, String> {
        let total_len =
            stream_len(&mut reader).map_err(|e| format!("Failed to determine NCA size: {e}"))?;
        if total_len < NCA_HEADER_SIZE as u64 {
            return Err(format!("NCA too small ({total_len} bytes)"));
        }

        let header_key = keys
            .header_key
            .ok_or_else(|| "Missing header_key in prod.keys".to_string())?;

        let mut raw = [0u8; NCA_HEADER_SIZE];
        read_exact_at(&mut reader, 0, &mut raw)
            .map_err(|e| format!("Failed to read NCA header: {e}"))?;

        // Decrypt sectors 0..2 first to inspect magic (NCA3 vs NCA2).
        decrypt_xts_switch(&header_key, 0, NCA_SECTOR_SIZE, &mut raw[0x000..0x400])?;

        let magic = match &raw[0x200..0x204] {
            b"NCA3" => {
                decrypt_xts_switch(&header_key, 2, NCA_SECTOR_SIZE, &mut raw[0x400..0xC00])?;
                NcaMagic::Nca3
            }
            b"NCA2" => {
                // NCA2 quirk: each 0x200-byte FsHeader uses XTS sector 0 individually.
                for i in 0..4 {
                    let start = 0x400 + i * NCA_SECTOR_SIZE;
                    decrypt_xts_switch(
                        &header_key,
                        0,
                        NCA_SECTOR_SIZE,
                        &mut raw[start..start + NCA_SECTOR_SIZE],
                    )?;
                }
                NcaMagic::Nca2
            }
            other => {
                return Err(format!(
                    "Invalid NCA magic after header decryption ({:?}) — verify header_key in prod.keys",
                    String::from_utf8_lossy(other)
                ));
            }
        };

        let distribution_type = DistributionType::from_u8(raw[0x204]);
        let content_type = NcaContentType::from_u8(raw[0x205]);
        let key_gen_old = raw[0x206];
        let kaek_type = KeyAreaKeyType::from_u8(raw[0x207])?;
        let content_size = u64::from_le_bytes(raw[0x208..0x210].try_into().unwrap());
        let program_id = u64::from_le_bytes(raw[0x210..0x218].try_into().unwrap());
        let content_index = u32::from_le_bytes(raw[0x218..0x21C].try_into().unwrap());
        let sdk_addon_version = u32::from_le_bytes(raw[0x21C..0x220].try_into().unwrap());
        let key_gen_new = raw[0x220];

        let mut rights_id = [0u8; 16];
        rights_id.copy_from_slice(&raw[0x230..0x240]);

        let mut section_entries = [SectionEntry {
            media_start_offset: 0,
            media_end_offset: 0,
            enabled: 0,
        }; 4];
        for (i, entry) in section_entries.iter_mut().enumerate() {
            let off = 0x240 + i * 0x10;
            let media_start_offset = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
            let media_end_offset = u32::from_le_bytes(raw[off + 4..off + 8].try_into().unwrap());
            let enabled = raw[off + 8];
            *entry = SectionEntry {
                media_start_offset,
                media_end_offset,
                enabled,
            };
        }

        let mut fs_headers: [Option<FsHeader>; 4] = [None, None, None, None];
        for i in 0..4 {
            let sec = section_entries[i];
            if !sec.is_present() {
                continue;
            }
            if sec.byte_end() > total_len {
                return Err(format!(
                    "NCA section {i} (0x{:X}..0x{:X}) exceeds stream length 0x{total_len:X}",
                    sec.byte_offset(),
                    sec.byte_end()
                ));
            }
            let hash_off = 0x280 + i * 32;
            let expected_hash = &raw[hash_off..hash_off + 32];
            let fs_off = 0x400 + i * 0x200;
            let fs_raw: &[u8; 0x200] = raw[fs_off..fs_off + 0x200].try_into().unwrap();
            let actual_hash = sha256_bytes(fs_raw);
            if actual_hash.as_slice() != expected_hash {
                return Err(format!("NCA section {i} FsHeader SHA-256 mismatch"));
            }
            fs_headers[i] = Some(FsHeader::parse(fs_raw)?);
        }

        let header = NcaHeader {
            magic,
            distribution_type,
            content_type,
            key_gen_old,
            key_gen_new,
            kaek_type,
            content_size,
            program_id,
            content_index,
            sdk_addon_version,
            rights_id,
            section_entries,
            fs_headers,
        };

        let key_idx = header.key_index();
        let (ctr_key, xts_key) = if header.has_rights_id() {
            let tk = title_keys
                .get(&rights_id)
                .or_else(|| keys.title_keys.get(&rights_id))
                .copied()
                .ok_or_else(|| {
                    let keygen = u32::from(key_idx) + 1;
                    format!(
                        "Missing title key for rights_id {} (requires master_key_{key_idx:02x} / \
                         Key Generation {keygen}, or matching .tik / title.keys entry)",
                        header.rights_id_hex()
                    )
                })?;
            (tk, None)
        } else {
            let kaek = keys.key_area_key(kaek_type, key_idx).ok_or_else(|| {
                let keygen = u32::from(key_idx) + 1;
                format!(
                    "Missing {} (master_key_{key_idx:02x} / Key Generation {keygen}) in prod.keys",
                    kaek_type.key_name(key_idx)
                )
            })?;
            let mut slots = [[0u8; 16]; 4];
            for (i, slot) in slots.iter_mut().enumerate() {
                let off = 0x300 + i * 16;
                slot.copy_from_slice(&raw[off..off + 16]);
                aes_ecb_decrypt_block(kaek, slot);
            }
            let mut xts = [0u8; 32];
            xts[0..16].copy_from_slice(&slots[0]);
            xts[16..32].copy_from_slice(&slots[1]);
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

    /// Open the raw encrypted bytes of section `idx` (used by Phase 3 BKTR).
    pub fn open_section_encrypted(&mut self, idx: usize) -> Result<SubReader<&mut R>, String> {
        let sec = self
            .header
            .section_entries
            .get(idx)
            .copied()
            .filter(|s| s.is_present())
            .ok_or_else(|| format!("NCA section {idx} is not present"))?;
        SubReader::new(&mut self.reader, sec.byte_offset(), sec.byte_len())
            .map_err(|e| format!("Failed to open NCA section {idx}: {e}"))
    }

    /// Open a streaming decrypted reader over the full NCA section `idx`.
    pub fn open_section_raw(&mut self, idx: usize) -> Result<NcaSectionReader<&mut R>, String> {
        let sec = self
            .header
            .section_entries
            .get(idx)
            .copied()
            .filter(|s| s.is_present())
            .ok_or_else(|| format!("NCA section {idx} is not present"))?;
        let fs_hdr = self
            .header
            .fs_headers
            .get(idx)
            .and_then(|h| h.as_ref())
            .ok_or_else(|| format!("NCA section {idx} has no FsHeader"))?;

        let sub = SubReader::new(&mut self.reader, sec.byte_offset(), sec.byte_len())
            .map_err(|e| format!("Failed to open NCA section {idx}: {e}"))?;

        match fs_hdr.encryption_type {
            EncryptionType::None => Ok(NcaSectionReader::Plain(sub)),
            EncryptionType::AesCtr => {
                let ctr =
                    AesCtrReader::new(sub, self.ctr_key, fs_hdr.section_ctr, sec.byte_offset())
                        .map_err(|e| format!("Failed to init AES-CTR for section {idx}: {e}"))?;
                Ok(NcaSectionReader::Ctr(ctr))
            }
            EncryptionType::AesCtrEx => Err(format!(
                "NCA section {idx} uses BKTR (AES-CTR-EX) and requires a base NCA for patched reading"
            )),
            other => Err(format!(
                "Unsupported NCA section {idx} encryption type: {other:?}"
            )),
        }
    }

    /// Open the data payload of section `idx` (resolving `HierarchicalSha256` or `IVFC` offsets).
    pub fn open_section_data(
        &mut self,
        idx: usize,
    ) -> Result<SubReader<NcaSectionReader<&mut R>>, String> {
        let (data_offset, data_size) = {
            let sec = self
                .header
                .section_entries
                .get(idx)
                .copied()
                .filter(|s| s.is_present())
                .ok_or_else(|| format!("NCA section {idx} is not present"))?;
            let fs_hdr = self
                .header
                .fs_headers
                .get(idx)
                .and_then(|h| h.as_ref())
                .ok_or_else(|| format!("NCA section {idx} has no FsHeader"))?;

            match fs_hdr.hash_type {
                HashType::HierarchicalSha256 => {
                    let info = fs_hdr.sha256_info.as_ref().ok_or_else(|| {
                        format!("Missing HierarchicalSha256 info on section {idx}")
                    })?;
                    let end = info
                        .pfs0_offset
                        .checked_add(info.pfs0_size)
                        .ok_or_else(|| "HierarchicalSha256 PFS0 range overflow".to_string())?;
                    if end > sec.byte_len() {
                        return Err(format!(
                            "HierarchicalSha256 PFS0 region (0x{:X}..0x{end:X}) exceeds section {idx} size 0x{:X}",
                            info.pfs0_offset,
                            sec.byte_len()
                        ));
                    }
                    (info.pfs0_offset, info.pfs0_size)
                }
                HashType::HierarchicalIntegrity => {
                    let ivfc = fs_hdr
                        .ivfc_info
                        .as_ref()
                        .ok_or_else(|| format!("Missing IVFC info on section {idx}"))?;
                    let level = ivfc
                        .data_level()
                        .ok_or_else(|| format!("IVFC has no data level on section {idx}"))?;
                    let end = level
                        .logical_offset
                        .checked_add(level.hash_data_size)
                        .ok_or_else(|| "IVFC data level range overflow".to_string())?;
                    if end > sec.byte_len() {
                        return Err(format!(
                            "IVFC data region (0x{:X}..0x{end:X}) exceeds section {idx} size 0x{:X}",
                            level.logical_offset,
                            sec.byte_len()
                        ));
                    }
                    (level.logical_offset, level.hash_data_size)
                }
                HashType::None | HashType::Auto => (0, sec.byte_len()),
                other => {
                    return Err(format!(
                        "Unsupported NCA section {idx} hash type: {other:?}"
                    ));
                }
            }
        };

        let raw = self.open_section_raw(idx)?;
        SubReader::new(raw, data_offset, data_size)
            .map_err(|e| format!("Failed to open data region of NCA section {idx}: {e}"))
    }

    /// Open a PartitionFs (`PFS0`) section (e.g. ExeFS or `.cnmt.nca` section 0).
    pub fn open_pfs0_section(
        &mut self,
        idx: usize,
    ) -> Result<Pfs0<SubReader<NcaSectionReader<&mut R>>>, String> {
        let fs_hdr = self
            .header
            .fs_headers
            .get(idx)
            .and_then(|h| h.as_ref())
            .ok_or_else(|| format!("NCA section {idx} has no FsHeader"))?;
        if fs_hdr.fs_type != FsType::PartitionFs {
            return Err(format!(
                "NCA section {idx} is {:?}, not PartitionFs",
                fs_hdr.fs_type
            ));
        }
        let data = self.open_section_data(idx)?;
        Pfs0::open(data)
    }

    /// Open a standalone (non-BKTR) `RomFS` section (handling compressed NCAs transparently).
    pub fn open_romfs_section(
        &mut self,
        idx: usize,
    ) -> Result<RomFs<NcaDataReader<NcaSectionReader<&mut R>>>, String> {
        let fs_hdr = self
            .header
            .fs_headers
            .get(idx)
            .and_then(|h| h.as_ref())
            .cloned()
            .ok_or_else(|| format!("NCA section {idx} has no FsHeader"))?;
        if fs_hdr.fs_type != FsType::RomFs {
            return Err(format!(
                "NCA section {idx} is {:?}, not RomFs",
                fs_hdr.fs_type
            ));
        }
        let comp_table = self.read_compression_table(idx)?;
        let data = self.open_section_data(idx)?;
        if let Some(ct) = comp_table {
            RomFs::open(NcaDataReader::Compressed(CompressedReader::new(data, ct)))
        } else {
            RomFs::open(NcaDataReader::Linear(data))
        }
    }

    /// Open a BKTR-patched `RomFS` section by merging `self` (update NCA) with `base` (base NCA),
    /// handling compressed NCAs transparently.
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
        let sec = self
            .header
            .section_entries
            .get(patch_idx)
            .copied()
            .filter(|s| s.is_present())
            .ok_or_else(|| format!("Patch NCA section {patch_idx} is not present"))?;
        let fs_hdr = self
            .header
            .fs_headers
            .get(patch_idx)
            .and_then(|h| h.as_ref())
            .cloned()
            .ok_or_else(|| format!("Patch NCA section {patch_idx} has no FsHeader"))?;

        if fs_hdr.fs_type != FsType::RomFs {
            return Err(format!(
                "Patch NCA section {patch_idx} is {:?}, not RomFs",
                fs_hdr.fs_type
            ));
        }
        if fs_hdr.encryption_type != EncryptionType::AesCtrEx {
            return Err(format!(
                "Patch NCA section {patch_idx} is {:?}, not AesCtrEx (BKTR)",
                fs_hdr.encryption_type
            ));
        }
        let ivfc = fs_hdr
            .ivfc_info
            .as_ref()
            .ok_or_else(|| format!("Patch NCA section {patch_idx} is missing IVFC info"))?;
        let data_level = *ivfc
            .data_level()
            .ok_or_else(|| format!("Patch NCA section {patch_idx} IVFC has no data level"))?;

        let (relocation, subsection) = self.read_bktr_tables(patch_idx)?;
        let ctr_key = self.ctr_key;

        let base_raw = base.open_section_raw(base_idx)?;
        let patch_enc = self.open_section_encrypted(patch_idx)?;

        let patched = PatchedRomfsReader::new(
            base_raw,
            patch_enc,
            ctr_key,
            fs_hdr.section_ctr,
            sec.byte_offset(),
            relocation,
            subsection,
        );
        let mut romfs_sub = SubReader::new(
            patched,
            data_level.logical_offset,
            data_level.hash_data_size,
        )
        .map_err(|e| format!("Failed to open patched RomFS data region: {e}"))?;

        if let Some(ci) = fs_hdr.compression_info.filter(CompressionInfo::is_valid) {
            if ci.bucket_size > MAX_HASH_TABLE_SIZE {
                return Err("NCA compression table exceeds maximum allowed size".to_string());
            }
            let mut buf = vec![0u8; ci.bucket_size as usize];
            read_exact_at(&mut romfs_sub, ci.bucket_offset, &mut buf)
                .map_err(|e| format!("Failed to read patched NCA compression table: {e}"))?;
            let ct = CompressionTable::parse(&buf)?;
            RomFs::open(NcaDataReader::Compressed(CompressedReader::new(
                romfs_sub, ct,
            )))
        } else {
            RomFs::open(NcaDataReader::Linear(romfs_sub))
        }
    }

    /// Decrypt and parse the `.cnmt` file inside a `Meta` NCA directly from memory.
    pub fn read_cnmt(&mut self) -> Result<Cnmt, String> {
        let mut pfs = self.open_pfs0_section(0)?;
        let (idx, entry) = pfs
            .entries()
            .iter()
            .enumerate()
            .find(|(_, e)| e.name.to_ascii_lowercase().ends_with(".cnmt"))
            .map(|(i, e)| (i, e.clone()))
            .ok_or_else(|| "No .cnmt file found inside Meta NCA section 0".to_string())?;
        if entry.size > MAX_CNMT_SIZE {
            return Err(format!(
                "CNMT file {:?} too large ({} bytes)",
                entry.name, entry.size
            ));
        }
        let mut sub = pfs.open_index(idx)?;
        let mut buf = Vec::with_capacity(entry.size as usize);
        sub.read_to_end(&mut buf)
            .map_err(|e| format!("Failed to read {}: {e}", entry.name))?;
        Cnmt::parse(&buf)
    }

    /// Verify a `HierarchicalSha256` section's master hash and all data blocks.
    pub fn verify_section_sha256(&mut self, idx: usize) -> Result<bool, String> {
        let info = self
            .header
            .fs_headers
            .get(idx)
            .and_then(|h| h.as_ref())
            .and_then(|h| h.sha256_info.clone())
            .ok_or_else(|| format!("Section {idx} does not use HierarchicalSha256"))?;
        if info.block_size == 0 {
            return Err("HierarchicalSha256 block_size is 0".to_string());
        }
        if info.hash_table_size > MAX_HASH_TABLE_SIZE {
            return Err(format!(
                "HierarchicalSha256 hash table too large ({} bytes)",
                info.hash_table_size
            ));
        }

        let mut raw = self.open_section_raw(idx)?;
        raw.seek(SeekFrom::Start(info.hash_table_offset))
            .map_err(|e| format!("Failed to seek hash table: {e}"))?;
        let mut hash_table = vec![0u8; info.hash_table_size as usize];
        raw.read_exact(&mut hash_table)
            .map_err(|e| format!("Failed to read hash table: {e}"))?;

        if sha256_bytes(&hash_table) != info.master_hash {
            return Ok(false);
        }

        raw.seek(SeekFrom::Start(info.pfs0_offset))
            .map_err(|e| format!("Failed to seek PFS0 layer: {e}"))?;
        let block_size = info.block_size as usize;
        let mut block_buf = vec![0u8; block_size];
        let mut remaining = info.pfs0_size;
        let mut block_idx = 0usize;
        while remaining > 0 {
            let to_read = (block_size as u64).min(remaining) as usize;
            raw.read_exact(&mut block_buf[..to_read])
                .map_err(|e| format!("Failed to read PFS0 block {block_idx}: {e}"))?;
            let hash_off = block_idx * 32;
            if hash_off + 32 > hash_table.len() {
                return Err(format!(
                    "HierarchicalSha256 hash table truncated at block {block_idx}"
                ));
            }
            if sha256_bytes(&block_buf[..to_read]).as_slice()
                != &hash_table[hash_off..hash_off + 32]
            {
                return Ok(false);
            }
            remaining -= to_read as u64;
            block_idx += 1;
        }
        Ok(true)
    }

    /// Verify an `IVFC` section's master hash and Merkle tree levels.
    pub fn verify_section_ivfc(&mut self, idx: usize) -> Result<bool, String> {
        let ivfc = self
            .header
            .fs_headers
            .get(idx)
            .and_then(|h| h.as_ref())
            .and_then(|h| h.ivfc_info.clone())
            .ok_or_else(|| format!("Section {idx} does not use IVFC"))?;
        if ivfc.levels.is_empty() {
            return Err("IVFC has no levels".to_string());
        }

        let mut raw = self.open_section_raw(idx)?;

        // Verify level 0 against master_hash.
        let l0 = ivfc.levels[0];
        let l0_block = l0.block_size()?;
        let l0_read_size = l0.hash_data_size.max(l0_block).min(MAX_HASH_TABLE_SIZE);
        let l0_len = l0.hash_data_size.min(l0_read_size);
        if l0.hash_data_size > MAX_HASH_TABLE_SIZE {
            return Err(format!(
                "IVFC level 0 too large ({} bytes)",
                l0.hash_data_size
            ));
        }
        raw.seek(SeekFrom::Start(l0.logical_offset))
            .map_err(|e| format!("Failed to seek IVFC level 0: {e}"))?;
        let mut parent_hashes = vec![0u8; l0_len as usize];
        raw.read_exact(&mut parent_hashes)
            .map_err(|e| format!("Failed to read IVFC level 0: {e}"))?;
        if sha256_bytes(&parent_hashes) != ivfc.master_hash {
            return Ok(false);
        }

        // Verify each child level against its parent level's 32-byte hashes.
        for level_idx in 1..ivfc.levels.len() {
            let level = ivfc.levels[level_idx];
            let block_size = level.block_size()? as usize;
            let mut block_buf = vec![0u8; block_size];
            let mut next_parent = if level_idx + 1 < ivfc.levels.len() {
                if level.hash_data_size > MAX_HASH_TABLE_SIZE {
                    return Err(format!(
                        "IVFC level {level_idx} too large ({} bytes)",
                        level.hash_data_size
                    ));
                }
                Some(Vec::with_capacity(level.hash_data_size as usize))
            } else {
                None
            };

            raw.seek(SeekFrom::Start(level.logical_offset))
                .map_err(|e| format!("Failed to seek IVFC level {level_idx}: {e}"))?;
            let mut remaining = level.hash_data_size;
            let mut block_idx = 0usize;
            while remaining > 0 {
                let to_read = (block_size as u64).min(remaining) as usize;
                block_buf.fill(0);
                raw.read_exact(&mut block_buf[..to_read]).map_err(|e| {
                    format!("Failed to read IVFC level {level_idx} block {block_idx}: {e}")
                })?;
                let hash_off = block_idx * 32;
                if hash_off + 32 > parent_hashes.len() {
                    return Err(format!(
                        "IVFC parent level truncated at level {level_idx} block {block_idx}"
                    ));
                }
                // IVFC hashes full block_size (zero-padded for a short final block).
                if sha256_bytes(&block_buf).as_slice() != &parent_hashes[hash_off..hash_off + 32] {
                    return Ok(false);
                }
                if let Some(ref mut np) = next_parent {
                    np.extend_from_slice(&block_buf[..to_read]);
                }
                remaining -= to_read as u64;
                block_idx += 1;
            }
            if let Some(np) = next_parent {
                parent_hashes = np;
            }
        }

        Ok(true)
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Consume `self` and return an owned decrypted reader over section `idx`.
    pub fn into_section_raw(self, idx: usize) -> Result<NcaSectionReader<R>, String> {
        let sec = self
            .header
            .section_entries
            .get(idx)
            .copied()
            .filter(|s| s.is_present())
            .ok_or_else(|| format!("NCA section {idx} is not present"))?;
        let fs_hdr = self
            .header
            .fs_headers
            .get(idx)
            .and_then(|h| h.as_ref())
            .ok_or_else(|| format!("NCA section {idx} has no FsHeader"))?;

        let sub = SubReader::new(self.reader, sec.byte_offset(), sec.byte_len())
            .map_err(|e| format!("Failed to open NCA section {idx}: {e}"))?;

        match fs_hdr.encryption_type {
            EncryptionType::None => Ok(NcaSectionReader::Plain(sub)),
            EncryptionType::AesCtr => {
                let ctr =
                    AesCtrReader::new(sub, self.ctr_key, fs_hdr.section_ctr, sec.byte_offset())
                        .map_err(|e| format!("Failed to init AES-CTR for section {idx}: {e}"))?;
                Ok(NcaSectionReader::Ctr(ctr))
            }
            EncryptionType::AesCtrEx => Err(format!(
                "NCA section {idx} uses BKTR (AES-CTR-EX) and requires a base NCA for patched reading"
            )),
            other => Err(format!(
                "Unsupported NCA section {idx} encryption type: {other:?}"
            )),
        }
    }

    /// Consume `self` and return an owned `SubReader` over section `idx`'s data payload.
    pub fn into_section_data(self, idx: usize) -> Result<SubReader<NcaSectionReader<R>>, String> {
        let sec = self
            .header
            .section_entries
            .get(idx)
            .copied()
            .filter(|s| s.is_present())
            .ok_or_else(|| format!("NCA section {idx} is not present"))?;
        let fs_hdr = self
            .header
            .fs_headers
            .get(idx)
            .and_then(|h| h.as_ref())
            .ok_or_else(|| format!("NCA section {idx} has no FsHeader"))?;

        let (data_offset, data_size) = match fs_hdr.hash_type {
            HashType::HierarchicalSha256 => {
                let info = fs_hdr
                    .sha256_info
                    .as_ref()
                    .ok_or_else(|| format!("Missing HierarchicalSha256 info on section {idx}"))?;
                (info.pfs0_offset, info.pfs0_size)
            }
            HashType::HierarchicalIntegrity => {
                let ivfc = fs_hdr
                    .ivfc_info
                    .as_ref()
                    .ok_or_else(|| format!("Missing IVFC info on section {idx}"))?;
                let level = ivfc
                    .data_level()
                    .ok_or_else(|| format!("IVFC has no data level on section {idx}"))?;
                (level.logical_offset, level.hash_data_size)
            }
            HashType::None | HashType::Auto => (0, sec.byte_len()),
            other => {
                return Err(format!(
                    "Unsupported NCA section {idx} hash type: {other:?}"
                ));
            }
        };

        let raw = self.into_section_raw(idx)?;
        SubReader::new(raw, data_offset, data_size)
            .map_err(|e| format!("Failed to open data region of NCA section {idx}: {e}"))
    }

    /// Consume `self` and return an owned data reader over section `idx` (handling compression).
    pub fn into_section_data_reader(
        self,
        idx: usize,
        comp_table: Option<CompressionTable>,
    ) -> Result<NcaDataReader<NcaSectionReader<R>>, String> {
        let data = self.into_section_data(idx)?;
        if let Some(ct) = comp_table {
            Ok(NcaDataReader::Compressed(CompressedReader::new(data, ct)))
        } else {
            Ok(NcaDataReader::Linear(data))
        }
    }

    /// Consume `self` and `base` and return an owned BKTR-patched RomFS data stream
    /// using pre-parsed `relocation`, `subsection`, and optional `comp_table`.
    #[allow(clippy::type_complexity)]
    pub fn into_patched_romfs_data<B: Read + Seek>(
        self,
        patch_idx: usize,
        base: Nca<B>,
        base_idx: usize,
        relocation: RelocationTable,
        subsection: SubsectionTable,
        comp_table: Option<CompressionTable>,
    ) -> Result<NcaDataReader<PatchedRomfsReader<NcaSectionReader<B>, SubReader<R>>>, String> {
        let sec = self
            .header
            .section_entries
            .get(patch_idx)
            .copied()
            .filter(|s| s.is_present())
            .ok_or_else(|| format!("Patch NCA section {patch_idx} is not present"))?;
        let fs_hdr = self
            .header
            .fs_headers
            .get(patch_idx)
            .and_then(|h| h.as_ref())
            .ok_or_else(|| format!("Patch NCA section {patch_idx} has no FsHeader"))?;
        let data_level = fs_hdr
            .ivfc_info
            .as_ref()
            .and_then(IvfcInfo::data_level)
            .copied()
            .ok_or_else(|| format!("Patch NCA section {patch_idx} missing IVFC data level"))?;
        let section_ctr = fs_hdr.section_ctr;
        let ctr_key = self.ctr_key;

        let base_raw = base.into_section_raw(base_idx)?;
        let patch_enc = SubReader::new(self.reader, sec.byte_offset(), sec.byte_len())
            .map_err(|e| format!("Failed to open patch NCA section {patch_idx}: {e}"))?;

        let patched = PatchedRomfsReader::new(
            base_raw,
            patch_enc,
            ctr_key,
            section_ctr,
            sec.byte_offset(),
            relocation,
            subsection,
        );
        let sub = SubReader::new(
            patched,
            data_level.logical_offset,
            data_level.hash_data_size,
        )
        .map_err(|e| format!("Failed to open patched RomFS data region: {e}"))?;
        if let Some(ct) = comp_table {
            Ok(NcaDataReader::Compressed(CompressedReader::new(sub, ct)))
        } else {
            Ok(NcaDataReader::Linear(sub))
        }
    }

    /// Parse the optional `CompressionTable` from a BKTR-patched section's IVFC data layer.
    pub fn read_patched_compression_table<B: Read + Seek>(
        &mut self,
        patch_idx: usize,
        base: &mut Nca<B>,
        base_idx: usize,
        relocation: RelocationTable,
        subsection: SubsectionTable,
    ) -> Result<Option<CompressionTable>, String> {
        let sec = self
            .header
            .section_entries
            .get(patch_idx)
            .copied()
            .filter(|s| s.is_present())
            .ok_or_else(|| format!("Patch NCA section {patch_idx} is not present"))?;
        let fs_hdr = self
            .header
            .fs_headers
            .get(patch_idx)
            .and_then(|h| h.as_ref())
            .cloned()
            .ok_or_else(|| format!("Patch NCA section {patch_idx} has no FsHeader"))?;
        let Some(ci) = fs_hdr.compression_info.filter(CompressionInfo::is_valid) else {
            return Ok(None);
        };
        let data_level = fs_hdr
            .ivfc_info
            .as_ref()
            .and_then(IvfcInfo::data_level)
            .copied()
            .ok_or_else(|| format!("Patch NCA section {patch_idx} missing IVFC data level"))?;
        if ci.bucket_size > MAX_HASH_TABLE_SIZE {
            return Err("NCA compression table exceeds maximum allowed size".to_string());
        }
        let ctr_key = self.ctr_key;
        let base_raw = base.open_section_raw(base_idx)?;
        let patch_enc = self.open_section_encrypted(patch_idx)?;
        let patched = PatchedRomfsReader::new(
            base_raw,
            patch_enc,
            ctr_key,
            fs_hdr.section_ctr,
            sec.byte_offset(),
            relocation,
            subsection,
        );
        let mut romfs_sub = SubReader::new(
            patched,
            data_level.logical_offset,
            data_level.hash_data_size,
        )
        .map_err(|e| format!("Failed to open patched RomFS data region: {e}"))?;
        let mut buf = vec![0u8; ci.bucket_size as usize];
        read_exact_at(&mut romfs_sub, ci.bucket_offset, &mut buf)
            .map_err(|e| format!("Failed to read patched NCA compression table: {e}"))?;
        CompressionTable::parse(&buf).map(Some)
    }

    /// Parse the optional `CompressionTable` (`FsHeader[0x178..0x1A8]`) for a standalone section `idx`.
    pub fn read_compression_table(
        &mut self,
        idx: usize,
    ) -> Result<Option<CompressionTable>, String> {
        let fs_hdr = self
            .header
            .fs_headers
            .get(idx)
            .and_then(|h| h.as_ref())
            .cloned()
            .ok_or_else(|| format!("NCA section {idx} has no FsHeader"))?;
        let Some(ci) = fs_hdr.compression_info.filter(CompressionInfo::is_valid) else {
            return Ok(None);
        };
        if ci.bucket_size > MAX_HASH_TABLE_SIZE {
            return Err("NCA compression table exceeds maximum allowed size".to_string());
        }
        let mut data = self.open_section_data(idx)?;
        let mut buf = vec![0u8; ci.bucket_size as usize];
        read_exact_at(&mut data, ci.bucket_offset, &mut buf)
            .map_err(|e| format!("Failed to read NCA compression table: {e}"))?;
        CompressionTable::parse(&buf).map(Some)
    }

    /// Parse the BKTR `RelocationTable` and `SubsectionTable` for patch section `patch_idx`.
    pub fn read_bktr_tables(
        &mut self,
        patch_idx: usize,
    ) -> Result<(RelocationTable, SubsectionTable), String> {
        let sec = self
            .header
            .section_entries
            .get(patch_idx)
            .copied()
            .filter(|s| s.is_present())
            .ok_or_else(|| format!("Patch NCA section {patch_idx} is not present"))?;
        let fs_hdr = self
            .header
            .fs_headers
            .get(patch_idx)
            .and_then(|h| h.as_ref())
            .cloned()
            .ok_or_else(|| format!("Patch NCA section {patch_idx} has no FsHeader"))?;
        let bktr = fs_hdr
            .bktr_info
            .filter(BktrPatchInfo::is_valid)
            .ok_or_else(|| format!("Patch NCA section {patch_idx} has invalid BKTR patch_info"))?;
        if bktr.relocation_size > MAX_HASH_TABLE_SIZE || bktr.subsection_size > MAX_HASH_TABLE_SIZE
        {
            return Err("BKTR metadata table exceeds maximum allowed size".to_string());
        }
        let ctr_key = self.ctr_key;
        let enc_sub = self.open_section_encrypted(patch_idx)?;
        let mut ctr = AesCtrReader::new(enc_sub, ctr_key, fs_hdr.section_ctr, sec.byte_offset())
            .map_err(|e| format!("Failed to init AES-CTR for BKTR tables: {e}"))?;

        let mut rel = vec![0u8; bktr.relocation_size as usize];
        read_exact_at(&mut ctr, bktr.relocation_offset, &mut rel)
            .map_err(|e| format!("Failed to read BKTR relocation table: {e}"))?;
        let mut sub = vec![0u8; bktr.subsection_size as usize];
        read_exact_at(&mut ctr, bktr.subsection_offset, &mut sub)
            .map_err(|e| format!("Failed to read BKTR subsection table: {e}"))?;
        Ok((RelocationTable::parse(&rel)?, SubsectionTable::parse(&sub)?))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use crate::switch::crypto::{aes_ctr_apply, aes_ecb_encrypt_block, encrypt_xts_switch};
    use crate::switch::pfs::test_helpers::build_pfs0;

    use super::*;

    fn build_synthetic_nca(
        magic: &[u8; 4],
        use_title_key: bool,
    ) -> (Vec<u8>, KeySet, TitleKeyStore) {
        let header_key = [0x11u8; 32];
        let kaek_app_00 = [0x22u8; 16];
        let body_key = [0x33u8; 16];
        let rights_id = if use_title_key {
            [0xABu8; 16]
        } else {
            [0u8; 16]
        };

        // Build a tiny CNMT inside a PFS0 for section 0.
        let mut cnmt = vec![0u8; 0x20 + 0x10];
        cnmt[0..8].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());
        cnmt[8..12].copy_from_slice(&0u32.to_le_bytes());
        cnmt[12] = 0x80; // Application
        cnmt[14..16].copy_from_slice(&0x10u16.to_le_bytes());
        cnmt[16..18].copy_from_slice(&0u16.to_le_bytes());
        let pfs0_bytes = build_pfs0(&[("Application_0100000000010000.cnmt", &cnmt)]);

        // Section 0 layout: hash table at 0x0000..0x0200, PFS0 at 0x0200..0x0400.
        let pfs0_block_hash = sha256_bytes(&pfs0_bytes);
        let mut hash_table = vec![0u8; 0x20];
        hash_table.copy_from_slice(&pfs0_block_hash);
        let master_hash = sha256_bytes(&hash_table);

        let sec0_offset = 0xC00u64;
        let sec0_len = 0x400u64;
        let mut sec0_plain = vec![0u8; sec0_len as usize];
        sec0_plain[0..0x20].copy_from_slice(&hash_table);
        sec0_plain[0x200..0x200 + pfs0_bytes.len()].copy_from_slice(&pfs0_bytes);

        let section_ctr_le = 0x0000_0001_0000_0002u64;
        let section_ctr_be = section_ctr_le.to_be_bytes();
        let mut sec0_enc = sec0_plain;
        aes_ctr_apply(&body_key, section_ctr_be, sec0_offset, &mut sec0_enc);

        // Build FsHeader 0 (0x200 bytes).
        let mut fs0 = [0u8; 0x200];
        fs0[0x00..0x02].copy_from_slice(&2u16.to_le_bytes());
        fs0[0x02] = 1; // PartitionFs
        fs0[0x03] = 2; // HierarchicalSha256
        fs0[0x04] = 3; // AesCtr
        fs0[0x08..0x28].copy_from_slice(&master_hash);
        fs0[0x28..0x2C].copy_from_slice(&0x1000u32.to_le_bytes()); // block_size
        fs0[0x2C..0x30].copy_from_slice(&2u32.to_le_bytes()); // layer_count
        fs0[0x30..0x38].copy_from_slice(&0u64.to_le_bytes()); // hash_table_offset
        fs0[0x38..0x40].copy_from_slice(&0x20u64.to_le_bytes()); // hash_table_size
        fs0[0x40..0x48].copy_from_slice(&0x200u64.to_le_bytes()); // pfs0_offset
        fs0[0x48..0x50].copy_from_slice(&(pfs0_bytes.len() as u64).to_le_bytes());
        fs0[0x140..0x148].copy_from_slice(&section_ctr_le.to_le_bytes());
        let fs0_hash = sha256_bytes(&fs0);

        // Build NCA header (0xC00 bytes).
        let mut hdr = [0u8; NCA_HEADER_SIZE];
        hdr[0x200..0x204].copy_from_slice(magic);
        hdr[0x204] = 0; // Download
        hdr[0x205] = 1; // Meta
        hdr[0x206] = 1; // key_gen_old -> idx 0
        hdr[0x207] = 0; // Application
        hdr[0x208..0x210].copy_from_slice(&(sec0_offset + sec0_len).to_le_bytes());
        hdr[0x210..0x218].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());
        hdr[0x230..0x240].copy_from_slice(&rights_id);
        // Section 0 entry: media_start = 6 (0xC00/0x200), media_end = 8 (0x1000/0x200).
        hdr[0x240..0x244].copy_from_slice(&6u32.to_le_bytes());
        hdr[0x244..0x248].copy_from_slice(&8u32.to_le_bytes());
        hdr[0x248] = 1;
        hdr[0x280..0x2A0].copy_from_slice(&fs0_hash);
        // Encrypted key area slot 2 (0x320..0x330).
        let mut enc_slot2 = body_key;
        aes_ecb_encrypt_block(&kaek_app_00, &mut enc_slot2);
        hdr[0x320..0x330].copy_from_slice(&enc_slot2);
        hdr[0x400..0x600].copy_from_slice(&fs0);

        // Encrypt header according to NCA3 vs NCA2.
        if magic == b"NCA3" {
            encrypt_xts_switch(&header_key, 0, NCA_SECTOR_SIZE, &mut hdr).unwrap();
        } else {
            encrypt_xts_switch(&header_key, 0, NCA_SECTOR_SIZE, &mut hdr[0x000..0x400]).unwrap();
            for i in 0..4 {
                let s = 0x400 + i * NCA_SECTOR_SIZE;
                encrypt_xts_switch(
                    &header_key,
                    0,
                    NCA_SECTOR_SIZE,
                    &mut hdr[s..s + NCA_SECTOR_SIZE],
                )
                .unwrap();
            }
        }

        let mut nca_bytes = Vec::new();
        nca_bytes.extend_from_slice(&hdr);
        nca_bytes.extend_from_slice(&sec0_enc);

        let mut ks = KeySet {
            header_key: Some(header_key),
            ..Default::default()
        };
        ks.key_area_key_application.insert(0, kaek_app_00);
        let mut tk_store = TitleKeyStore::new();
        if use_title_key {
            tk_store.insert_decrypted(rights_id, body_key);
        }

        (nca_bytes, ks, tk_store)
    }

    #[test]
    fn test_nca3_and_nca2_decrypt_cnmt_and_verify_sha256() {
        for (magic, use_tk) in [(b"NCA3", false), (b"NCA3", true), (b"NCA2", false)] {
            let (raw, ks, tks) = build_synthetic_nca(magic, use_tk);
            let mut nca = Nca::open(Cursor::new(raw), &ks, &tks).unwrap();
            assert_eq!(nca.header().content_type, NcaContentType::Meta);
            assert!(nca.verify_section_sha256(0).unwrap());

            let cnmt = nca.read_cnmt().unwrap();
            assert_eq!(cnmt.title_id, 0x0100_0000_0001_0000);
            assert_eq!(cnmt.application_id, Some(0x0100_0000_0001_0000));
        }
    }

    #[test]
    fn test_nca_ivfc_section_read_and_verify() {
        let header_key = [0x44u8; 32];
        let kaek_app_00 = [0x55u8; 16];
        let body_key = [0x66u8; 16];

        // Build a 2-level IVFC (max_layers = 3: level 0 = hashes of level 1, level 1 = data).
        // Block size = 1 << 9 = 0x200.
        let romfs_payload = b"synthetic-romfs-payload-data";
        let mut l1_block = [0u8; 0x200];
        l1_block[..romfs_payload.len()].copy_from_slice(romfs_payload);
        let l1_hash = sha256_bytes(&l1_block);
        let master_hash = sha256_bytes(&l1_hash);

        let sec0_offset = 0xC00u64;
        let sec0_len = 0x400u64;
        let mut sec0 = vec![0u8; sec0_len as usize];
        // Level 0 at 0x000 (size 0x20), Level 1 (data) at 0x200 (size romfs_payload.len()).
        sec0[0..0x20].copy_from_slice(&l1_hash);
        sec0[0x200..0x200 + romfs_payload.len()].copy_from_slice(romfs_payload);

        let mut fs0 = [0u8; 0x200];
        fs0[0x00..0x02].copy_from_slice(&2u16.to_le_bytes());
        fs0[0x02] = 0; // RomFs
        fs0[0x03] = 3; // HierarchicalIntegrity (IVFC)
        fs0[0x04] = 1; // None (plaintext section)
        let hd = &mut fs0[0x08..0x100];
        hd[0x00..0x04].copy_from_slice(b"IVFC");
        hd[0x04..0x08].copy_from_slice(&0x20000u32.to_le_bytes());
        hd[0x08..0x0C].copy_from_slice(&0x20u32.to_le_bytes());
        hd[0x0C..0x10].copy_from_slice(&3u32.to_le_bytes()); // max_layers = 3 -> 2 levels
        // Level 0
        hd[0x10..0x18].copy_from_slice(&0u64.to_le_bytes());
        hd[0x18..0x20].copy_from_slice(&0x20u64.to_le_bytes());
        hd[0x20..0x24].copy_from_slice(&9u32.to_le_bytes());
        // Level 1 (data)
        hd[0x28..0x30].copy_from_slice(&0x200u64.to_le_bytes());
        hd[0x30..0x38].copy_from_slice(&(romfs_payload.len() as u64).to_le_bytes());
        hd[0x38..0x3C].copy_from_slice(&9u32.to_le_bytes());
        hd[0xC0..0xE0].copy_from_slice(&master_hash);
        let fs0_hash = sha256_bytes(&fs0);

        let mut hdr = [0u8; NCA_HEADER_SIZE];
        hdr[0x200..0x204].copy_from_slice(b"NCA3");
        hdr[0x205] = 4; // Data
        hdr[0x206] = 1;
        hdr[0x208..0x210].copy_from_slice(&(sec0_offset + sec0_len).to_le_bytes());
        hdr[0x240..0x244].copy_from_slice(&6u32.to_le_bytes());
        hdr[0x244..0x248].copy_from_slice(&8u32.to_le_bytes());
        hdr[0x248] = 1;
        hdr[0x280..0x2A0].copy_from_slice(&fs0_hash);
        let mut enc_slot2 = body_key;
        aes_ecb_encrypt_block(&kaek_app_00, &mut enc_slot2);
        hdr[0x320..0x330].copy_from_slice(&enc_slot2);
        hdr[0x400..0x600].copy_from_slice(&fs0);
        encrypt_xts_switch(&header_key, 0, NCA_SECTOR_SIZE, &mut hdr).unwrap();

        let mut raw = Vec::new();
        raw.extend_from_slice(&hdr);
        raw.extend_from_slice(&sec0);

        let mut ks = KeySet {
            header_key: Some(header_key),
            ..Default::default()
        };
        ks.key_area_key_application.insert(0, kaek_app_00);

        let mut nca = Nca::open(Cursor::new(raw), &ks, &TitleKeyStore::new()).unwrap();
        assert!(nca.verify_section_ivfc(0).unwrap());

        let mut data = Vec::new();
        nca.open_section_data(0)
            .unwrap()
            .read_to_end(&mut data)
            .unwrap();
        assert_eq!(data, romfs_payload);
    }

    #[test]
    fn fs_header_bktr_fallback_only_for_plaintext_romfs() {
        let mut raw = [0u8; 0x200];
        raw[0x00..0x02].copy_from_slice(&2u16.to_le_bytes());
        raw[0x03] = 1; // HashType::None
        raw[0x110..0x114].copy_from_slice(b"BKTR"); // relocation_magic
        raw[0x108..0x110].copy_from_slice(&0x40u64.to_le_bytes()); // relocation_size

        // Plaintext RomFS (DNCA BKTR) populates bktr_info even without subsection magic.
        raw[0x02] = 0; // RomFs
        raw[0x04] = 1; // EncryptionType::None
        let plain_romfs = FsHeader::parse(&raw).unwrap();
        let bktr = plain_romfs.bktr_info.expect("plaintext RomFS BKTR");
        assert_eq!(&bktr.relocation_magic, b"BKTR");
        assert!(
            !bktr.is_valid(),
            "missing subsection magic must fail is_valid"
        );

        // Plaintext PartitionFs with stray "BKTR" bytes must not populate bktr_info.
        raw[0x02] = 1; // PartitionFs
        raw[0x04] = 1; // EncryptionType::None
        let plain_pfs = FsHeader::parse(&raw).unwrap();
        assert!(plain_pfs.bktr_info.is_none());

        // Standard AesCtr RomFS with stray "BKTR" bytes must not populate bktr_info.
        raw[0x02] = 0; // RomFs
        raw[0x04] = 3; // EncryptionType::AesCtr
        let ctr_romfs = FsHeader::parse(&raw).unwrap();
        assert!(ctr_romfs.bktr_info.is_none());

        // AesCtrEx populates bktr_info and requires both magics for is_valid().
        raw[0x04] = 4; // EncryptionType::AesCtrEx
        let ctrex_missing_sub = FsHeader::parse(&raw).unwrap();
        assert!(!ctrex_missing_sub.bktr_info.unwrap().is_valid());

        raw[0x130..0x134].copy_from_slice(b"BKTR"); // subsection_magic
        let ctrex_valid = FsHeader::parse(&raw).unwrap();
        assert!(ctrex_valid.bktr_info.unwrap().is_valid());
    }
}
