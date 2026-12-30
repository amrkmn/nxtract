use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::extractor::ProgressEvent;
use crate::nup::{checked_name, cleanup_output_dir, prepare_empty_output_dir};
use crate::switch::cnmt::{Cnmt, ContentType};
use crate::switch::io::{
    Bin, BoolErr, PartitionLog, StrErr, all_zero, format_size, hex_lower, le_u32,
};
use crate::switch::nca::{FsType, Nca, NcaContentType};
use crate::switch::romfs::RomFs;

const HEADER_SIZE: usize = 256;
const HEADER_PAGE_SIZE: usize = 4096;
const HEADER_AREA_SIZE: u64 = 8192;
const CHECK_SLICE_SIZE: u32 = 16 * 1024;
const ABSENT_INDEX: u32 = u32::MAX;
const MAX_BLOCK_LOGICAL: u32 = 1024 * 1024;
const MAX_BLOCK_STORED: u32 = MAX_BLOCK_LOGICAL + 64 * 1024;
const IO_BUF_SIZE: usize = 256 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(50);
const EMPTY_SHA256: [u8; 32] = [
    0xE3, 0xB0, 0xC4, 0x42, 0x98, 0xFC, 0x1C, 0x14, 0x9A, 0xFB, 0xF4, 0xC8, 0x99, 0x6F, 0xB9, 0x24,
    0x27, 0xAE, 0x41, 0xE4, 0x64, 0x9B, 0x93, 0x4C, 0xA4, 0x95, 0x99, 0x1B, 0x78, 0x52, 0xB8, 0x55,
];

const CRC32C_TABLE: [[u32; 256]; 8] = {
    let mut table = [[0u32; 256]; 8];
    let mut idx = 0;
    while idx < 256 {
        let (mut crc, mut bit) = (idx as u32, 0);
        while bit < 8 {
            crc = (crc >> 1) ^ if (crc & 1) != 0 { 0x82F6_3B78 } else { 0 };
            bit += 1;
        }
        table[0][idx] = crc;
        idx += 1;
    }
    let mut slice = 1;
    while slice < 8 {
        let mut idx = 0;
        while idx < 256 {
            let prev = table[slice - 1][idx];
            table[slice][idx] = (prev >> 8) ^ table[0][(prev & 0xFF) as usize];
            idx += 1;
        }
        slice += 1;
    }
    table
};

pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let lo = crc ^ le_u32(chunk, 0);
        let hi = le_u32(chunk, 4);
        crc = CRC32C_TABLE[7][(lo & 255) as usize]
            ^ CRC32C_TABLE[6][((lo >> 8) & 255) as usize]
            ^ CRC32C_TABLE[5][((lo >> 16) & 255) as usize]
            ^ CRC32C_TABLE[4][((lo >> 24) & 255) as usize]
            ^ CRC32C_TABLE[3][(hi & 255) as usize]
            ^ CRC32C_TABLE[2][((hi >> 8) & 255) as usize]
            ^ CRC32C_TABLE[1][((hi >> 16) & 255) as usize]
            ^ CRC32C_TABLE[0][((hi >> 24) & 255) as usize];
    }
    for &byte in remainder {
        crc = CRC32C_TABLE[0][((crc ^ u32::from(byte)) & 255) as usize] ^ (crc >> 8);
    }
    !crc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NxPlatform {
    Unknown,
    Switch1,
    Switch2,
}

impl NxPlatform {
    fn from_u8(value: u8) -> Result<Self, String> {
        [Self::Unknown, Self::Switch1, Self::Switch2]
            .get(value as usize)
            .copied()
            .ctx("Unsupported NX platform")
    }
    pub fn as_u8(self) -> u8 {
        self as u8
    }
    pub fn label(self) -> &'static str {
        ["Unknown", "Switch 1", "Switch 2"][self as usize]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NxSnapshotKind {
    Base,
    Update,
    Dlc,
    StandaloneUpdate,
    Unknown,
}

impl NxSnapshotKind {
    fn from_u8(value: u8) -> Result<Self, String> {
        [
            Self::Base,
            Self::Update,
            Self::Dlc,
            Self::StandaloneUpdate,
            Self::Unknown,
        ]
        .get(value as usize)
        .copied()
        .ctx("Unsupported NX snapshot type")
    }
    pub fn as_u8(self) -> u8 {
        self as u8
    }
    pub fn is_update(self) -> bool {
        matches!(self, Self::Update | Self::StandaloneUpdate)
    }
    pub fn label(self) -> &'static str {
        ["Base", "Update", "DLC", "Standalone Update", "Unknown"][self as usize]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NxCodec {
    Raw,
    Zstd,
}

#[derive(Debug, Clone)]
pub struct NxApplicationInfo {
    pub id: u64,
    pub platform: NxPlatform,
    pub flags: u8,
    pub first_program: u32,
    pub program_count: u32,
    pub first_snapshot: u32,
    pub snapshot_count: u32,
    pub title: Option<String>,
    pub publisher: Option<String>,
    pub metadata_snapshot: Option<u32>,
    pub required_firmware: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct NxProgramInfo {
    pub id: u64,
    pub application_index: u32,
    pub kind: u8,
    pub flags: u8,
    pub content_id: [u8; 16],
    pub first_snapshot: u32,
    pub snapshot_count: u32,
}

#[derive(Debug, Clone)]
pub struct NxDependencyInfo {
    pub kind: u8,
    pub target_identity: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct NxSnapshotInfo {
    pub application_index: u32,
    pub program_index: Option<u32>,
    pub kind: NxSnapshotKind,
    pub flags: u8,
    pub numeric_version: u32,
    pub root_directory: u32,
    pub logical_size: u64,
    pub display_version: Option<String>,
    pub content_id: [u8; 16],
    pub first_dependency: u32,
    pub dependency_count: u32,
    pub identity: [u8; 32],
    pub build_id: [u8; 32],
    pub required_firmware: Option<u32>,
    pub is_tree: bool,
    pub has_exefs: bool,
    pub has_romfs: bool,
    pub file_count: usize,
}

impl NxSnapshotInfo {
    pub fn addon_title_id(&self) -> Option<u64> {
        ((self.flags & 2) != 0)
            .then(|| u64::from_le_bytes(self.content_id[..8].try_into().unwrap()))
    }
}

#[derive(Debug, Clone)]
pub struct NxSourceResourceInfo {
    pub application_index: u32,
    pub kind: u32,
    pub root_directory: u32,
}

#[derive(Debug, Clone)]
struct NxHeader {
    major: u16,
    minor: u16,
    archive_size: u64,
    catalog_offset: u64,
    catalog_size: u64,
    media_offset: u64,
    media_size: u64,
    data_offset: u64,
    data_size: u64,
    manifest_offset: u64,
    manifest_size: u64,
    index_offset: u64,
    block_count: u64,
    integrity_offset: u64,
    integrity_size: u64,
    catalog_sha256: [u8; 32],
    manifest_sha256: [u8; 32],
    index_sha256: [u8; 32],
    generation: u64,
    raw: [u8; HEADER_SIZE],
}

impl Default for NxHeader {
    fn default() -> Self {
        Self {
            major: 0,
            minor: 2,
            archive_size: 0,
            catalog_offset: 0,
            catalog_size: 0,
            media_offset: 0,
            media_size: 0,
            data_offset: 0,
            data_size: 0,
            manifest_offset: 0,
            manifest_size: 0,
            index_offset: 0,
            block_count: 0,
            integrity_offset: 0,
            integrity_size: 0,
            catalog_sha256: [0; 32],
            manifest_sha256: [0; 32],
            index_sha256: [0; 32],
            generation: 1,
            raw: [0; HEADER_SIZE],
        }
    }
}

#[derive(Debug, Clone)]
struct MediaRecord {
    kind: u16,
    stored_size: u64,
    offset: u64,
    sha256: [u8; 32],
}

#[derive(Debug, Clone)]
struct DirRecord {
    first_entry: u32,
    entry_count: u32,
}

#[derive(Debug, Clone)]
struct FileRecord {
    logical_size: u64,
    first_block_ref: u32,
    block_count: u32,
    chunk_log2: u8,
    sha256: [u8; 32],
}

#[derive(Debug, Clone)]
struct EntryRecord {
    name_offset: u64,
    name_len: u32,
    target_index: u32,
    kind: u8,
}

#[derive(Debug, Clone)]
struct BlockRecord {
    offset: u64,
    stored_size: u32,
    logical_size: u32,
    codec: NxCodec,
    first_check: u32,
}

#[derive(Debug, Clone)]
struct ExtensionRecord {
    type_id: u32,
    flags: u32,
    owner_kind: u16,
    owner_index: u32,
    offset: u64,
    size: u64,
}

#[derive(Default)]
pub struct NxArchive {
    path: PathBuf,
    file_size: u64,
    header: NxHeader,
    applications: Vec<NxApplicationInfo>,
    programs: Vec<NxProgramInfo>,
    snapshots: Vec<NxSnapshotInfo>,
    dependencies: Vec<NxDependencyInfo>,
    source_resources: Vec<NxSourceResourceInfo>,
    extra_files_root: Option<u32>,
    media: Vec<MediaRecord>,
    dirs: Vec<DirRecord>,
    files: Vec<FileRecord>,
    entries: Vec<EntryRecord>,
    block_refs: Vec<u32>,
    path_pool: Vec<u8>,
    blocks: Vec<BlockRecord>,
    integrity: Vec<u32>,
}

fn align_up(value: u64, align: u64) -> Result<u64, String> {
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value.checked_add(align - rem).ctx("align overflow")
    }
}

fn read_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<(), String> {
    file.seek(SeekFrom::Start(offset)).ctx("seek")?;
    file.read_exact(buf).ctx("read")
}

fn verify_zero_gap(
    file: &mut File,
    start: u64,
    end: u64,
    mut hasher: Option<&mut Sha256>,
) -> Result<(), String> {
    (end >= start).or_err("negative padding gap")?;
    let (mut buf, mut pos) = ([0u8; 4096], start);
    while pos < end {
        let take = ((end - pos) as usize).min(4096);
        read_at(file, pos, &mut buf[..take])?;
        if let Some(ref mut sha) = hasher {
            sha.update(&buf[..take]);
        }
        all_zero(&buf[..take]).or_err("non-zero alignment padding")?;
        pos += take as u64;
    }
    Ok(())
}

fn step_region(file: &mut File, cursor: u64, size: u64, next_offset: u64) -> Result<u64, String> {
    let end = cursor.checked_add(size).ctx("region overflow")?;
    let aligned = align_up(end, 16)?;
    (next_offset == aligned).or_err("NX region misaligned or out of order")?;
    verify_zero_gap(file, end, aligned, None)?;
    Ok(aligned)
}

fn hash_file_range(
    file: &mut File,
    mut pos: u64,
    mut remaining: u64,
    hasher: &mut Sha256,
) -> Result<(), String> {
    let mut buf = vec![0u8; IO_BUF_SIZE];
    while remaining > 0 {
        let take = remaining.min(IO_BUF_SIZE as u64) as usize;
        read_at(file, pos, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        pos += take as u64;
        remaining -= take as u64;
    }
    Ok(())
}

fn verify_zero_slice(buf: &[u8], start: u64, end: u64) -> Result<(), String> {
    (end >= start).or_err("negative padding")?;
    all_zero(buf.get(start as usize..end as usize).ctx("padding OOB")?).or_err("non-zero padding")
}

fn check_strictly_sorted<K: Ord>(prev: &mut Option<K>, key: K, msg: &str) -> Result<(), String> {
    if let Some(previous) = prev.as_ref() {
        (previous < &key).or_err(msg)?;
    }
    *prev = Some(key);
    Ok(())
}

fn advance_partition(
    cursor: &mut u64,
    first: u32,
    count: u32,
    total: usize,
    msg: &str,
) -> Result<(), String> {
    (first as u64 == *cursor).or_err(msg)?;
    *cursor = cursor.checked_add(count as u64).ctx("partition overflow")?;
    (*cursor <= total as u64).or_err(msg)
}

fn place_table(
    cursor: &mut u64,
    offset: u64,
    count: usize,
    elem_size: usize,
    align: u64,
    total: u64,
) -> Result<(u64, u64), String> {
    if count == 0 {
        (offset == 0).or_err("empty table must have offset 0")?;
        return Ok((*cursor, *cursor));
    }
    let gap_start = *cursor;
    let expected = align_up(*cursor, align)?;
    (offset == expected).or_err("invalid table offset")?;
    let table_bytes = (count as u64)
        .checked_mul(elem_size as u64)
        .ctx("table overflow")?;
    *cursor = expected
        .checked_add(table_bytes)
        .ctx("table end overflow")?;
    (*cursor <= total).or_err("table OOB")?;
    Ok((gap_start, expected))
}

fn stream_table(
    file: &mut File,
    offset: u64,
    count: usize,
    record_size: usize,
    hasher: &mut Sha256,
    buf: &mut Vec<u8>,
    mut on_record: impl FnMut(&mut Bin<'_>) -> Result<(), String>,
) -> Result<(), String> {
    if count == 0 {
        return Ok(());
    }
    let per_batch = (IO_BUF_SIZE / record_size).max(1);
    buf.resize(per_batch * record_size, 0);
    let (mut done, mut pos) = (0, offset);
    while done < count {
        let batch = (count - done).min(per_batch);
        let bytes = batch * record_size;
        read_at(file, pos, &mut buf[..bytes])?;
        hasher.update(&buf[..bytes]);
        pos += bytes as u64;
        for idx in 0..batch {
            on_record(&mut Bin::new(
                &buf[idx * record_size..(idx + 1) * record_size],
            ))?;
        }
        done += batch;
    }
    Ok(())
}

fn record_cursor(buf: &[u8], base_offset: u64, index: usize, record_size: usize) -> Bin<'_> {
    let start = base_offset as usize + index * record_size;
    Bin::new(&buf[start..start + record_size])
}

#[derive(Debug)]
enum HeaderValidationError {
    Unsupported(String),
    Recoverable(String),
}

fn parse_header_page(page: &[u8], slot_label: &str) -> Result<NxHeader, String> {
    (page.len() == HEADER_PAGE_SIZE).or_err("short header page")?;
    let header_bytes = &page[..HEADER_SIZE];
    let mut cursor = Bin::new(header_bytes);
    cursor.magic(b"NXAR", &format!("{slot_label}: invalid magic"))?;
    let (major, minor) = (cursor.u16()?, cursor.u16()?);
    cursor.take(8)?;
    let [
        archive_size,
        catalog_offset,
        catalog_size,
        media_offset,
        media_size,
        data_offset,
        data_size,
    ] = cursor.u64s()?;
    let [
        manifest_offset,
        manifest_size,
        index_offset,
        block_count,
        integrity_offset,
        integrity_size,
    ] = cursor.u64s()?;
    let (catalog_sha256, manifest_sha256, index_sha256) =
        (cursor.arr()?, cursor.arr()?, cursor.arr()?);
    let generation = cursor.u64()?;
    cursor.take(28)?;
    (crc32c(&header_bytes[..252]) == cursor.u32()?)
        .or_err(&format!("{slot_label}: CRC mismatch"))?;
    all_zero(&page[HEADER_SIZE..]).or_err(&format!("{slot_label}: non-zero page padding"))?;
    Ok(NxHeader {
        major,
        minor,
        archive_size,
        catalog_offset,
        catalog_size,
        media_offset,
        media_size,
        data_offset,
        data_size,
        manifest_offset,
        manifest_size,
        index_offset,
        block_count,
        integrity_offset,
        integrity_size,
        catalog_sha256,
        manifest_sha256,
        index_sha256,
        generation,
        raw: header_bytes.try_into().unwrap(),
    })
}

fn validate_header(header: &NxHeader, file_size: u64) -> Result<(), HeaderValidationError> {
    let header_size = le_u32(&header.raw, 8);
    let req_features = u16::from_le_bytes([header.raw[12], header.raw[13]]);
    let opt_features = u16::from_le_bytes([header.raw[14], header.raw[15]]);
    if header.major != 0 || (header.minor != 2 && header.minor != 3) {
        return Err(HeaderValidationError::Unsupported(format!(
            "unsupported NX version ({},{})",
            header.major, header.minor
        )));
    }
    if header_size != HEADER_SIZE as u32 || req_features != 1 || opt_features != 0 {
        return Err(HeaderValidationError::Unsupported(
            "unsupported NX header size or feature flags".into(),
        ));
    }
    if header.archive_size > i64::MAX as u64 || header.archive_size > file_size {
        return Err(HeaderValidationError::Recoverable(
            "truncated or oversized NX archive".into(),
        ));
    }
    if le_u32(&header.raw, 224) != CHECK_SLICE_SIZE || !all_zero(&header.raw[228..252]) {
        return Err(HeaderValidationError::Recoverable(
            "invalid check_size or reserved header bytes".into(),
        ));
    }
    Ok(())
}

fn read_string_ref(
    pool: &[u8],
    offset: u32,
    len: u32,
    max_len: usize,
    required: bool,
) -> Result<Option<String>, String> {
    if offset == ABSENT_INDEX && len == 0 {
        (!required).or_err("missing required string")?;
        return Ok(None);
    }
    (offset != ABSENT_INDEX && len > 0 && len as usize <= max_len).or_err("invalid string ref")?;
    let end = (offset as usize)
        .checked_add(len as usize)
        .ctx("string overflow")?;
    let bytes = pool.get(offset as usize..end).ctx("string OOB")?;
    (!bytes.contains(&0)).or_err("NUL in string")?;
    Ok(Some(
        std::str::from_utf8(bytes).ctx("invalid UTF-8")?.into(),
    ))
}

fn validate_lang_tag(tag: &str) -> Result<(), String> {
    (1..=63).contains(&tag.len()).or_err("bad language tag")?;
    let mut subtag_len = 0usize;
    for byte in tag.bytes() {
        if byte == b'-' {
            (1..=8)
                .contains(&subtag_len)
                .or_err("bad language subtag")?;
            subtag_len = 0;
        } else if byte.is_ascii_lowercase() || byte.is_ascii_digit() {
            subtag_len += 1;
            (subtag_len <= 8).or_err("language subtag too long")?;
        } else {
            return Err(format!("invalid BCP 47 tag: {tag:?}"));
        }
    }
    (subtag_len > 0).or_err("trailing '-' in language tag")
}

fn validate_zstd_frame(frame: &[u8], expected_len: usize) -> Result<(), String> {
    (frame.len() >= 6 && frame[..4] == [0x28, 0xB5, 0x2F, 0xFD]).or_err("bad Zstd frame")?;
    let fhd = frame[4];
    ((fhd & 0x1B) == 0).or_err("unsupported Zstd frame flags")?;
    let (single_segment, fcs_flag) = ((fhd & 0x20) != 0, (fhd >> 6) & 3);
    let mut cursor = Bin::new(&frame[5..]);
    if !single_segment {
        let window_desc = cursor.u8()?;
        let base = 1u64
            .checked_shl(10 + (window_desc >> 3) as u32)
            .ctx("Zstd window overflow")?;
        (base + (base >> 3) * (window_desc & 7) as u64 <= MAX_BLOCK_LOGICAL as u64)
            .or_err("Zstd window > 1 MiB")?;
    }
    let content_size = match (single_segment, fcs_flag) {
        (true, 0) => u64::from(cursor.u8()?),
        (false, 0) => return Err("Zstd frame missing content size".into()),
        (_, 1) => u64::from(cursor.u16()?) + 256,
        (_, 2) => u64::from(cursor.u32()?),
        _ => cursor.u64()?,
    };
    (content_size == expected_len as u64).or_err("Zstd FCS mismatch")
}

fn read_block<'a>(
    src: &mut File,
    block: &BlockRecord,
    raw_buf: &'a mut Vec<u8>,
    dec_buf: &'a mut Vec<u8>,
    dctx: &mut zstd::zstd_safe::DCtx<'_>,
) -> Result<&'a [u8], String> {
    raw_buf.resize(block.stored_size as usize, 0);
    read_at(src, block.offset, raw_buf)?;
    if block.codec == NxCodec::Raw {
        return Ok(raw_buf);
    }
    let expected = block.logical_size as usize;
    validate_zstd_frame(raw_buf, expected)?;
    let frame_len =
        zstd::zstd_safe::find_frame_compressed_size(raw_buf).map_err(|_| "bad Zstd frame")?;
    (frame_len == raw_buf.len()).or_err("trailing/concatenated Zstd frames")?;
    dec_buf.resize(expected, 0);
    dctx.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(20))
        .map_err(|_| "Zstd param")?;
    let decoded = dctx
        .decompress(dec_buf, raw_buf)
        .map_err(|code| zstd::zstd_safe::get_error_name(code))?;
    (decoded == expected).or_err("Zstd decoded length mismatch")?;
    Ok(dec_buf)
}

fn verify_block_crcs(
    data: &[u8],
    integrity: &[u32],
    first_check: u32,
    block_idx: usize,
) -> Result<(), String> {
    let start = first_check as usize;
    let end = start
        .checked_add(data.len().div_ceil(CHECK_SLICE_SIZE as usize))
        .ctx("crc overflow")?;
    for (slice_idx, &expected_crc) in integrity
        .get(start..end)
        .ctx("integrity OOB")?
        .iter()
        .enumerate()
    {
        let lo = slice_idx * CHECK_SLICE_SIZE as usize;
        let hi = (lo + CHECK_SLICE_SIZE as usize).min(data.len());
        (crc32c(&data[lo..hi]) == expected_crc).or_err(&format!(
            "CRC-32C mismatch blk {block_idx} slice {slice_idx}"
        ))?;
    }
    Ok(())
}

struct NxFileReader<'a> {
    archive: &'a NxArchive,
    src: File,
    file_idx: usize,
    logical_size: u64,
    chunk_size: u64,
    pos: u64,
    cache: VecDeque<(u32, Vec<u8>)>,
    raw_buf: Vec<u8>,
    dctx: zstd::zstd_safe::DCtx<'static>,
}

impl<'a> NxFileReader<'a> {
    fn open(archive: &'a NxArchive, file_idx: usize) -> Result<Self, String> {
        let rec = archive.files.get(file_idx).ctx("NX file index OOB")?;
        Ok(Self {
            archive,
            src: File::open(&archive.path).ctx("open")?,
            file_idx,
            logical_size: rec.logical_size,
            chunk_size: 1u64 << rec.chunk_log2,
            pos: 0,
            cache: VecDeque::with_capacity(8),
            raw_buf: Vec::new(),
            dctx: zstd::zstd_safe::DCtx::create(),
        })
    }

    fn load_block(&mut self, block_offset: usize) -> Result<&[u8], String> {
        let block_id = self.archive.block_refs
            [self.archive.files[self.file_idx].first_block_ref as usize + block_offset];
        if let Some(pos) = self.cache.iter().position(|(id, _)| *id == block_id) {
            let entry = self.cache.remove(pos).unwrap();
            self.cache.push_front(entry);
            return Ok(&self.cache[0].1);
        }
        let block = &self.archive.blocks[block_id as usize];
        let mut dec_buf = Vec::new();
        let data = read_block(
            &mut self.src,
            block,
            &mut self.raw_buf,
            &mut dec_buf,
            &mut self.dctx,
        )?;
        verify_block_crcs(
            data,
            &self.archive.integrity,
            block.first_check,
            block_id as usize,
        )?;
        let owned = if block.codec == NxCodec::Raw {
            self.raw_buf.clone()
        } else {
            dec_buf
        };
        if self.cache.len() >= 8 {
            self.cache.pop_back();
        }
        self.cache.push_front((block_id, owned));
        Ok(&self.cache[0].1)
    }
}

impl Read for NxFileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.logical_size {
            return Ok(0);
        }
        let block_offset = (self.pos / self.chunk_size) as usize;
        let in_block = (self.pos % self.chunk_size) as usize;
        let remaining = (self.logical_size - self.pos) as usize;
        let block = self
            .load_block(block_offset)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let take = buf
            .len()
            .min(block.len().saturating_sub(in_block))
            .min(remaining);
        buf[..take].copy_from_slice(&block[in_block..in_block + take]);
        self.pos += take as u64;
        Ok(take)
    }
}

impl Seek for NxFileReader<'_> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = match style {
            SeekFrom::Start(offset) => offset as i128,
            SeekFrom::Current(delta) => self.pos as i128 + delta as i128,
            SeekFrom::End(delta) => self.logical_size as i128 + delta as i128,
        };
        if next < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

struct ExtractProgressCtx<'a, L: FnMut(String), P: FnMut(ProgressEvent)> {
    cancelled: &'a AtomicBool,
    done_bytes: u64,
    total_bytes: u64,
    last_emit: Instant,
    log: &'a mut L,
    on_progress: &'a mut P,
}

impl<L: FnMut(String), P: FnMut(ProgressEvent)> ExtractProgressCtx<'_, L, P> {
    fn check_cancelled(&self) -> Result<(), String> {
        (!self.cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")
    }

    fn emit(&mut self, stage: &str, current: impl Into<String>, force: bool) {
        if force || self.last_emit.elapsed() >= PROGRESS_INTERVAL {
            (self.on_progress)(ProgressEvent::bytes(
                stage,
                self.done_bytes,
                self.total_bytes.max(self.done_bytes),
                current,
            ));
            self.last_emit = Instant::now();
        }
    }
}

struct TreeExtractBuf<'a> {
    src: &'a mut File,
    verify: bool,
    raw_buf: Vec<u8>,
    dec_buf: Vec<u8>,
    dctx: zstd::zstd_safe::DCtx<'static>,
    extracted_files: usize,
}

type ManifestTables = (
    Vec<DirRecord>,
    Vec<FileRecord>,
    Vec<EntryRecord>,
    Vec<u32>,
    Vec<u8>,
);

fn find_exefs_section<R: Read + Seek>(nca: &mut Nca<R>) -> Result<Option<(usize, u64)>, String> {
    let mut fallback = None;
    for idx in 0..4 {
        if !nca.header().fs_headers[idx]
            .as_ref()
            .is_some_and(|hdr| hdr.fs_type == FsType::PartitionFs)
        {
            continue;
        }
        let pfs = nca.open_pfs0_section(idx)?;
        let entries = pfs.entries();
        if !entries.is_empty()
            && entries
                .iter()
                .all(|entry| matches!(entry.name.as_str(), "NintendoLogo.png" | "StartupMovie.gif"))
        {
            continue;
        }
        let total_size: u64 = entries.iter().map(|entry| entry.size).sum();
        if entries
            .iter()
            .any(|entry| matches!(entry.name.as_str(), "main" | "main.npdm"))
        {
            return Ok(Some((idx, total_size)));
        }
        fallback.get_or_insert((idx, total_size));
    }
    Ok(fallback)
}

fn find_romfs_section<R: Read + Seek>(nca: &Nca<R>) -> Option<usize> {
    (0..4).find(|&idx| {
        nca.header().fs_headers[idx]
            .as_ref()
            .is_some_and(|hdr| hdr.fs_type == FsType::RomFs)
    })
}

fn extract_romfs_stream<R: Read + Seek, L: FnMut(String), P: FnMut(ProgressEvent)>(
    romfs: &mut RomFs<R>,
    out_dir: &Path,
    stage: &str,
    part_label: &str,
    note_tag: &str,
    ctx: &mut ExtractProgressCtx<'_, L, P>,
) -> Result<(usize, u64), String> {
    let (file_count, total_bytes) = (romfs.files().len(), romfs.total_bytes());
    let mut running = 0u64;
    let prefix_bytes: Vec<u64> = romfs
        .files()
        .iter()
        .map(|file| {
            let offset = running;
            running = running.saturating_add(file.data_size);
            offset
        })
        .collect();
    (ctx.log)(format!(
        "  [{part_label}] {file_count} files ({}{note_tag})",
        format_size(total_bytes)
    ));
    let (base_done, grand_total) = (ctx.done_bytes, ctx.total_bytes);
    let mut partition_log = PartitionLog::new(part_label, file_count, total_bytes);
    let mut on_romfs_progress = |ev: ProgressEvent| {
        let cur = prefix_bytes
            .get(ev.completed)
            .map_or(total_bytes, |off| off.saturating_add(ev.current_bytes));
        let overall = base_done.saturating_add(cur);
        let display = if ev.current.is_empty() {
            String::new()
        } else {
            format!("{part_label}/{}", ev.current)
        };
        (ctx.on_progress)(ProgressEvent::bytes(
            &ev.stage,
            overall,
            grand_total.max(overall),
            display,
        ));
    };
    let (done_files, done_bytes) = romfs.extract_all_with_callback(
        out_dir,
        stage,
        ctx.cancelled,
        &mut on_romfs_progress,
        &mut |rel, size, _, _| {
            partition_log.record(&format!("{part_label}/{rel}"), size, false, "", ctx.log);
        },
    )?;
    ctx.done_bytes = base_done.saturating_add(done_bytes);
    ctx.last_emit = Instant::now();
    partition_log.finish("", ctx.log);
    Ok((done_files, done_bytes))
}

type NativeAppPlan = (Vec<(Option<u32>, usize)>, BTreeMap<u64, usize>);

impl NxArchive {
    pub fn is_nx_file(path: &Path) -> bool {
        let mut magic = [0u8; 4];
        File::open(path)
            .is_ok_and(|mut file| file.read_exact(&mut magic).is_ok() && &magic == b"NXAR")
    }

    pub fn open(path: &Path) -> Result<Self, String> {
        let mut file =
            File::open(path).map_err(|err| format!("Failed to open {}: {err}", path.display()))?;
        let file_size = file.metadata().ctx("stat")?.len();
        (file_size >= HEADER_AREA_SIZE).or_err("File too small to be an NX archive")?;
        let (mut page_a, mut page_b) = (vec![0u8; HEADER_PAGE_SIZE], vec![0u8; HEADER_PAGE_SIZE]);
        let slot_a =
            read_at(&mut file, 0, &mut page_a).and_then(|()| parse_header_page(&page_a, "slot A"));
        let slot_b = read_at(&mut file, HEADER_PAGE_SIZE as u64, &mut page_b)
            .and_then(|()| parse_header_page(&page_b, "slot B"));
        let candidates = match (slot_a, slot_b) {
            (Err(err_a), Err(err_b)) => {
                return Err(format!("No valid NX header slot ({err_a}; {err_b})"));
            }
            (Ok(a), Err(_)) => vec![a],
            (Err(_), Ok(b)) => vec![b],
            (Ok(a), Ok(b)) if a.generation == b.generation => {
                (a.raw == b.raw).or_err("Conflicting NX header slots with identical generation")?;
                vec![a]
            }
            (Ok(a), Ok(b)) if a.generation > b.generation => vec![a, b],
            (Ok(a), Ok(b)) => vec![b, a],
        };
        let mut first_err = None;
        for header in candidates {
            match validate_header(&header, file_size) {
                Err(HeaderValidationError::Unsupported(err)) => return Err(err),
                Err(HeaderValidationError::Recoverable(err)) => {
                    first_err.get_or_insert(err);
                    continue;
                }
                Ok(()) => {}
            }
            match Self::mount(path, &mut file, file_size, header) {
                Ok(archive) => return Ok(archive),
                Err(err) => {
                    first_err.get_or_insert(err);
                }
            }
        }
        Err(first_err.unwrap_or_else(|| "No valid NX header slot".into()))
    }

    fn mount(path: &Path, file: &mut File, file_size: u64, hdr: NxHeader) -> Result<Self, String> {
        let has_blocks = hdr.block_count > 0;
        let has_media = hdr.media_offset != 0 || hdr.media_size != 0;
        if has_blocks {
            (hdr.block_count <= u32::MAX as u64
                && hdr.data_offset == HEADER_AREA_SIZE
                && hdr.data_size > 0)
                .or_err("Invalid NX data/block bounds")?;
            (hdr.index_offset.is_multiple_of(16) && hdr.integrity_offset.is_multiple_of(16))
                .or_err("Unaligned index/integrity")?;
        } else {
            [
                hdr.data_offset,
                hdr.data_size,
                hdr.index_offset,
                hdr.integrity_offset,
                hdr.integrity_size,
            ]
            .iter()
            .all(|&val| val == 0)
            .or_err("0-block archive has non-zero block fields")?;
        }
        (!has_media
            || (hdr.media_offset.is_multiple_of(16)
                && (32..=4u64 << 30).contains(&hdr.media_size)))
        .or_err("Invalid NX media bounds")?;
        (hdr.catalog_offset.is_multiple_of(16) && (128..=16u64 << 20).contains(&hdr.catalog_size))
            .or_err("Invalid NX catalog bounds")?;
        (hdr.manifest_offset.is_multiple_of(16) && (96..=4u64 << 30).contains(&hdr.manifest_size))
            .or_err("Invalid NX manifest bounds")?;

        let data_end = if has_blocks {
            hdr.data_offset
                .checked_add(hdr.data_size)
                .ctx("data_end overflow")?
        } else {
            HEADER_AREA_SIZE
        };
        let tail_start = if has_media {
            hdr.media_offset
        } else {
            hdr.catalog_offset
        };
        (tail_start >= align_up(data_end, 16)? && tail_start.is_multiple_of(16))
            .or_err("NX metadata tail overlaps data")?;

        let mut cursor = if has_media {
            step_region(file, tail_start, hdr.media_size, hdr.catalog_offset)?
        } else {
            tail_start
        };
        cursor = step_region(file, cursor, hdr.catalog_size, hdr.manifest_offset)?;
        let declared_end = if has_blocks {
            cursor = step_region(file, cursor, hdr.manifest_size, hdr.index_offset)?;
            cursor = step_region(
                file,
                cursor,
                hdr.block_count.checked_mul(24).ctx("idx overflow")?,
                hdr.integrity_offset,
            )?;
            hdr.integrity_size
                .is_multiple_of(4)
                .or_err("NX integrity_size not multiple of 4")?;
            cursor
                .checked_add(hdr.integrity_size)
                .ctx("integrity end overflow")?
        } else {
            cursor
                .checked_add(hdr.manifest_size)
                .ctx("manifest end overflow")?
        };
        (declared_end == hdr.archive_size && declared_end <= file_size)
            .or_err("NX archive_size mismatch")?;

        let mut catalog_bytes = vec![0u8; hdr.catalog_size as usize];
        read_at(file, hdr.catalog_offset, &mut catalog_bytes)?;
        (Sha256::digest(&catalog_bytes).as_slice() == hdr.catalog_sha256)
            .or_err("NX catalog SHA-256 mismatch")?;

        let media = if has_media {
            parse_media(file, hdr.media_offset, hdr.media_size)?
        } else {
            Vec::new()
        };
        let (blocks, integrity) = if has_blocks {
            read_blocks_and_integrity(file, &hdr, data_end)?
        } else {
            (hdr.index_sha256 == EMPTY_SHA256).or_err("NX index_sha256 mismatch for 0 blocks")?;
            (Vec::new(), Vec::new())
        };
        let (dirs, files, entries, block_refs, path_pool) = read_manifest(file, &hdr, &blocks)?;
        let mut catalog = parse_catalog(&catalog_bytes, &hdr, &media, dirs.len())?;
        drop(catalog_bytes);
        validate_trees(&mut catalog, &dirs, &files, &entries, &path_pool)?;

        let mut archive = Self {
            path: path.to_path_buf(),
            file_size,
            header: hdr,
            applications: catalog.apps,
            programs: catalog.progs,
            snapshots: catalog.snaps,
            dependencies: catalog.deps,
            source_resources: catalog.src_resources,
            extra_files_root: catalog.extra_root,
            media,
            dirs,
            files,
            entries,
            block_refs,
            path_pool,
            blocks,
            integrity,
        };
        for snap_idx in 0..archive.snapshots.len() {
            if !archive.snapshots[snap_idx].is_tree
                && archive.probe_cnmt(&archive.snapshots[snap_idx])?.is_none()
            {
                archive.snapshots[snap_idx].is_tree = true;
            }
        }
        Ok(archive)
    }

    pub fn version(&self) -> (u16, u16) {
        (self.header.major, self.header.minor)
    }
    pub fn generation(&self) -> u64 {
        self.header.generation
    }
    pub fn file_size(&self) -> u64 {
        self.file_size
    }
    pub fn applications(&self) -> &[NxApplicationInfo] {
        &self.applications
    }
    pub fn programs(&self) -> &[NxProgramInfo] {
        &self.programs
    }
    pub fn snapshots(&self) -> &[NxSnapshotInfo] {
        &self.snapshots
    }
    pub fn source_resources(&self) -> &[NxSourceResourceInfo] {
        &self.source_resources
    }
    pub fn has_extra_files(&self) -> bool {
        self.extra_files_root.is_some()
    }
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }
    pub fn has_native_snapshots(&self) -> bool {
        self.snapshots.iter().any(|snap| !snap.is_tree)
    }
    pub fn has_tree_snapshots(&self) -> bool {
        self.snapshots.iter().any(|snap| snap.is_tree)
    }

    pub fn verify_full(&self) -> Result<(), String> {
        let mut file = File::open(&self.path).ctx("open")?;
        for (media_idx, media) in self.media.iter().enumerate() {
            let mut buf = vec![0u8; media.stored_size as usize];
            read_at(&mut file, self.header.media_offset + media.offset, &mut buf)?;
            (Sha256::digest(&buf).as_slice() == media.sha256)
                .or_err(&format!("NX media {media_idx} SHA mismatch"))?;
        }
        let (mut raw_buf, mut dec_buf) = (Vec::new(), Vec::new());
        let mut verified = vec![false; self.blocks.len()];
        let mut dctx = zstd::zstd_safe::DCtx::create();
        for (file_idx, rec) in self.files.iter().enumerate() {
            let (mut hasher, mut remaining) = (Sha256::new(), rec.logical_size);
            for ref_idx in 0..rec.block_count as usize {
                let block_idx = self.block_refs[rec.first_block_ref as usize + ref_idx] as usize;
                let block = &self.blocks[block_idx];
                let data = read_block(&mut file, block, &mut raw_buf, &mut dec_buf, &mut dctx)?;
                if !verified[block_idx] {
                    verify_block_crcs(data, &self.integrity, block.first_check, block_idx)?;
                    verified[block_idx] = true;
                }
                (data.len() as u64 <= remaining).or_err("block overflows logical_size")?;
                hasher.update(data);
                remaining -= data.len() as u64;
            }
            (remaining == 0 && hasher.finalize().as_slice() == rec.sha256)
                .or_err(&format!("NX file {file_idx} SHA mismatch"))?;
        }
        for (block_idx, block) in self
            .blocks
            .iter()
            .enumerate()
            .filter(|(idx, _)| !verified[*idx])
        {
            let data = read_block(&mut file, block, &mut raw_buf, &mut dec_buf, &mut dctx)?;
            verify_block_crcs(data, &self.integrity, block.first_check, block_idx)?;
        }
        Ok(())
    }

    fn program_root(&self, app_root: &Path, app_idx: usize, prog_idx: Option<u32>) -> PathBuf {
        let app = &self.applications[app_idx];
        let primary = (app.program_count > 0).then_some(app.first_program);
        match prog_idx {
            Some(idx) if app.program_count > 1 && Some(idx) != primary => app_root
                .join("programs")
                .join(format!("{:016X}", self.programs[idx as usize].id)),
            _ => app_root.to_path_buf(),
        }
    }

    fn app_root(&self, out_dir: &Path, app_idx: usize, id_counts: &HashMap<u64, usize>) -> PathBuf {
        if self.applications.len() <= 1 {
            return out_dir.to_path_buf();
        }
        let app = &self.applications[app_idx];
        if id_counts.get(&app.id).copied().unwrap_or(0) > 1 {
            out_dir.join(format!("{:016X}_p{}", app.id, app.platform.as_u8()))
        } else {
            out_dir.join(format!("{:016X}", app.id))
        }
    }

    fn app_id_counts(&self) -> HashMap<u64, usize> {
        let mut counts = HashMap::new();
        for app in &self.applications {
            *counts.entry(app.id).or_default() += 1;
        }
        counts
    }

    pub fn snapshot_destinations(&self, out_dir: &Path) -> Vec<PathBuf> {
        if self.applications.len() == 1
            && self.snapshots.len() == 1
            && self.snapshots[0].kind == NxSnapshotKind::Base
        {
            return vec![out_dir.to_path_buf()];
        }
        let id_counts = self.app_id_counts();
        self.snapshots
            .iter()
            .map(|snap| {
                let app_idx = snap.application_index as usize;
                let root = self.app_root(out_dir, app_idx, &id_counts);
                let app = &self.applications[app_idx];
                let primary = (app.program_count > 0).then_some(app.first_program);
                let prog_dir = self.program_root(&root, app_idx, snap.program_index);
                match snap.kind {
                    NxSnapshotKind::Base
                        if app.program_count > 1 && snap.program_index != primary =>
                    {
                        prog_dir
                    }
                    NxSnapshotKind::Base => root.join("base"),
                    NxSnapshotKind::Update | NxSnapshotKind::StandaloneUpdate => prog_dir
                        .join("updates")
                        .join(snap.numeric_version.to_string()),
                    NxSnapshotKind::Dlc => root
                        .join("dlc")
                        .join(format!("{:016X}", snap.addon_title_id().unwrap_or(app.id)))
                        .join(snap.numeric_version.to_string()),
                    NxSnapshotKind::Unknown => prog_dir
                        .join("unknown")
                        .join(snap.numeric_version.to_string()),
                }
            })
            .collect()
    }

    fn nca_map(&self, root_dir: u32) -> HashMap<String, usize> {
        let dir = &self.dirs[root_dir as usize];
        (dir.first_entry..dir.first_entry + dir.entry_count)
            .filter_map(|entry_idx| {
                let entry = &self.entries[entry_idx as usize];
                (entry.kind == 2)
                    .then(|| self.entry_name(entry).to_ascii_lowercase())
                    .filter(|name| name.ends_with(".nca"))
                    .map(|name| (name, entry.target_index as usize))
            })
            .collect()
    }

    fn probe_cnmt(&self, snap: &NxSnapshotInfo) -> Result<Option<Cnmt>, String> {
        let nca_files = self.nca_map(snap.root_directory);
        let probe_file = |file_idx: usize| -> Result<Option<Cnmt>, String> {
            if self.files[file_idx].logical_size < 0xC00 {
                return Ok(None);
            }
            let mut reader = NxFileReader::open(self, file_idx)?;
            let mut magic = [0u8; 4];
            reader
                .seek(SeekFrom::Start(0x200))
                .and_then(|_| reader.read_exact(&mut magic))
                .ctx("read NCA")?;
            if &magic != b"DNCA" {
                return Ok(None);
            }
            reader.seek(SeekFrom::Start(0)).ctx("rewind DNCA")?;
            let mut nca = Nca::open_decrypted(reader)?;
            if nca.header().content_type == NcaContentType::Meta {
                nca.read_cnmt().map(Some)
            } else {
                Ok(None)
            }
        };
        let mut checked = HashSet::new();
        if snap.content_id != [0u8; 16] {
            let hex_id = hex_lower(&snap.content_id);
            for candidate in [format!("{hex_id}.nca"), format!("{hex_id}.cnmt.nca")] {
                if let Some(&file_idx) = nca_files.get(&candidate) {
                    checked.insert(file_idx);
                    if let Some(cnmt) = probe_file(file_idx)? {
                        return Ok(Some(cnmt));
                    }
                }
            }
        }
        let mut remaining: Vec<_> = nca_files
            .iter()
            .filter(|(_, idx)| !checked.contains(*idx))
            .collect();
        remaining.sort_by_key(|(name, _)| *name);
        for (_, &file_idx) in remaining {
            if let Some(cnmt) = probe_file(file_idx)? {
                return Ok(Some(cnmt));
            }
        }
        Ok(None)
    }

    fn read_cnmt(&self, snap: &NxSnapshotInfo) -> Result<Cnmt, String> {
        self.probe_cnmt(snap)?
            .ctx("No Meta (CNMT) DNCA in NX snapshot")
    }

    fn find_content(&self, snap: &NxSnapshotInfo, content_id: &[u8; 16]) -> Option<usize> {
        let hex_id = hex_lower(content_id);
        let nca_files = self.nca_map(snap.root_directory);
        nca_files
            .get(&format!("{hex_id}.nca"))
            .or_else(|| nca_files.get(&format!("{hex_id}.cnmt.nca")))
            .copied()
    }

    fn resolve_program(&self, mut snap_idx: usize) -> Result<(usize, usize), String> {
        let mut visited = HashSet::new();
        loop {
            visited
                .insert(snap_idx)
                .or_err("Cycle resolving NX program NCA")?;
            let snap = &self.snapshots[snap_idx];
            let cnmt = self.read_cnmt(snap)?;
            if let Some(rec) = cnmt
                .contents
                .iter()
                .find(|entry| entry.content_type == ContentType::Program)
            {
                if let Some(file_idx) = self.find_content(snap, &rec.content_id) {
                    return Ok((snap_idx, file_idx));
                }
                for (other_idx, other) in self.snapshots.iter().enumerate() {
                    if other.application_index == snap.application_index
                        && let Some(file_idx) = self.find_content(other, &rec.content_id)
                    {
                        return Ok((other_idx, file_idx));
                    }
                }
                return Err(format!(
                    "Program DNCA {}.nca not found",
                    hex_lower(&rec.content_id)
                ));
            }
            snap_idx = (snap.first_dependency..snap.first_dependency + snap.dependency_count)
                .filter_map(|dep_idx| self.dependencies.get(dep_idx as usize))
                .find(|dep| dep.kind == 1)
                .and_then(|dep| {
                    self.snapshots
                        .iter()
                        .position(|s| s.identity == dep.target_identity)
                })
                .ctx("Native NX snapshot missing Program NCA and RequiredBase")?;
        }
    }

    fn find_bktr_base(
        &self,
        snap_idx: usize,
        patch_file_idx: usize,
        app_idx: u32,
        program_id: u64,
    ) -> Result<usize, String> {
        let snap = &self.snapshots[snap_idx];
        let dep_snaps = (snap.first_dependency..snap.first_dependency + snap.dependency_count)
            .filter_map(|dep_idx| self.dependencies.get(dep_idx as usize))
            .filter(|dep| dep.kind == 1)
            .filter_map(|dep| {
                self.snapshots
                    .iter()
                    .position(|s| s.identity == dep.target_identity)
            });
        let base_snaps = self
            .snapshots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.application_index == app_idx && s.kind == NxSnapshotKind::Base)
            .map(|(idx, _)| idx);
        for base_snap_idx in dep_snaps.chain(base_snaps) {
            if let Ok((_, base_file_idx)) = self.resolve_program(base_snap_idx)
                && base_file_idx != patch_file_idx
            {
                return Ok(base_file_idx);
            }
        }
        for &file_idx in self.nca_map(snap.root_directory).values() {
            if file_idx != patch_file_idx
                && let Ok(nca) = Nca::open_decrypted(NxFileReader::open(self, file_idx)?)
                && nca.header().content_type == NcaContentType::Program
                && nca.header().program_id == program_id
                && find_romfs_section(&nca).is_some_and(|sec| !nca.has_bktr_patch(sec))
            {
                return Ok(file_idx);
            }
        }
        Err(format!("Base Program DNCA not found for {program_id:016X}"))
    }

    fn native_plan(&self, app_idx: u32) -> NativeAppPlan {
        let app = &self.applications[app_idx as usize];
        let native_snaps: Vec<usize> = (app.first_snapshot
            ..app.first_snapshot + app.snapshot_count)
            .map(|idx| idx as usize)
            .filter(|&idx| !self.snapshots[idx].is_tree)
            .collect();
        let mut prog_indices: Vec<Option<u32>> = (app.first_program
            ..app.first_program + app.program_count)
            .map(Some)
            .collect();
        if prog_indices.is_empty()
            && native_snaps
                .iter()
                .any(|&idx| self.snapshots[idx].kind != NxSnapshotKind::Dlc)
        {
            prog_indices.push(None);
        }
        let programs = prog_indices
            .into_iter()
            .filter_map(|prog_idx| {
                native_snaps
                    .iter()
                    .copied()
                    .filter(|&idx| {
                        self.snapshots[idx].program_index == prog_idx
                            && self.snapshots[idx].kind != NxSnapshotKind::Dlc
                    })
                    .max_by_key(|&idx| {
                        (
                            self.snapshots[idx].numeric_version,
                            self.snapshots[idx].kind.is_update(),
                            idx,
                        )
                    })
                    .map(|idx| (prog_idx, idx))
            })
            .collect();
        let mut dlcs: BTreeMap<u64, usize> = BTreeMap::new();
        for &snap_idx in &native_snaps {
            let snap = &self.snapshots[snap_idx];
            if snap.kind == NxSnapshotKind::Dlc
                && let Ok(cnmt) = self.read_cnmt(snap)
                && !dlcs.get(&cnmt.title_id).is_some_and(|&prev| {
                    self.snapshots[prev].numeric_version > snap.numeric_version
                })
            {
                dlcs.insert(cnmt.title_id, snap_idx);
            }
        }
        (programs, dlcs)
    }

    fn measure_romfs(&self, snap_idx: usize, file_idx: usize, app_idx: u32) -> Result<u64, String> {
        let mut active = Nca::open_decrypted(NxFileReader::open(self, file_idx)?)?;
        let Some(sec_idx) = find_romfs_section(&active) else {
            return Ok(0);
        };
        if active.has_bktr_patch(sec_idx) {
            let base_file_idx =
                self.find_bktr_base(snap_idx, file_idx, app_idx, active.header().program_id)?;
            let mut base = Nca::open_decrypted(NxFileReader::open(self, base_file_idx)?)?;
            let base_sec = find_romfs_section(&base).ctx("Base DNCA has no RomFS")?;
            Ok(active
                .open_decrypted_patched_romfs_section(sec_idx, &mut base, base_sec)?
                .total_bytes())
        } else {
            Ok(active.open_romfs_section(sec_idx)?.total_bytes())
        }
    }

    fn measure_native_app(&self, app_idx: u32) -> Result<u64, String> {
        let (programs, dlcs) = self.native_plan(app_idx);
        let mut total = 0u64;
        for (_, snap_idx) in programs {
            let (resolved_snap, file_idx) = self.resolve_program(snap_idx)?;
            let mut nca = Nca::open_decrypted(NxFileReader::open(self, file_idx)?)?;
            total = total
                .saturating_add(find_exefs_section(&mut nca)?.map_or(0, |(_, bytes)| bytes))
                .saturating_add(self.measure_romfs(resolved_snap, file_idx, app_idx)?);
        }
        for (_, snap_idx) in dlcs {
            let snap = &self.snapshots[snap_idx];
            for entry in self
                .read_cnmt(snap)?
                .contents
                .iter()
                .filter(|e| e.content_type == ContentType::Data)
            {
                if let Some(file_idx) = self.find_content(snap, &entry.content_id) {
                    total = total.saturating_add(self.measure_romfs(snap_idx, file_idx, app_idx)?);
                }
            }
        }
        Ok(total)
    }

    fn extract_exefs<L: FnMut(String), P: FnMut(ProgressEvent)>(
        &self,
        file_idx: usize,
        out_dir: &Path,
        stage: &str,
        ctx: &mut ExtractProgressCtx<'_, L, P>,
    ) -> Result<(usize, u64), String> {
        let mut nca = Nca::open_decrypted(NxFileReader::open(self, file_idx)?)?;
        let Some((sec_idx, total_bytes)) = find_exefs_section(&mut nca)? else {
            return Ok((0, 0));
        };
        let mut pfs = nca.open_pfs0_section(sec_idx)?;
        fs::create_dir_all(out_dir).ctx("mkdir")?;
        let entries = pfs.entries().to_vec();
        (ctx.log)(format!(
            "  [exefs] {} files ({})",
            entries.len(),
            format_size(total_bytes)
        ));
        let mut partition_log = PartitionLog::new("exefs", entries.len(), total_bytes);
        let mut buf = vec![0u8; IO_BUF_SIZE];
        ctx.emit(stage, "", true);
        for (idx, entry) in entries.iter().enumerate() {
            ctx.check_cancelled()?;
            checked_name(&entry.name)?;
            let mut sub = pfs.open_index(idx)?;
            let mut writer = BufWriter::with_capacity(
                IO_BUF_SIZE,
                File::create(out_dir.join(&entry.name)).ctx("create")?,
            );
            loop {
                ctx.check_cancelled()?;
                let read_len = sub.read(&mut buf).ctx("read ExeFS")?;
                if read_len == 0 {
                    break;
                }
                writer.write_all(&buf[..read_len]).ctx("write")?;
                ctx.done_bytes = ctx.done_bytes.saturating_add(read_len as u64);
                ctx.emit(stage, format!("exefs/{}", entry.name), false);
            }
            writer.flush().ctx("flush")?;
            partition_log.record(
                &format!("exefs/{}", entry.name),
                entry.size,
                false,
                "",
                ctx.log,
            );
        }
        partition_log.finish("", ctx.log);
        Ok((partition_log.done_files, partition_log.done_bytes))
    }

    fn extract_romfs<L: FnMut(String), P: FnMut(ProgressEvent)>(
        &self,
        snap_idx: usize,
        file_idx: usize,
        app_idx: u32,
        out_dir: &Path,
        stage: &str,
        ctx: &mut ExtractProgressCtx<'_, L, P>,
    ) -> Result<(usize, u64), String> {
        let mut active = Nca::open_decrypted(NxFileReader::open(self, file_idx)?)?;
        let Some(sec_idx) = find_romfs_section(&active) else {
            return Ok((0, 0));
        };
        if active.has_bktr_patch(sec_idx) {
            let base_file_idx =
                self.find_bktr_base(snap_idx, file_idx, app_idx, active.header().program_id)?;
            let mut base = Nca::open_decrypted(NxFileReader::open(self, base_file_idx)?)?;
            let base_sec = find_romfs_section(&base).ctx("Base DNCA has no RomFS")?;
            let mut romfs =
                active.open_decrypted_patched_romfs_section(sec_idx, &mut base, base_sec)?;
            extract_romfs_stream(&mut romfs, out_dir, stage, "romfs", ", BKTR patched", ctx)
        } else {
            let mut romfs = active.open_romfs_section(sec_idx)?;
            extract_romfs_stream(&mut romfs, out_dir, stage, "romfs", "", ctx)
        }
    }

    fn extract_native_app<L: FnMut(String), P: FnMut(ProgressEvent)>(
        &self,
        app_idx: u32,
        app_root: &Path,
        used_dests: &mut BTreeSet<PathBuf>,
        ctx: &mut ExtractProgressCtx<'_, L, P>,
    ) -> Result<(usize, u64), String> {
        let (mut total_files, mut total_bytes) = (0usize, 0u64);
        let app = &self.applications[app_idx as usize];
        let (programs, dlcs) = self.native_plan(app_idx);
        for (prog_idx, snap_idx) in programs {
            let snap = &self.snapshots[snap_idx];
            let prog_root = self.program_root(app_root, app_idx as usize, prog_idx);
            used_dests
                .insert(prog_root.clone())
                .or_err("Duplicate NX snapshot destination")?;
            let title_id = prog_idx
                .and_then(|idx| self.programs.get(idx as usize))
                .map_or(app.id, |p| p.id);
            let title_suffix = app
                .title
                .as_deref()
                .map_or(String::new(), |title| format!(" ({title})"));
            let (kind_label, upd_tag) = if snap.kind.is_update() {
                ("Base", " [updated]")
            } else {
                (snap.kind.label(), "")
            };
            (ctx.log)(format!(
                "Extracting {kind_label} {title_id:016X} v{}{title_suffix}{upd_tag} -> {}",
                snap.numeric_version,
                prog_root.display()
            ));
            let (resolved_snap, file_idx) = self.resolve_program(snap_idx)?;
            let (exefs_files, exefs_bytes) =
                self.extract_exefs(file_idx, &prog_root.join("exefs"), "Extracting ExeFS…", ctx)?;
            let (romfs_files, romfs_bytes) = self.extract_romfs(
                resolved_snap,
                file_idx,
                app_idx,
                &prog_root.join("romfs"),
                "Extracting RomFS…",
                ctx,
            )?;
            total_files += exefs_files + romfs_files;
            total_bytes = total_bytes
                .saturating_add(exefs_bytes)
                .saturating_add(romfs_bytes);
        }
        for (title_id, snap_idx) in dlcs {
            let snap = &self.snapshots[snap_idx];
            let content_ids: Vec<_> = self
                .read_cnmt(snap)?
                .contents
                .iter()
                .filter(|entry| entry.content_type == ContentType::Data)
                .map(|entry| entry.content_id)
                .collect();
            if content_ids.is_empty() {
                (ctx.log)(format!(
                    "  DLC {title_id:016X}: entitlement-only (no data NCA)"
                ));
                continue;
            }
            for (content_idx, content_id) in content_ids.iter().enumerate() {
                let Some(file_idx) = self.find_content(snap, content_id) else {
                    (ctx.log)(format!(
                        "  DLC {title_id:016X}: missing {}.nca",
                        hex_lower(content_id)
                    ));
                    continue;
                };
                let base_dir = app_root.join("DLC").join(format!("{title_id:016X}"));
                let dest = if content_ids.len() > 1 {
                    base_dir
                        .join(format!("content-{content_idx}"))
                        .join("romfs")
                } else {
                    base_dir.join("romfs")
                };
                used_dests
                    .insert(dest.clone())
                    .or_err("Duplicate NX snapshot destination")?;
                (ctx.log)(format!(
                    "Extracting DLC {title_id:016X} v{} -> {}",
                    snap.numeric_version,
                    dest.display()
                ));
                let (dlc_files, dlc_bytes) =
                    self.extract_romfs(snap_idx, file_idx, app_idx, &dest, "Extracting DLC…", ctx)?;
                total_files += dlc_files;
                total_bytes = total_bytes.saturating_add(dlc_bytes);
            }
        }
        Ok((total_files, total_bytes))
    }

    fn entry_name(&self, entry: &EntryRecord) -> &str {
        let start = entry.name_offset as usize;
        std::str::from_utf8(&self.path_pool[start..start + entry.name_len as usize]).unwrap_or("")
    }

    fn dir_totals(&self, root_dir: u32) -> (usize, u64) {
        let (mut file_count, mut byte_total, mut stack) = (0, 0u64, vec![root_dir]);
        while let Some(dir_idx) = stack.pop() {
            let dir = &self.dirs[dir_idx as usize];
            for entry_idx in dir.first_entry..dir.first_entry + dir.entry_count {
                let entry = &self.entries[entry_idx as usize];
                if entry.kind == 1 {
                    stack.push(entry.target_index);
                } else {
                    file_count += 1;
                    byte_total = byte_total
                        .saturating_add(self.files[entry.target_index as usize].logical_size);
                }
            }
        }
        (file_count, byte_total)
    }

    fn extract_file<L: FnMut(String), P: FnMut(ProgressEvent)>(
        &self,
        tree_buf: &mut TreeExtractBuf<'_>,
        ctx: &mut ExtractProgressCtx<'_, L, P>,
        file_idx: usize,
        dest: &Path,
        stage: &str,
        display_rel: &str,
    ) -> Result<u64, String> {
        let rec = &self.files[file_idx];
        let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, File::create(dest).ctx("create")?);
        let mut hasher = tree_buf.verify.then(Sha256::new);
        let mut remaining = rec.logical_size;
        for ref_idx in 0..rec.block_count as usize {
            ctx.check_cancelled()?;
            let block_idx = self.block_refs[rec.first_block_ref as usize + ref_idx] as usize;
            let block = &self.blocks[block_idx];
            let data = read_block(
                tree_buf.src,
                block,
                &mut tree_buf.raw_buf,
                &mut tree_buf.dec_buf,
                &mut tree_buf.dctx,
            )?;
            verify_block_crcs(data, &self.integrity, block.first_check, block_idx)?;
            (data.len() as u64 <= remaining).or_err("block overflows logical size")?;
            writer.write_all(data).ctx("write")?;
            if let Some(ref mut sha) = hasher {
                sha.update(data);
            }
            remaining -= data.len() as u64;
            ctx.done_bytes = ctx.done_bytes.saturating_add(data.len() as u64);
            ctx.emit(stage, display_rel, false);
        }
        (remaining == 0).or_err("truncated block sequence")?;
        writer.flush().ctx("flush")?;
        if let Some(sha) = hasher {
            (sha.finalize().as_slice() == rec.sha256)
                .or_err(&format!("SHA-256 mismatch: {}", dest.display()))?;
        }
        Ok(rec.logical_size)
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_dir<L: FnMut(String), P: FnMut(ProgressEvent)>(
        &self,
        tree_buf: &mut TreeExtractBuf<'_>,
        ctx: &mut ExtractProgressCtx<'_, L, P>,
        dir_idx: u32,
        dest: &Path,
        prefix: &str,
        depth: usize,
        kind: NxSnapshotKind,
        stage: &str,
        partition_log: &mut PartitionLog,
    ) -> Result<(), String> {
        fs::create_dir_all(dest).ctx("mkdir")?;
        let dir = &self.dirs[dir_idx as usize];
        let hash_suffix = if tree_buf.verify { ", sha256 ok" } else { "" };
        for entry_idx in dir.first_entry..dir.first_entry + dir.entry_count {
            ctx.check_cancelled()?;
            let entry = &self.entries[entry_idx as usize];
            let name = self.entry_name(entry);
            checked_name(name)?;
            let rel_path = if prefix.is_empty() {
                name.into()
            } else {
                format!("{prefix}/{name}")
            };
            let target = dest.join(name);
            if entry.kind == 1 {
                if depth == 0 {
                    let sub_stage = if kind == NxSnapshotKind::Dlc {
                        "Extracting DLC…"
                    } else if name == "exefs" {
                        "Extracting ExeFS…"
                    } else if name == "romfs" {
                        "Extracting RomFS…"
                    } else {
                        stage
                    };
                    let (sub_files, sub_bytes) = self.dir_totals(entry.target_index);
                    (ctx.log)(format!(
                        "  [{rel_path}] {sub_files} files ({})",
                        format_size(sub_bytes)
                    ));
                    ctx.emit(sub_stage, "", true);
                    let mut sub_log = PartitionLog::new(&rel_path, sub_files, sub_bytes);
                    self.extract_dir(
                        tree_buf,
                        ctx,
                        entry.target_index,
                        &target,
                        &rel_path,
                        1,
                        kind,
                        sub_stage,
                        &mut sub_log,
                    )?;
                    sub_log.finish(hash_suffix, ctx.log);
                } else {
                    self.extract_dir(
                        tree_buf,
                        ctx,
                        entry.target_index,
                        &target,
                        &rel_path,
                        depth + 1,
                        kind,
                        stage,
                        partition_log,
                    )?;
                }
            } else {
                let size = self.extract_file(
                    tree_buf,
                    ctx,
                    entry.target_index as usize,
                    &target,
                    stage,
                    &rel_path,
                )?;
                tree_buf.extracted_files += 1;
                partition_log.record(&rel_path, size, depth == 0, hash_suffix, ctx.log);
            }
        }
        Ok(())
    }
}

fn parse_media(
    file: &mut File,
    media_offset: u64,
    media_size: u64,
) -> Result<Vec<MediaRecord>, String> {
    (media_size >= 32).or_err("truncated NX media header")?;
    let mut hdr = [0u8; 32];
    read_at(file, media_offset, &mut hdr)?;
    let mut cursor = Bin::new(&hdr);
    cursor.magic(b"NXMD", "invalid NX media magic")?;
    let (version, header_size, total_size, count) = (
        cursor.u16()?,
        cursor.u16()?,
        cursor.u64()?,
        cursor.u32()? as usize,
    );
    let (rec_size, reserved, table_offset, payload_offset) =
        (cursor.u16()?, cursor.u16()?, cursor.u32()?, cursor.u32()?);
    (version == 1 && header_size == 32 && reserved == 0 && total_size == media_size)
        .or_err("bad NX media header")?;
    ((1..=65_535).contains(&count) && rec_size == 64 && table_offset == 32)
        .or_err("bad NX media table")?;
    let table_end = 32 + count as u64 * 64;
    let expected_payload = align_up(table_end, 16)?;
    (payload_offset as u64 == expected_payload && expected_payload <= total_size)
        .or_err("bad NX media payload offset")?;

    let mut table_bytes = vec![0u8; count * 64];
    read_at(file, media_offset + 32, &mut table_bytes)?;
    verify_zero_gap(
        file,
        media_offset + table_end,
        media_offset + expected_payload,
        None,
    )?;
    let (mut records, mut pos) = (Vec::with_capacity(count), expected_payload);
    for idx in 0..count {
        let mut rec = record_cursor(&table_bytes, 0, idx, 64);
        let (kind, codec, flags) = (rec.u16()?, rec.u8()?, rec.u8()?);
        let [stored_size, logical_size, data_offset] = rec.u64s()?;
        let (sha256, rec_reserved) = (rec.arr()?, rec.u32()?);
        ((1..=5).contains(&kind) && codec == 0 && flags == 0 && rec_reserved == 0)
            .or_err("bad media rec")?;
        ((1..=64 << 20).contains(&stored_size) && logical_size == stored_size)
            .or_err("bad media size")?;
        let aligned = align_up(pos, 16)?;
        (data_offset == aligned).or_err("misaligned media payload")?;
        verify_zero_gap(file, media_offset + pos, media_offset + aligned, None)?;
        pos = data_offset.checked_add(stored_size).ctx("media overflow")?;
        (pos <= total_size).or_err("media payload OOB")?;
        records.push(MediaRecord {
            kind,
            stored_size,
            offset: data_offset,
            sha256,
        });
    }
    (pos == total_size).or_err("trailing bytes in NX media")?;
    Ok(records)
}

fn read_blocks_and_integrity(
    file: &mut File,
    hdr: &NxHeader,
    data_end: u64,
) -> Result<(Vec<BlockRecord>, Vec<u32>), String> {
    let block_count = hdr.block_count as usize;
    let mut hasher = Sha256::new();
    let res = (|| -> Result<(Vec<BlockRecord>, Vec<u32>), String> {
        let (mut blocks, mut prev_end, mut total_checks, mut buf) = (
            Vec::with_capacity(block_count),
            hdr.data_offset,
            0u64,
            Vec::new(),
        );
        stream_table(
            file,
            hdr.index_offset,
            block_count,
            24,
            &mut hasher,
            &mut buf,
            |rec| {
                let (offset, stored_size, logical_size) = (rec.u64()?, rec.u32()?, rec.u32()?);
                let (codec_raw, flags, reserved, first_check) =
                    (rec.u8()?, rec.u8()?, rec.u16()?, rec.u32()?);
                (flags == 0
                    && reserved == 0
                    && (1..=MAX_BLOCK_STORED).contains(&stored_size)
                    && (1..=MAX_BLOCK_LOGICAL).contains(&logical_size))
                .or_err("bad NX block")?;
                let codec = match codec_raw {
                    0 => {
                        (stored_size == logical_size).or_err("RAW block size mismatch")?;
                        NxCodec::Raw
                    }
                    1 => NxCodec::Zstd,
                    _ => return Err("unsupported NX codec".into()),
                };
                (offset.is_multiple_of(16) && offset >= align_up(prev_end, 16)?)
                    .or_err("NX block misaligned")?;
                let block_end = offset.checked_add(stored_size as u64).ctx("blk overflow")?;
                (block_end <= data_end && first_check as u64 == total_checks)
                    .or_err("NX block bounds/check mismatch")?;
                total_checks = total_checks
                    .checked_add(logical_size.div_ceil(CHECK_SLICE_SIZE) as u64)
                    .ctx("chk overflow")?;
                prev_end = block_end;
                blocks.push(BlockRecord {
                    offset,
                    stored_size,
                    logical_size,
                    codec,
                    first_check,
                });
                Ok(())
            },
        )?;
        (prev_end == data_end && total_checks.checked_mul(4) == Some(hdr.integrity_size))
            .or_err("NX data/integrity size mismatch")?;
        let check_count = usize::try_from(total_checks).ctx("integrity OOM")?;
        let mut integrity = Vec::with_capacity(check_count);
        stream_table(
            file,
            hdr.integrity_offset,
            check_count,
            4,
            &mut hasher,
            &mut buf,
            |rec| {
                integrity.push(rec.u32()?);
                Ok(())
            },
        )?;
        Ok((blocks, integrity))
    })();
    match res {
        Ok(pair) => {
            (hasher.finalize().as_slice() == hdr.index_sha256)
                .or_err("NX index_sha256 mismatch")?;
            Ok(pair)
        }
        Err(err) => {
            let mut verify_hash = Sha256::new();
            hash_file_range(
                file,
                hdr.index_offset,
                hdr.block_count * 24,
                &mut verify_hash,
            )?;
            hash_file_range(
                file,
                hdr.integrity_offset,
                hdr.integrity_size,
                &mut verify_hash,
            )?;
            (verify_hash.finalize().as_slice() == hdr.index_sha256)
                .or_err("NX index_sha256 mismatch")?;
            Err(err)
        }
    }
}

fn read_manifest(
    file: &mut File,
    hdr: &NxHeader,
    blocks: &[BlockRecord],
) -> Result<ManifestTables, String> {
    let mut hasher = Sha256::new();
    let res = (|| -> Result<ManifestTables, String> {
        (hdr.manifest_size >= 96).or_err("truncated NX manifest")?;
        let mut raw_hdr = [0u8; 96];
        read_at(file, hdr.manifest_offset, &mut raw_hdr)?;
        hasher.update(raw_hdr);
        let mut cursor = Bin::new(&raw_hdr);
        cursor.magic(b"NXMF", "invalid NX manifest magic")?;
        let (version, header_size, total_size) = (cursor.u16()?, cursor.u16()?, cursor.u64()?);
        let [dir_count, file_count, entry_count, block_ref_count] =
            cursor.u32s()?.map(|val| val as usize);
        let [
            dir_off,
            file_off,
            entry_off,
            block_ref_off,
            pool_off,
            pool_size,
        ] = cursor.u64s()?;
        cursor.zero(16, "manifest reserved")?;
        (version == 1 && header_size == 96 && total_size == hdr.manifest_size)
            .or_err("bad NX manifest header")?;
        ((1..=16_777_216).contains(&dir_count)
            && file_count <= 33_554_432
            && entry_count <= 50_331_648
            && pool_size <= 2u64 << 30)
            .or_err("manifest limit")?;

        let mut pos = 96u64;
        let dir_gap = place_table(&mut pos, dir_off, dir_count, 16, 8, total_size)?;
        let file_gap = place_table(&mut pos, file_off, file_count, 64, 8, total_size)?;
        let entry_gap = place_table(&mut pos, entry_off, entry_count, 24, 8, total_size)?;
        let ref_gap = place_table(&mut pos, block_ref_off, block_ref_count, 4, 4, total_size)?;
        let (pool_gap_start, expected_pool) = (pos, align_up(pos, 8)?);
        let pool_end = expected_pool.checked_add(pool_size).ctx("pool overflow")?;
        (pool_off == expected_pool && pool_end == total_size).or_err("bad NX path pool bounds")?;

        let mut buf = Vec::new();
        verify_zero_gap(
            file,
            hdr.manifest_offset + dir_gap.0,
            hdr.manifest_offset + dir_gap.1,
            Some(&mut hasher),
        )?;
        let (mut dirs, mut entry_cursor) = (Vec::with_capacity(dir_count), 0u64);
        stream_table(
            file,
            hdr.manifest_offset + dir_off,
            dir_count,
            16,
            &mut hasher,
            &mut buf,
            |rec| {
                let [first_entry, count, flags, reserved] = rec.u32s()?;
                (flags == 0 && reserved == 0).or_err("bad NX dir")?;
                advance_partition(
                    &mut entry_cursor,
                    first_entry,
                    count,
                    entry_count,
                    "dir entry range",
                )?;
                dirs.push(DirRecord {
                    first_entry,
                    entry_count: count,
                });
                Ok(())
            },
        )?;
        (entry_cursor == entry_count as u64).or_err("dirs do not cover entries")?;

        verify_zero_gap(
            file,
            hdr.manifest_offset + file_gap.0,
            hdr.manifest_offset + file_gap.1,
            Some(&mut hasher),
        )?;
        let (mut files, mut ref_cursor) = (Vec::with_capacity(file_count), 0u64);
        stream_table(
            file,
            hdr.manifest_offset + file_off,
            file_count,
            64,
            &mut hasher,
            &mut buf,
            |rec| {
                let (logical_size, first_block_ref, block_count) =
                    (rec.u64()?, rec.u32()?, rec.u32()?);
                let (chunk_log2, flags, reserved, sha256) =
                    (rec.u8()?, rec.u8()?, rec.u16()?, rec.arr()?);
                rec.zero(12, "file reserved")?;
                (logical_size <= i64::MAX as u64
                    && (16..=20).contains(&chunk_log2)
                    && flags == 0
                    && reserved == 0)
                    .or_err("bad NX file")?;
                let expected_blocks = if logical_size == 0 {
                    0
                } else {
                    logical_size.div_ceil(1u64 << chunk_log2)
                };
                (block_count as u64 == expected_blocks
                    && (logical_size != 0 || sha256 == EMPTY_SHA256))
                    .or_err("bad NX file blocks/sha")?;
                advance_partition(
                    &mut ref_cursor,
                    first_block_ref,
                    block_count,
                    block_ref_count,
                    "file block_ref range",
                )?;
                files.push(FileRecord {
                    logical_size,
                    first_block_ref,
                    block_count,
                    chunk_log2,
                    sha256,
                });
                Ok(())
            },
        )?;
        (ref_cursor == block_ref_count as u64).or_err("files do not cover block_refs")?;

        verify_zero_gap(
            file,
            hdr.manifest_offset + entry_gap.0,
            hdr.manifest_offset + entry_gap.1,
            Some(&mut hasher),
        )?;
        let mut entries = Vec::with_capacity(entry_count);
        stream_table(
            file,
            hdr.manifest_offset + entry_off,
            entry_count,
            24,
            &mut hasher,
            &mut buf,
            |rec| {
                let (name_off, name_len, target_index, kind) =
                    (rec.u64()?, rec.u32()?, rec.u32()?, rec.u8()?);
                let (flags, res0, res1) = (rec.u8()?, rec.u16()?, rec.u32()?);
                (flags == 0 && res0 == 0 && res1 == 0).or_err("bad NX entry")?;
                let name_end = name_off.checked_add(name_len as u64).ctx("name overflow")?;
                (name_len > 0 && name_off >= pool_off && name_end <= pool_end)
                    .or_err("entry name OOB")?;
                match kind {
                    1 => ((target_index as usize) < dir_count).or_err("dir target OOB")?,
                    2 => ((target_index as usize) < file_count).or_err("file target OOB")?,
                    _ => return Err("bad NX entry kind".into()),
                }
                entries.push(EntryRecord {
                    name_offset: name_off - pool_off,
                    name_len,
                    target_index,
                    kind,
                });
                Ok(())
            },
        )?;

        verify_zero_gap(
            file,
            hdr.manifest_offset + ref_gap.0,
            hdr.manifest_offset + ref_gap.1,
            Some(&mut hasher),
        )?;
        let mut block_refs = Vec::with_capacity(block_ref_count);
        stream_table(
            file,
            hdr.manifest_offset + block_ref_off,
            block_ref_count,
            4,
            &mut hasher,
            &mut buf,
            |rec| {
                let block_id = rec.u32()?;
                ((block_id as usize) < blocks.len()).or_err("block ref OOB")?;
                block_refs.push(block_id);
                Ok(())
            },
        )?;
        drop(buf);

        verify_zero_gap(
            file,
            hdr.manifest_offset + pool_gap_start,
            hdr.manifest_offset + expected_pool,
            Some(&mut hasher),
        )?;
        let mut path_pool = vec![0u8; usize::try_from(pool_size).ctx("pool OOM")?];
        if !path_pool.is_empty() {
            read_at(file, hdr.manifest_offset + pool_off, &mut path_pool)?;
            hasher.update(&path_pool);
        }
        (hasher.finalize().as_slice() == hdr.manifest_sha256)
            .or_err("NX manifest SHA-256 mismatch")?;

        for file_rec in &files {
            let chunk_size = 1u64 << file_rec.chunk_log2;
            for ref_idx in 0..file_rec.block_count as usize {
                let block_id = block_refs[file_rec.first_block_ref as usize + ref_idx] as usize;
                let expected_size = if ref_idx + 1 == file_rec.block_count as usize {
                    file_rec.logical_size - ref_idx as u64 * chunk_size
                } else {
                    chunk_size
                };
                (blocks[block_id].logical_size as u64 == expected_size)
                    .or_err("block logical size mismatch")?;
            }
        }
        for entry in &entries {
            let start = entry.name_offset as usize;
            let name = std::str::from_utf8(&path_pool[start..start + entry.name_len as usize])
                .ctx("bad UTF-8")?;
            (!name.is_empty()
                && name.len() <= 4096
                && name != "."
                && name != ".."
                && !name.bytes().any(|byte| matches!(byte, 0 | b'/' | b'\\')))
            .or_err("bad manifest path")?;
        }
        for dir in &dirs {
            let mut prev_name: Option<&[u8]> = None;
            for entry_idx in dir.first_entry..dir.first_entry + dir.entry_count {
                let entry = &entries[entry_idx as usize];
                let start = entry.name_offset as usize;
                check_strictly_sorted(
                    &mut prev_name,
                    &path_pool[start..start + entry.name_len as usize],
                    "unsorted dir entries",
                )?;
            }
        }
        Ok((dirs, files, entries, block_refs, path_pool))
    })();
    match res {
        Ok(tables) => Ok(tables),
        Err(err) if err == "NX manifest SHA-256 mismatch" => Err(err),
        Err(err) => {
            let mut verify_hash = Sha256::new();
            hash_file_range(
                file,
                hdr.manifest_offset,
                hdr.manifest_size,
                &mut verify_hash,
            )?;
            (verify_hash.finalize().as_slice() == hdr.manifest_sha256)
                .or_err("NX manifest SHA-256 mismatch")?;
            Err(err)
        }
    }
}

struct ParsedCatalog {
    apps: Vec<NxApplicationInfo>,
    progs: Vec<NxProgramInfo>,
    snaps: Vec<NxSnapshotInfo>,
    deps: Vec<NxDependencyInfo>,
    src_resources: Vec<NxSourceResourceInfo>,
    extra_root: Option<u32>,
}

fn check_localized_slice(
    buf: &[u8],
    string_pool: &[u8],
    base_offset: u64,
    range: std::ops::Range<usize>,
    check_media: &mut impl FnMut(u32, &[u16], bool) -> Result<(), String>,
) -> Result<(), String> {
    let mut prev_lang: Option<String> = None;
    for loc_idx in range {
        let [lang_off, lang_len, title_off, title_len, icon_idx, flags] =
            record_cursor(buf, base_offset, loc_idx, 24).u32s()?;
        (flags == 0).or_err("bad localized flags")?;
        let lang = read_string_ref(string_pool, lang_off, lang_len, 63, true)?.unwrap();
        validate_lang_tag(&lang)?;
        let title = read_string_ref(string_pool, title_off, title_len, 4096, false)?;
        check_media(icon_idx, &[1, 2], true)?;
        (title.is_some() || icon_idx != ABSENT_INDEX).or_err("empty localized entry")?;
        check_strictly_sorted(&mut prev_lang, lang, "unsorted localized entries")?;
    }
    Ok(())
}

fn check_ext_header(cursor: &mut Bin<'_>, magic: &[u8; 4], header_size: u16) -> Result<(), String> {
    cursor.magic(magic, "bad ext magic")?;
    (cursor.u16()? == 1 && cursor.u16()? == header_size).or_err("bad ext ver/hdr")
}

fn parse_catalog(
    buf: &[u8],
    hdr: &NxHeader,
    media: &[MediaRecord],
    dir_count: usize,
) -> Result<ParsedCatalog, String> {
    (buf.len() >= 128).or_err("truncated NX catalog")?;
    let mut cursor = Bin::new(buf);
    cursor.magic(b"NXCT", "invalid NX catalog magic")?;
    let (version, header_size, total_size) = (cursor.u16()?, cursor.u16()?, cursor.u64()?);
    let [
        cat_flags,
        app_cnt,
        prog_cnt,
        snap_cnt,
        loc_cnt,
        dep_cnt,
        ext_cnt,
        reserved,
    ] = cursor.u32s()?;
    let [
        app_off,
        prog_off,
        snap_off,
        loc_off,
        dep_off,
        ext_off,
        pool_off,
        pool_size,
    ] = cursor.u64s()?;
    cursor.zero(16, "catalog reserved")?;
    let [
        app_count,
        prog_count,
        snap_count,
        loc_count,
        dep_count,
        ext_count,
    ] = [app_cnt, prog_cnt, snap_cnt, loc_cnt, dep_cnt, ext_cnt].map(|val| val as usize);
    (version == 1
        && header_size == 128
        && cat_flags == 0
        && reserved == 0
        && total_size == buf.len() as u64)
        .or_err("bad catalog header")?;
    ((1..=4096).contains(&app_count)
        && prog_count <= 16_384
        && (1..=65_536).contains(&snap_count)
        && loc_count <= 16_384
        && dep_count <= 32_768
        && ext_count <= 4096)
        .or_err("catalog limits")?;

    let mut pos = 128u64;
    for (offset, count, elem_size) in [
        (app_off, app_count, 80),
        (prog_off, prog_count, 64),
        (snap_off, snap_count, 120),
        (loc_off, loc_count, 24),
        (dep_off, dep_count, 56),
        (ext_off, ext_count, 32),
    ] {
        let (gap_start, gap_end) = place_table(&mut pos, offset, count, elem_size, 8, total_size)?;
        verify_zero_slice(buf, gap_start, gap_end)?;
    }
    let expected_pool = align_up(pos, 8)?;
    (pool_off == expected_pool).or_err("bad catalog string pool offset")?;
    verify_zero_slice(buf, pos, expected_pool)?;
    pos = expected_pool.checked_add(pool_size).ctx("pool overflow")?;
    (pos <= total_size).or_err("catalog string pool OOB")?;
    let string_pool = &buf[pool_off as usize..pos as usize];

    let mut media_refs = vec![0usize; media.len()];
    let mut check_media = |idx: u32, allowed_kinds: &[u16], shared: bool| -> Result<(), String> {
        if idx == ABSENT_INDEX {
            return Ok(());
        }
        let rec = media.get(idx as usize).ctx("media index OOB")?;
        allowed_kinds
            .contains(&rec.kind)
            .or_err("wrong media type")?;
        (shared || media_refs[idx as usize] == 0).or_err("duplicate non-icon media ref")?;
        media_refs[idx as usize] += 1;
        Ok(())
    };

    let (mut extensions, mut ext_cursor, mut prev_ext) = (Vec::with_capacity(ext_count), pos, None);
    for idx in 0..ext_count {
        let mut rec = record_cursor(buf, ext_off, idx, 32);
        let (type_id, flags, owner_kind, rec_res) =
            (rec.u32()?, rec.u32()?, rec.u16()?, rec.u16()?);
        let (owner_index, offset, size) = (rec.u32()?, rec.u64()?, rec.u64()?);
        (rec_res == 0 && (flags & !1) == 0).or_err("bad extension flags")?;
        check_strictly_sorted(
            &mut prev_ext,
            (type_id, owner_kind, owner_index),
            "unsorted extensions",
        )?;
        let aligned = align_up(ext_cursor, 8)?;
        (offset == aligned).or_err("misaligned extension payload")?;
        verify_zero_slice(buf, ext_cursor, aligned)?;
        ext_cursor = offset.checked_add(size).ctx("ext overflow")?;
        (ext_cursor <= total_size).or_err("extension payload OOB")?;
        match owner_kind {
            0 => (owner_index == ABSENT_INDEX).or_err("global ext owner")?,
            1 => ((owner_index as usize) < app_count).or_err("app ext owner OOB")?,
            2 => ((owner_index as usize) < prog_count).or_err("prog ext owner OOB")?,
            3 => ((owner_index as usize) < snap_count).or_err("snap ext owner OOB")?,
            _ => return Err("bad ext owner_kind".into()),
        }
        ((flags & 1) == 0 || matches!(type_id, 0x10001..=0x10006 | 0x10008 | 0x10009))
            .or_err(&format!("unknown required NX extension 0x{type_id:08x}"))?;
        extensions.push(ExtensionRecord {
            type_id,
            flags,
            owner_kind,
            owner_index,
            offset,
            size,
        });
    }
    (ext_cursor == total_size).or_err("trailing catalog bytes")?;

    let mut deps = Vec::with_capacity(dep_count);
    for idx in 0..dep_count {
        let mut rec = record_cursor(buf, dep_off, idx, 56);
        let (kind, flags, res0) = (rec.u8()?, rec.u8()?, rec.u16()?);
        let (content_id, target_identity, res1) = (rec.take(16)?, rec.arr()?, rec.u32()?);
        ((1..=3).contains(&kind) && (flags & !1) == 0 && res0 == 0 && res1 == 0)
            .or_err("bad dependency")?;
        (((flags & 1) != 0 || all_zero(content_id)) && !all_zero(&target_identity))
            .or_err("bad dependency id")?;
        deps.push(NxDependencyInfo {
            kind,
            target_identity,
        });
    }

    let (mut raw_apps, mut prev_app) = (Vec::with_capacity(app_count), None);
    let (mut prog_cursor, mut snap_cursor, mut loc_cursor) = (0u64, 0u64, 0u64);
    for idx in 0..app_count {
        let mut rec = record_cursor(buf, app_off, idx, 80);
        let (id, platform, flags, res0) = (
            rec.u64()?,
            NxPlatform::from_u8(rec.u8()?)?,
            rec.u8()?,
            rec.u16()?,
        );
        let [
            first_prog,
            prog_cnt,
            first_snap,
            snap_cnt,
            title_off,
            title_len,
            pub_off,
            pub_len,
            icon_idx,
            first_loc,
            loc_cnt,
            nacp_idx,
            first_opaque,
            opaque_cnt,
            meta_snap,
        ] = rec.u32s()?;
        rec.zero(8, "app reserved")?;
        (id != 0 && res0 == 0 && (flags & !3) == 0).or_err("bad app header")?;
        check_strictly_sorted(&mut prev_app, (platform.as_u8(), id), "unsorted apps")?;
        if prog_cnt == 0 {
            (first_prog == ABSENT_INDEX).or_err("absent first_program")?;
        } else {
            advance_partition(
                &mut prog_cursor,
                first_prog,
                prog_cnt,
                prog_count,
                "app prog range",
            )?;
        }
        (snap_cnt > 0).or_err("app 0 snaps")?;
        advance_partition(
            &mut snap_cursor,
            first_snap,
            snap_cnt,
            snap_count,
            "app snap range",
        )?;
        if loc_cnt > 0 {
            advance_partition(
                &mut loc_cursor,
                first_loc,
                loc_cnt,
                loc_count,
                "app loc range",
            )?;
        } else {
            (first_loc == ABSENT_INDEX || first_loc as u64 == loc_cursor)
                .or_err("app empty loc")?;
        }
        let title = read_string_ref(string_pool, title_off, title_len, 4096, false)?;
        let publisher = read_string_ref(string_pool, pub_off, pub_len, 4096, false)?;
        check_media(icon_idx, &[1, 2], true)?;
        check_media(nacp_idx, &[4], false)?;
        if opaque_cnt > 0 {
            (first_opaque != ABSENT_INDEX).or_err("missing opaque range")?;
            for offset in 0..opaque_cnt {
                check_media(
                    first_opaque.checked_add(offset).ctx("opaque overflow")?,
                    &[5],
                    false,
                )?;
            }
        }
        let has_meta = title.is_some()
            || publisher.is_some()
            || icon_idx != ABSENT_INDEX
            || nacp_idx != ABSENT_INDEX
            || loc_cnt > 0
            || opaque_cnt > 0;
        let metadata_snapshot = if meta_snap == ABSENT_INDEX {
            (!has_meta).or_err("metadata without metadata_snapshot")?;
            None
        } else {
            (has_meta && meta_snap >= first_snap && meta_snap < first_snap + snap_cnt)
                .or_err("invalid metadata_snapshot")?;
            Some(meta_snap)
        };
        raw_apps.push((
            NxApplicationInfo {
                id,
                platform,
                flags,
                first_program: first_prog,
                program_count: prog_cnt,
                first_snapshot: first_snap,
                snapshot_count: snap_cnt,
                title,
                publisher,
                metadata_snapshot,
                required_firmware: None,
            },
            first_loc,
            loc_cnt,
        ));
    }
    (prog_cursor == prog_count as u64
        && snap_cursor == snap_count as u64
        && loc_cursor == loc_count as u64)
        .or_err("app ranges do not cover tables")?;

    let (mut progs, mut prog_npdms) = (
        Vec::<NxProgramInfo>::with_capacity(prog_count),
        vec![ABSENT_INDEX; prog_count],
    );
    for idx in 0..prog_count {
        let mut rec = record_cursor(buf, prog_off, idx, 64);
        let (prog_id, app_idx, kind, flags, res0) =
            (rec.u64()?, rec.u32()?, rec.u8()?, rec.u8()?, rec.u16()?);
        let content_id = rec.arr::<16>()?;
        let [first_snap, snap_cnt, npdm_idx, res1] = rec.u32s()?;
        rec.zero(16, "prog reserved")?;
        (prog_id != 0
            && (app_idx as usize) < app_count
            && kind <= 2
            && (flags & !1) == 0
            && res0 == 0
            && res1 == 0)
            .or_err("bad program")?;
        let app = &raw_apps[app_idx as usize].0;
        ((idx as u32) >= app.first_program
            && (idx as u32) < app.first_program.saturating_add(app.program_count))
        .or_err("prog app mismatch")?;
        (idx == 0 || progs[idx - 1].application_index != app_idx || progs[idx - 1].id < prog_id)
            .or_err("unsorted programs")?;
        (((flags & 1) != 0 || all_zero(&content_id)) && snap_cnt > 0)
            .or_err("bad prog cid/snaps")?;
        (first_snap >= app.first_snapshot
            && first_snap
                .checked_add(snap_cnt)
                .is_some_and(|end| end <= app.first_snapshot + app.snapshot_count))
        .or_err("prog snap range")?;
        if npdm_idx != ABSENT_INDEX {
            (snap_cnt == 1).or_err("ambiguous program NPDM")?;
            check_media(npdm_idx, &[3], false)?;
            prog_npdms[idx] = npdm_idx;
        }
        progs.push(NxProgramInfo {
            id: prog_id,
            application_index: app_idx,
            kind,
            flags,
            content_id,
            first_snapshot: first_snap,
            snapshot_count: snap_cnt,
        });
    }
    for &(_, first_loc, loc_cnt) in &raw_apps {
        if loc_cnt > 0 {
            check_localized_slice(
                buf,
                string_pool,
                loc_off,
                first_loc as usize..(first_loc + loc_cnt) as usize,
                &mut check_media,
            )?;
        }
    }

    let (mut snaps, mut dep_cursor, mut prog_seen) =
        (Vec::with_capacity(snap_count), 0u64, vec![0u32; prog_count]);
    for (app_idx, (app, _, _)) in raw_apps.iter().enumerate() {
        let (mut saw_base, mut saw_dlc, mut saw_unassoc) = (false, false, false);
        let (mut prev_exec, mut prev_dlc) = (None, None);
        for snap_idx in app.first_snapshot..app.first_snapshot + app.snapshot_count {
            let mut rec = record_cursor(buf, snap_off, snap_idx as usize, 120);
            let (prog_raw, kind, flags, res0) = (
                rec.u32()?,
                NxSnapshotKind::from_u8(rec.u8()?)?,
                rec.u8()?,
                rec.u16()?,
            );
            let (num_ver, root_dir, logical_size) = (rec.u32()?, rec.u32()?, rec.u64()?);
            let (disp_off, disp_len, content_id) = (rec.u32()?, rec.u32()?, rec.arr::<16>()?);
            let (first_dep, dep_cnt, identity, build_id) =
                (rec.u32()?, rec.u32()?, rec.arr::<32>()?, rec.arr::<32>()?);
            (res0 == 0
                && (flags & !3) == 0
                && ((flags & 1) != 0) == !all_zero(&build_id)
                && (root_dir as usize) < dir_count)
                .or_err("bad snapshot")?;
            saw_base |= kind == NxSnapshotKind::Base;
            saw_dlc |= kind == NxSnapshotKind::Dlc;
            let program_index = if prog_raw == ABSENT_INDEX {
                (kind == NxSnapshotKind::Dlc).or_err("non-DLC missing program")?;
                saw_unassoc = true;
                check_strictly_sorted(
                    &mut prev_dlc,
                    (num_ver, content_id, build_id),
                    "unsorted unassociated DLC",
                )?;
                None
            } else {
                (!saw_unassoc && (prog_raw as usize) < prog_count)
                    .or_err("bad snapshot program_index")?;
                let prog = &progs[prog_raw as usize];
                (prog.application_index as usize == app_idx
                    && snap_idx >= prog.first_snapshot
                    && snap_idx < prog.first_snapshot + prog.snapshot_count)
                    .or_err("snapshot outside program")?;
                prog_seen[prog_raw as usize] += 1;
                check_strictly_sorted(
                    &mut prev_exec,
                    (prog_raw, kind.as_u8(), num_ver, content_id, build_id),
                    "unsorted program snapshots",
                )?;
                Some(prog_raw)
            };
            if (flags & 2) != 0 {
                (kind == NxSnapshotKind::Dlc
                    && program_index.is_none()
                    && !all_zero(&content_id[..8])
                    && all_zero(&content_id[8..]))
                .or_err("bad ADDON_TITLE_ID")?;
            }
            advance_partition(
                &mut dep_cursor,
                first_dep,
                dep_cnt,
                dep_count,
                "snapshot dep range",
            )?;
            let display_version = read_string_ref(string_pool, disp_off, disp_len, 256, false)?;
            (app.metadata_snapshot != Some(snap_idx) || kind != NxSnapshotKind::Dlc)
                .or_err("metadata_snapshot is DLC")?;
            snaps.push(NxSnapshotInfo {
                application_index: app_idx as u32,
                program_index,
                kind,
                flags,
                numeric_version: num_ver,
                root_directory: root_dir,
                logical_size,
                display_version,
                content_id,
                first_dependency: first_dep,
                dependency_count: dep_cnt,
                identity,
                build_id,
                required_firmware: None,
                is_tree: false,
                has_exefs: false,
                has_romfs: false,
                file_count: 0,
            });
        }
        (((app.flags & 1) != 0) == saw_base && ((app.flags & 2) != 0) == saw_dlc)
            .or_err("app HAS_BASE/HAS_DLC mismatch")?;
    }
    (dep_cursor == dep_count as u64
        && progs
            .iter()
            .enumerate()
            .all(|(idx, p)| prog_seen[idx] == p.snapshot_count))
    .or_err("dep/prog snap count mismatch")?;

    let mut apps: Vec<_> = raw_apps.into_iter().map(|(app, _, _)| app).collect();
    let (mut src_resources, mut extra_root, mut total_src_res) = (Vec::new(), None, 0usize);
    for ext in &extensions {
        let payload = &buf[ext.offset as usize..(ext.offset + ext.size) as usize];
        let mut cursor = Bin::new(payload);
        match ext.type_id {
            0x10001 => {
                (ext.owner_kind == 1 && payload.len() == 4).or_err("bad req-fw ext")?;
                let app = &mut apps[ext.owner_index as usize];
                app.metadata_snapshot
                    .is_some()
                    .or_err("req-fw needs metadata_snapshot")?;
                app.required_firmware = Some(cursor.u32()?);
            }
            0x10002 => {
                (ext.owner_kind == 1
                    && payload.len() >= 3
                    && apps[ext.owner_index as usize].metadata_snapshot.is_some())
                .or_err("bad langs ext")?;
                let count = cursor.u16()? as usize;
                (1..=64).contains(&count).or_err("bad langs count")?;
                let mut prev = None;
                for _ in 0..count {
                    let len = cursor.u8()? as usize;
                    let lang = std::str::from_utf8(cursor.take(len)?).ctx("bad UTF-8")?;
                    validate_lang_tag(lang)?;
                    check_strictly_sorted(&mut prev, lang, "unsorted langs")?;
                }
                cursor.0.is_empty().or_err("trailing bytes in langs")?;
            }
            0x10003 => {
                (ext.owner_kind == 1
                    && payload.len() >= 4
                    && apps[ext.owner_index as usize].metadata_snapshot.is_some())
                .or_err("bad regions ext")?;
                let count = cursor.u16()? as usize;
                ((1..=249).contains(&count) && 2 + count * 2 == payload.len())
                    .or_err("bad regions size")?;
                let mut prev = None;
                for _ in 0..count {
                    let code = cursor.take(2)?;
                    code.iter()
                        .all(u8::is_ascii_uppercase)
                        .or_err("bad region code")?;
                    check_strictly_sorted(&mut prev, code, "unsorted regions")?;
                }
            }
            0x10004 => {
                (ext.owner_kind == 1 && (ext.flags & 1) != 0 && payload.len() >= 24)
                    .or_err("bad NXSM ext")?;
                check_ext_header(&mut cursor, b"NXSM", 24)?;
                let [row_cnt, ext_loc_cnt, ext_opq_cnt, res] = cursor.u32s()?;
                let [row_count, ext_loc_count, ext_opq_count] =
                    [row_cnt, ext_loc_cnt, ext_opq_cnt].map(|v| v as usize);
                let expected_len = 24usize
                    .checked_add(row_count.checked_mul(48).ctx("ovf")?)
                    .and_then(|v| v.checked_add(ext_loc_count.checked_mul(24)?))
                    .and_then(|v| v.checked_add(ext_opq_count.checked_mul(4)?))
                    .ctx("NXSM overflow")?;
                (res == 0
                    && (1..=65_536).contains(&row_count)
                    && ext_loc_count <= 16_384
                    && expected_len == payload.len())
                .or_err("bad NXSM size")?;
                let app = &apps[ext.owner_index as usize];
                let loc_base = (24 + row_count * 48) as u64;
                let opq_base = 24 + row_count * 48 + ext_loc_count * 24;
                let (mut prev_snap, mut ext_loc_cur, mut ext_opq_cur) = (None, 0usize, 0usize);
                for row_idx in 0..row_count {
                    let [
                        snap_idx,
                        title_off,
                        title_len,
                        pub_off,
                        pub_len,
                        icon_idx,
                        nacp_idx,
                        fl,
                        cl,
                        fo,
                        co,
                        rres,
                    ] = record_cursor(payload, 24, row_idx, 48).u32s()?;
                    let [first_loc, cnt_loc, first_opq, cnt_opq] =
                        [fl, cl, fo, co].map(|v| v as usize);
                    (rres == 0
                        && snap_idx >= app.first_snapshot
                        && snap_idx < app.first_snapshot + app.snapshot_count
                        && app.metadata_snapshot != Some(snap_idx))
                    .or_err("bad NXSM row")?;
                    check_strictly_sorted(&mut prev_snap, snap_idx, "unsorted NXSM")?;
                    let title = read_string_ref(string_pool, title_off, title_len, 4096, false)?;
                    let publisher = read_string_ref(string_pool, pub_off, pub_len, 4096, false)?;
                    check_media(icon_idx, &[1, 2], true)?;
                    check_media(nacp_idx, &[4], false)?;
                    (first_loc == ext_loc_cur
                        && first_opq == ext_opq_cur
                        && ext_loc_cur + cnt_loc <= ext_loc_count
                        && ext_opq_cur + cnt_opq <= ext_opq_count)
                        .or_err("NXSM range")?;
                    check_localized_slice(
                        payload,
                        string_pool,
                        loc_base,
                        ext_loc_cur..ext_loc_cur + cnt_loc,
                        &mut check_media,
                    )?;
                    for opq_idx in ext_opq_cur..ext_opq_cur + cnt_opq {
                        check_media(le_u32(payload, opq_base + opq_idx * 4), &[5], false)?;
                    }
                    ext_loc_cur += cnt_loc;
                    ext_opq_cur += cnt_opq;
                    (title.is_some()
                        || publisher.is_some()
                        || icon_idx != ABSENT_INDEX
                        || nacp_idx != ABSENT_INDEX
                        || cnt_loc > 0
                        || cnt_opq > 0)
                        .or_err("empty NXSM row")?;
                }
                (ext_loc_cur == ext_loc_count && ext_opq_cur == ext_opq_count)
                    .or_err("NXSM uncovered")?;
            }
            0x10005 => {
                (ext.owner_kind == 1 && (ext.flags & 1) != 0 && payload.len() >= 16)
                    .or_err("bad NXNM ext")?;
                check_ext_header(&mut cursor, b"NXNM", 16)?;
                let (count, res) = (cursor.u32()? as usize, cursor.u32()?);
                let app = &apps[ext.owner_index as usize];
                (res == 0
                    && (1..=app.snapshot_count as usize).contains(&count)
                    && 16 + count * 16 == payload.len())
                .or_err("bad NXNM size")?;
                let mut prev_snap = None;
                for _ in 0..count {
                    let [snap_idx, npdm_idx, firmware, flags] = cursor.u32s()?;
                    let has_fw = (flags & 1) != 0;
                    ((flags & !1) == 0
                        && (has_fw || firmware == 0)
                        && (npdm_idx != ABSENT_INDEX || has_fw))
                        .or_err("bad NXNM row")?;
                    (snap_idx >= app.first_snapshot
                        && snap_idx < app.first_snapshot + app.snapshot_count)
                        .or_err("NXNM si OOB")?;
                    check_strictly_sorted(&mut prev_snap, snap_idx, "unsorted NXNM")?;
                    if npdm_idx != ABSENT_INDEX {
                        let prog_idx = snaps[snap_idx as usize]
                            .program_index
                            .ctx("NXNM NPDM needs program")?;
                        (prog_npdms[prog_idx as usize] == ABSENT_INDEX)
                            .or_err("NXNM NPDM conflict")?;
                        check_media(npdm_idx, &[3], false)?;
                    }
                    if has_fw {
                        snaps[snap_idx as usize].required_firmware = Some(firmware);
                    }
                }
            }
            0x10006 => {
                (ext.owner_kind == 1 && (ext.flags & 1) == 0).or_err("bad rebuild recipes ext")?
            }
            0x10008 => {
                (hdr.minor >= 3
                    && ext.owner_kind == 1
                    && (ext.flags & 1) != 0
                    && payload.len() >= 16)
                    .or_err("bad NXSR ext")?;
                check_ext_header(&mut cursor, b"NXSR", 16)?;
                let (count, res) = (cursor.u32()? as usize, cursor.u32()?);
                (res == 0 && (1..=4096).contains(&count) && 16 + count * 8 == payload.len())
                    .or_err("bad NXSR size")?;
                total_src_res = total_src_res.saturating_add(count);
                (total_src_res <= 4096).or_err("total NXSR > 4096")?;
                let mut prev = None;
                for _ in 0..count {
                    let [kind, root_dir] = cursor.u32s()?;
                    (kind <= 1 && (root_dir as usize) < dir_count).or_err("bad NXSR entry")?;
                    check_strictly_sorted(&mut prev, (kind, root_dir), "unsorted NXSR")?;
                    src_resources.push(NxSourceResourceInfo {
                        application_index: ext.owner_index,
                        kind,
                        root_directory: root_dir,
                    });
                }
            }
            0x10009 => {
                (ext.owner_kind == 0 && (ext.flags & 1) == 0 && payload.len() == 16)
                    .or_err("bad NXEX ext")?;
                check_ext_header(&mut cursor, b"NXEX", 16)?;
                let (root_dir, res) = (cursor.u32()?, cursor.u32()?);
                (res == 0 && (root_dir as usize) < dir_count).or_err("bad NXEX root")?;
                extra_root = Some(root_dir);
            }
            _ => {}
        }
    }
    (hdr.minor != 3 || !src_resources.is_empty()).or_err("NX 0.3 requires Source Resources")?;
    (hdr.minor != 2 || src_resources.is_empty()).or_err("NX 0.2 forbids Source Resources")?;
    media_refs
        .iter()
        .all(|&refs| refs > 0)
        .or_err("unreferenced NX media record")?;
    Ok(ParsedCatalog {
        apps,
        progs,
        snaps,
        deps,
        src_resources,
        extra_root,
    })
}

fn validate_trees(
    catalog: &mut ParsedCatalog,
    dirs: &[DirRecord],
    files: &[FileRecord],
    entries: &[EntryRecord],
    path_pool: &[u8],
) -> Result<(), String> {
    let (mut seen_identities, mut snap_dirs, mut snap_files) =
        (HashSet::new(), HashSet::new(), HashSet::new());
    for (snap_idx, snap) in catalog.snaps.iter_mut().enumerate() {
        let app = &catalog.apps[snap.application_index as usize];
        let prog_id = snap
            .program_index
            .map_or(u64::MAX, |idx| catalog.progs[idx as usize].id);
        let (mut visited_dirs, mut visited_files) =
            (HashSet::from([snap.root_directory]), HashSet::new());
        let mut nodes = vec![(1u8, String::new(), 0u64, [0u8; 32])];
        let (mut logical_sum, mut has_exefs, mut has_romfs, mut has_nca, mut file_count) =
            (0u64, false, false, false, 0usize);
        let mut stack = vec![(snap.root_directory, String::new(), 0usize)];
        while let Some((dir_idx, rel_path, depth)) = stack.pop() {
            (depth <= 256).or_err("NX dir depth > 256")?;
            snap_dirs.insert(dir_idx);
            let dir = &dirs[dir_idx as usize];
            for entry_idx in dir.first_entry..dir.first_entry + dir.entry_count {
                let entry = &entries[entry_idx as usize];
                let start = entry.name_offset as usize;
                let name = std::str::from_utf8(&path_pool[start..start + entry.name_len as usize])
                    .ctx("bad UTF-8")?;
                if depth == 0 {
                    has_exefs |= entry.kind == 1 && name == "exefs";
                    has_romfs |= entry.kind == 1 && name == "romfs";
                    has_nca |= entry.kind == 2 && name.to_ascii_lowercase().ends_with(".nca");
                }
                let child_path = if rel_path.is_empty() {
                    name.into()
                } else {
                    format!("{rel_path}/{name}")
                };
                if entry.kind == 1 {
                    visited_dirs
                        .insert(entry.target_index)
                        .or_err("cyclic/repeated NX dir")?;
                    nodes.push((1, child_path.clone(), 0, [0; 32]));
                    stack.push((entry.target_index, child_path, depth + 1));
                } else {
                    visited_files
                        .insert(entry.target_index)
                        .or_err("repeated NX file")?;
                    snap_files.insert(entry.target_index);
                    let file_rec = &files[entry.target_index as usize];
                    logical_sum = logical_sum
                        .checked_add(file_rec.logical_size)
                        .ctx("snap size overflow")?;
                    file_count += 1;
                    nodes.push((2, child_path, file_rec.logical_size, file_rec.sha256));
                }
            }
        }
        (logical_sum == snap.logical_size).or_err("NX snapshot logical_size mismatch")?;
        nodes.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
        let mut hasher = Sha256::new();
        for chunk in [
            b"NX-SNAPSHOT-ID\0".as_slice(),
            &3u16.to_le_bytes(),
            &[app.platform.as_u8()],
            &app.id.to_le_bytes(),
            &prog_id.to_le_bytes(),
            &[snap.kind.as_u8()],
            &snap.numeric_version.to_le_bytes(),
            &snap.content_id,
            &(nodes.len() as u32).to_le_bytes(),
        ] {
            hasher.update(chunk);
        }
        for (kind, path, size, sha) in &nodes {
            hasher.update([*kind]);
            hasher.update((path.len() as u32).to_le_bytes());
            hasher.update(path.as_bytes());
            if *kind == 2 {
                hasher.update(size.to_le_bytes());
                hasher.update(sha);
            }
        }
        (hasher.finalize().as_slice() == snap.identity)
            .or_err(&format!("NX snapshot {snap_idx} identity mismatch"))?;
        seen_identities
            .insert(snap.identity)
            .or_err("duplicate NX snapshot identity")?;
        snap.is_tree = (snap.kind == NxSnapshotKind::Dlc && (snap.flags & 2) != 0) || !has_nca;
        snap.has_exefs = has_exefs;
        snap.has_romfs = has_romfs;
        snap.file_count = file_count;
    }

    let (mut res_dirs, mut res_files) = (HashSet::new(), HashSet::new());
    for res in &catalog.src_resources {
        (!snap_dirs.contains(&res.root_directory) && res_dirs.insert(res.root_directory))
            .or_err("NXSR dir overlap")?;
        let dir = &dirs[res.root_directory as usize];
        (dir.entry_count > 0).or_err("empty NXSR dir")?;
        for entry_idx in dir.first_entry..dir.first_entry + dir.entry_count {
            let entry = &entries[entry_idx as usize];
            (entry.kind == 2
                && !snap_files.contains(&entry.target_index)
                && res_files.insert(entry.target_index))
            .or_err("bad NXSR file")?;
        }
        if res.kind == 1 {
            (dir.entry_count == 1).or_err("NXSR sysupdate must have 1 file")?;
            let entry = &entries[dir.first_entry as usize];
            let start = entry.name_offset as usize;
            (&path_pool[start..start + entry.name_len as usize] == b"partition.hfs0")
                .or_err("NXSR sysupdate file must be partition.hfs0")?;
        }
    }
    if let Some(extra_root) = catalog.extra_root {
        (!snap_dirs.contains(&extra_root)
            && !res_dirs.contains(&extra_root)
            && dirs[extra_root as usize].entry_count > 0)
            .or_err("bad NXEX root")?;
        let (mut extra_dirs, mut extra_files, mut stack) = (
            HashSet::from([extra_root]),
            HashSet::new(),
            vec![(extra_root, 0usize)],
        );
        while let Some((dir_idx, depth)) = stack.pop() {
            (depth <= 256).or_err("NXEX depth > 256")?;
            let dir = &dirs[dir_idx as usize];
            for entry_idx in dir.first_entry..dir.first_entry + dir.entry_count {
                let entry = &entries[entry_idx as usize];
                if entry.kind == 1 {
                    (!snap_dirs.contains(&entry.target_index)
                        && !res_dirs.contains(&entry.target_index)
                        && extra_dirs.insert(entry.target_index))
                    .or_err("NXEX dir overlap")?;
                    stack.push((entry.target_index, depth + 1));
                } else {
                    (!snap_files.contains(&entry.target_index)
                        && !res_files.contains(&entry.target_index)
                        && extra_files.insert(entry.target_index))
                    .or_err("NXEX file overlap")?;
                }
            }
        }
    }
    Ok(())
}

pub fn extract_nx<L: FnMut(String), P: FnMut(ProgressEvent)>(
    archive_path: &Path,
    out_dir: &Path,
    verify: bool,
    cancelled: &AtomicBool,
    log: &mut L,
    on_progress: &mut P,
) -> Result<(), String> {
    (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
    let existed = prepare_empty_output_dir(out_dir)?;
    let res = extract_nx_prepared(archive_path, out_dir, verify, cancelled, log, on_progress).map(
        |(files, bytes)| {
            on_progress(ProgressEvent::determinate("Complete", files, files, "", 0));
            log(format!(
                "Done. Extracted {files} files ({}) to {}.",
                format_size(bytes),
                out_dir.display()
            ));
        },
    );
    if res.is_err() {
        cleanup_output_dir(out_dir, existed);
    }
    res
}

pub fn extract_nx_archives<L: FnMut(String), P: FnMut(ProgressEvent)>(
    archives: &[PathBuf],
    out_dir: &Path,
    verify: bool,
    cancelled: &AtomicBool,
    log: &mut L,
    on_progress: &mut P,
) -> Result<(), String> {
    (!archives.is_empty()).or_err("Choose at least one NX archive.")?;
    (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
    for archive in archives {
        archive
            .is_file()
            .or_err(&format!("File not found: {}", archive.display()))?;
    }
    if archives.len() == 1 {
        return extract_nx(&archives[0], out_dir, verify, cancelled, log, on_progress);
    }
    let (existed, mut used_stems) = (prepare_empty_output_dir(out_dir)?, HashSet::new());
    let res = (|| -> Result<(), String> {
        let (mut total_files, mut total_bytes) = (0usize, 0u64);
        for (idx, path) in archives.iter().enumerate() {
            (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
            let base = path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("archive");
            let (mut folder, mut suffix) = (base.to_string(), 2usize);
            while !used_stems.insert(folder.clone()) {
                folder = format!("{base}_{suffix}");
                suffix += 1;
            }
            let target = out_dir.join(&folder);
            fs::create_dir_all(&target).ctx("mkdir")?;
            log(format!(
                "[{}/{}] Extracting {}",
                idx + 1,
                archives.len(),
                path.display()
            ));
            let (files, bytes) =
                extract_nx_prepared(path, &target, verify, cancelled, log, on_progress)?;
            total_files += files;
            total_bytes = total_bytes.saturating_add(bytes);
        }
        on_progress(ProgressEvent::determinate(
            "Complete",
            total_files,
            total_files,
            "",
            0,
        ));
        log(format!(
            "Done. Extracted {total_files} files ({}) from {} NX archives to {}.",
            format_size(total_bytes),
            archives.len(),
            out_dir.display()
        ));
        Ok(())
    })();
    if res.is_err() {
        cleanup_output_dir(out_dir, existed);
    }
    res
}

fn snapshot_title_id(archive: &NxArchive, snap: &NxSnapshotInfo) -> u64 {
    let app = &archive.applications()[snap.application_index as usize];
    if snap.kind == NxSnapshotKind::Dlc {
        snap.addon_title_id().unwrap_or(app.id)
    } else {
        snap.program_index
            .and_then(|idx| archive.programs().get(idx as usize))
            .map_or(app.id, |prog| prog.id)
    }
}

fn extract_nx_prepared<L: FnMut(String), P: FnMut(ProgressEvent)>(
    path: &Path,
    out_dir: &Path,
    verify: bool,
    cancelled: &AtomicBool,
    log: &mut L,
    on_progress: &mut P,
) -> Result<(usize, u64), String> {
    let file_name = path.file_name().map_or_else(
        || path.display().to_string(),
        |s| s.to_string_lossy().into_owned(),
    );
    on_progress(ProgressEvent::indeterminate("Reading metadata…"));
    let archive = NxArchive::open(path)?;
    let (ver_major, ver_minor) = archive.version();
    let snap_count = archive.snapshots().len();
    let (total_files, total_bytes) = archive
        .snapshots()
        .iter()
        .fold((0usize, 0u64), |(files, bytes), snap| {
            (files + snap.file_count, bytes + snap.logical_size)
        });
    log(format!(
        "[NX] {file_name} ({}, v{ver_major}.{ver_minor}, gen {})",
        format_size(archive.file_size()),
        archive.generation()
    ));
    let snap_word = if snap_count == 1 {
        "snapshot"
    } else {
        "snapshots"
    };
    log(format!(
        "[NX] Manifest & index verified · {snap_count} {snap_word}, {} blocks, {total_files} files ({})",
        archive.block_count(),
        format_size(total_bytes)
    ));

    let dests = archive.snapshot_destinations(out_dir);
    for (idx, (snap, dest)) in archive.snapshots().iter().zip(&dests).enumerate() {
        let app = &archive.applications()[snap.application_index as usize];
        let title_id = snapshot_title_id(&archive, snap);
        let mut meta_parts = Vec::new();
        if snap.kind != NxSnapshotKind::Dlc
            && let Some(ref title) = app.title
        {
            meta_parts.push(title.clone());
        }
        if let Some(ref disp_ver) = snap.display_version {
            meta_parts.push(if disp_ver.starts_with(['v', 'V']) {
                disp_ver.clone()
            } else {
                format!("v{disp_ver}")
            });
        }
        if snap.kind != NxSnapshotKind::Dlc
            && let Some(ref publisher) = app.publisher
        {
            meta_parts.push(publisher.clone());
        }
        let meta_suffix = if meta_parts.is_empty() {
            String::new()
        } else {
            format!(" · {}", meta_parts.join(" · "))
        };
        let dest_tail = if snap.is_tree {
            format!(" -> {}", dest.display())
        } else {
            String::new()
        };
        let native_tag = if snap.is_tree { "" } else { " [native]" };
        log(format!(
            "  [Snapshot {}/{snap_count}] {} {title_id:016X} v{}{meta_suffix}{native_tag} — {} files ({}){dest_tail}",
            idx + 1,
            snap.kind.label(),
            snap.numeric_version,
            snap.file_count,
            format_size(snap.logical_size)
        ));
    }

    let tree_snaps: Vec<usize> = archive
        .snapshots()
        .iter()
        .enumerate()
        .filter(|(_, s)| s.is_tree)
        .map(|(i, _)| i)
        .collect();
    let tree_total_bytes: u64 = tree_snaps
        .iter()
        .map(|&idx| archive.snapshots()[idx].logical_size)
        .sum();
    let native_apps: Vec<usize> = archive
        .applications()
        .iter()
        .enumerate()
        .filter(|(_, app)| {
            (app.first_snapshot..app.first_snapshot + app.snapshot_count)
                .any(|idx| !archive.snapshots()[idx as usize].is_tree)
        })
        .map(|(idx, _)| idx)
        .collect();
    let mut native_total_bytes = 0u64;
    for &app_idx in &native_apps {
        native_total_bytes =
            native_total_bytes.saturating_add(archive.measure_native_app(app_idx as u32)?);
    }

    let (mut done_files, mut done_bytes, mut used_dests) = (0usize, 0u64, BTreeSet::new());
    let id_counts = archive.app_id_counts();
    let mut ctx = ExtractProgressCtx {
        cancelled,
        done_bytes: 0,
        total_bytes: native_total_bytes.saturating_add(tree_total_bytes),
        last_emit: Instant::now(),
        log,
        on_progress,
    };
    for app_idx in native_apps {
        let app_root = archive.app_root(out_dir, app_idx, &id_counts);
        let (files, bytes) =
            archive.extract_native_app(app_idx as u32, &app_root, &mut used_dests, &mut ctx)?;
        done_files += files;
        done_bytes = done_bytes.saturating_add(bytes);
    }
    if tree_snaps.is_empty() {
        return Ok((done_files, done_bytes));
    }

    ctx.total_bytes = ctx
        .total_bytes
        .max(ctx.done_bytes.saturating_add(tree_total_bytes));
    let mut src = File::open(path).ctx("open")?;
    let mut tree_buf = TreeExtractBuf {
        src: &mut src,
        verify,
        raw_buf: Vec::new(),
        dec_buf: Vec::new(),
        dctx: zstd::zstd_safe::DCtx::create(),
        extracted_files: done_files,
    };
    for snap_idx in tree_snaps {
        ctx.check_cancelled()?;
        let snap = &archive.snapshots()[snap_idx];
        let dest = &dests[snap_idx];
        used_dests
            .insert(dest.clone())
            .or_err("Duplicate NX snapshot destination")?;
        let stage = match snap.kind {
            NxSnapshotKind::Dlc => "Extracting DLC…",
            NxSnapshotKind::Update | NxSnapshotKind::StandaloneUpdate => "Extracting update…",
            _ if snap.has_exefs => "Extracting ExeFS…",
            _ if snap.has_romfs => "Extracting RomFS…",
            _ => "Extracting files…",
        };
        let title_suffix = archive.applications()[snap.application_index as usize]
            .title
            .as_deref()
            .filter(|_| snap.kind != NxSnapshotKind::Dlc)
            .map_or(String::new(), |title| format!(" ({title})"));
        (ctx.log)(format!(
            "Extracting {} {:016X} v{}{title_suffix} -> {}",
            snap.kind.label(),
            snapshot_title_id(&archive, snap),
            snap.numeric_version,
            dest.display()
        ));
        ctx.emit(stage, "", true);
        let mut partition_log =
            PartitionLog::new(snap.kind.label(), snap.file_count, snap.logical_size);
        archive.extract_dir(
            &mut tree_buf,
            &mut ctx,
            snap.root_directory,
            dest,
            "",
            0,
            snap.kind,
            stage,
            &mut partition_log,
        )?;
    }
    Ok((tree_buf.extracted_files, ctx.done_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_bytes(buf: &mut [u8], offset: usize, value: &[u8]) {
        buf[offset..offset + value.len()].copy_from_slice(value);
    }

    fn pad_align(buf: &mut Vec<u8>, align: usize) {
        if !buf.len().is_multiple_of(align) {
            buf.resize(buf.len() + align - buf.len() % align, 0);
        }
    }

    #[test]
    fn crc32c_and_lang_validation() {
        assert_eq!((crc32c(b"123456789"), crc32c(b"")), (0xE306_9283, 0));
        for valid in ["en", "en-us", "pt-br"] {
            assert!(validate_lang_tag(valid).is_ok());
        }
        for invalid in ["EN", "en-", "-en", "en--us", "en-123456789"] {
            assert!(validate_lang_tag(invalid).is_err());
        }
    }

    #[test]
    fn header_page_and_slot_validation() {
        let mut page = vec![0u8; HEADER_PAGE_SIZE];
        for (offset, bytes) in [
            (0, b"NXAR".as_slice()),
            (6, &2u16.to_le_bytes()),
            (8, &(HEADER_SIZE as u32).to_le_bytes()),
            (12, &1u16.to_le_bytes()),
            (16, &HEADER_AREA_SIZE.to_le_bytes()),
            (224, &CHECK_SLICE_SIZE.to_le_bytes()),
        ] {
            put_bytes(&mut page, offset, bytes);
        }
        let crc = crc32c(&page[..252]).to_le_bytes();
        put_bytes(&mut page, 252, &crc);
        let parsed = parse_header_page(&page, "slot A").unwrap();
        assert!(validate_header(&parsed, HEADER_AREA_SIZE).is_ok());
        assert!(matches!(
            validate_header(&parsed, HEADER_AREA_SIZE - 1),
            Err(HeaderValidationError::Recoverable(_))
        ));

        let mut bad_padding = page.clone();
        bad_padding[HEADER_SIZE] = 1;
        assert!(parse_header_page(&bad_padding, "slot A").is_err());

        put_bytes(&mut page, 12, &2u16.to_le_bytes());
        let bad_feat_crc = crc32c(&page[..252]).to_le_bytes();
        put_bytes(&mut page, 252, &bad_feat_crc);
        assert!(matches!(
            validate_header(
                &parse_header_page(&page, "slot A").unwrap(),
                HEADER_AREA_SIZE
            ),
            Err(HeaderValidationError::Unsupported(_))
        ));
    }

    #[test]
    fn program_root_non_primary() {
        let make_prog = |id| NxProgramInfo {
            id,
            application_index: 0,
            kind: 0,
            flags: 0,
            content_id: [0; 16],
            first_snapshot: 0,
            snapshot_count: 0,
        };
        let archive = NxArchive {
            applications: vec![NxApplicationInfo {
                id: 0x0100_0000_0001_0000,
                platform: NxPlatform::Switch1,
                flags: 0,
                first_program: 0,
                program_count: 2,
                first_snapshot: 0,
                snapshot_count: 0,
                title: None,
                publisher: None,
                metadata_snapshot: None,
                required_firmware: None,
            }],
            programs: vec![
                make_prog(0x0100_0000_0001_0000),
                make_prog(0x0100_0000_0001_0001),
            ],
            ..Default::default()
        };
        let root = Path::new("/tmp/app_root");
        assert_eq!(archive.program_root(root, 0, Some(0)), root);
        assert_eq!(
            archive.program_root(root, 0, Some(1)),
            root.join("programs/0100000000010001")
        );
    }

    fn build_nx(spec: &[(&str, &[u8], bool)], include_orphan: bool) -> Vec<u8> {
        let mut out = vec![0u8; HEADER_AREA_SIZE as usize];
        let (mut blocks, mut integrity, mut file_recs, mut block_refs) =
            (vec![], vec![], vec![], vec![]);
        for &(_, data, compress) in spec {
            let first_ref = block_refs.len() as u32;
            let sha: [u8; 32] = Sha256::digest(data).into();
            if !data.is_empty() {
                pad_align(&mut out, 16);
                let offset = out.len() as u64;
                let (stored, codec) = if compress {
                    (zstd::bulk::compress(data, 1).unwrap(), 1u8)
                } else {
                    (data.to_vec(), 0)
                };
                out.extend_from_slice(&stored);
                let first_check = integrity.len() as u32;
                integrity.extend(data.chunks(CHECK_SLICE_SIZE as usize).map(crc32c));
                block_refs.push(blocks.len() as u32);
                blocks.push((
                    offset,
                    stored.len() as u32,
                    data.len() as u32,
                    codec,
                    first_check,
                ));
                file_recs.push((data.len() as u64, first_ref, 1u32, sha));
            } else {
                file_recs.push((0u64, first_ref, 0u32, sha));
            }
        }
        if include_orphan {
            pad_align(&mut out, 16);
            let orphan = b"orphan-block-payload";
            let (offset, first_check) = (out.len() as u64, integrity.len() as u32);
            out.extend_from_slice(orphan);
            integrity.push(crc32c(orphan));
            blocks.push((
                offset,
                orphan.len() as u32,
                orphan.len() as u32,
                0,
                first_check,
            ));
        }
        let (data_off, data_size) = if blocks.is_empty() {
            (0, 0)
        } else {
            (HEADER_AREA_SIZE, out.len() as u64 - HEADER_AREA_SIZE)
        };

        pad_align(&mut out, 16);
        let (cat_off, app_id) = (out.len() as u64, 0x0100_0000_0001_0000u64);
        let mut nodes: Vec<_> = std::iter::once((1u8, "", 0u64, [0u8; 32]))
            .chain(
                spec.iter()
                    .enumerate()
                    .map(|(idx, &(name, data, _))| (2, name, data.len() as u64, file_recs[idx].3)),
            )
            .collect();
        let logical_sum: u64 = spec.iter().map(|(_, data, _)| data.len() as u64).sum();
        nodes.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
        let mut id_hasher = Sha256::new();
        for chunk in [
            b"NX-SNAPSHOT-ID\0".as_slice(),
            &3u16.to_le_bytes(),
            &[1],
            &app_id.to_le_bytes(),
            &app_id.to_le_bytes(),
            &[0],
            &[0; 20],
            &(nodes.len() as u32).to_le_bytes(),
        ] {
            id_hasher.update(chunk);
        }
        for (kind, path, size, sha) in &nodes {
            id_hasher.update([*kind]);
            id_hasher.update((path.len() as u32).to_le_bytes());
            id_hasher.update(path.as_bytes());
            if *kind == 2 {
                id_hasher.update(size.to_le_bytes());
                id_hasher.update(sha);
            }
        }
        let snap_id: [u8; 32] = id_hasher.finalize().into();

        let cat_size = 392u64;
        let mut catalog = vec![0u8; cat_size as usize];
        put_bytes(&mut catalog, 0, b"NXCT");
        for (offset, val) in [(4, 1u16), (6, 128)] {
            put_bytes(&mut catalog, offset, &val.to_le_bytes());
        }
        for (offset, val) in [
            (8, cat_size),
            (48, 128),
            (56, 208),
            (64, 272),
            (96, cat_size),
            (128, app_id),
            (208, app_id),
            (288, logical_sum),
        ] {
            put_bytes(&mut catalog, offset, &val.to_le_bytes());
        }
        for (offset, val) in [
            (20, 1u32),
            (24, 1),
            (28, 1),
            (144, 1),
            (152, 1),
            (244, 1),
            (156, ABSENT_INDEX),
            (164, ABSENT_INDEX),
            (172, ABSENT_INDEX),
            (184, ABSENT_INDEX),
            (196, ABSENT_INDEX),
            (248, ABSENT_INDEX),
            (296, ABSENT_INDEX),
        ] {
            put_bytes(&mut catalog, offset, &val.to_le_bytes());
        }
        (catalog[136], catalog[137]) = (1, 1);
        put_bytes(&mut catalog, 328, &snap_id);
        let cat_sha: [u8; 32] = Sha256::digest(&catalog).into();
        out.extend_from_slice(&catalog);

        pad_align(&mut out, 16);
        let man_off = out.len() as u64;
        let mut sorted_idx: Vec<usize> = (0..spec.len()).collect();
        sorted_idx.sort_by(|&a, &b| spec[a].0.as_bytes().cmp(spec[b].0.as_bytes()));
        let (mut path_pool, mut spans) = (Vec::new(), Vec::new());
        for &idx in &sorted_idx {
            spans.push((path_pool.len() as u64, spec[idx].0.len() as u32, idx as u32));
            path_pool.extend_from_slice(spec[idx].0.as_bytes());
        }
        let mut manifest = vec![0u8; 112];
        put_bytes(&mut manifest, 100, &(sorted_idx.len() as u32).to_le_bytes());
        let file_off = if !file_recs.is_empty() {
            pad_align(&mut manifest, 8);
            let off = manifest.len() as u64;
            for &(size, first_ref, blk_cnt, sha) in &file_recs {
                for chunk in [
                    &size.to_le_bytes()[..],
                    &first_ref.to_le_bytes(),
                    &blk_cnt.to_le_bytes(),
                    &[20, 0, 0, 0],
                    &sha,
                    &[0; 12],
                ] {
                    manifest.extend_from_slice(chunk);
                }
            }
            off
        } else {
            0
        };
        let entry_off = if !spans.is_empty() {
            pad_align(&mut manifest, 8);
            let off = manifest.len() as u64;
            manifest.resize(manifest.len() + spans.len() * 24, 0);
            off
        } else {
            0
        };
        let ref_off = if !block_refs.is_empty() {
            pad_align(&mut manifest, 4);
            let off = manifest.len() as u64;
            for &blk_ref in &block_refs {
                manifest.extend_from_slice(&blk_ref.to_le_bytes());
            }
            off
        } else {
            0
        };
        pad_align(&mut manifest, 8);
        let pool_off = manifest.len() as u64;
        manifest.extend_from_slice(&path_pool);
        for (idx, &(rel_off, len, target)) in spans.iter().enumerate() {
            let at = entry_off as usize + idx * 24;
            put_bytes(&mut manifest, at, &(pool_off + rel_off).to_le_bytes());
            put_bytes(&mut manifest, at + 8, &len.to_le_bytes());
            put_bytes(&mut manifest, at + 12, &target.to_le_bytes());
            manifest[at + 16] = 2;
        }
        let man_size = manifest.len() as u64;
        put_bytes(&mut manifest, 0, b"NXMF");
        for (offset, val) in [(4, 1u16), (6, 96)] {
            put_bytes(&mut manifest, offset, &val.to_le_bytes());
        }
        for (offset, val) in [
            (16, 1u32),
            (20, file_recs.len() as u32),
            (24, spans.len() as u32),
            (28, block_refs.len() as u32),
        ] {
            put_bytes(&mut manifest, offset, &val.to_le_bytes());
        }
        for (offset, val) in [
            (8, man_size),
            (32, 96),
            (40, file_off),
            (48, entry_off),
            (56, ref_off),
            (64, pool_off),
            (72, path_pool.len() as u64),
        ] {
            put_bytes(&mut manifest, offset, &val.to_le_bytes());
        }
        let man_sha: [u8; 32] = Sha256::digest(&manifest).into();
        out.extend_from_slice(&manifest);

        let (idx_off, int_off, int_size, idx_sha) = if blocks.is_empty() {
            (0, 0, 0, EMPTY_SHA256)
        } else {
            pad_align(&mut out, 16);
            let idx_off = out.len() as u64;
            let (mut idx_bytes, mut int_bytes) = (Vec::new(), Vec::new());
            for &(off, stored, logical, codec, first_check) in &blocks {
                for chunk in [
                    &off.to_le_bytes()[..],
                    &stored.to_le_bytes(),
                    &logical.to_le_bytes(),
                    &[codec, 0, 0, 0],
                    &first_check.to_le_bytes(),
                ] {
                    idx_bytes.extend_from_slice(chunk);
                }
            }
            out.extend_from_slice(&idx_bytes);
            pad_align(&mut out, 16);
            let int_off = out.len() as u64;
            for &crc in &integrity {
                int_bytes.extend_from_slice(&crc.to_le_bytes());
            }
            out.extend_from_slice(&int_bytes);
            let mut sha = Sha256::new();
            sha.update(&idx_bytes);
            sha.update(&int_bytes);
            (
                idx_off,
                int_off,
                int_bytes.len() as u64,
                sha.finalize().into(),
            )
        };

        let archive_size = out.len() as u64;
        let mut page = vec![0u8; HEADER_PAGE_SIZE];
        put_bytes(&mut page, 0, b"NXAR");
        for (offset, val) in [(6, 2u16), (12, 1)] {
            put_bytes(&mut page, offset, &val.to_le_bytes());
        }
        for (offset, val) in [(8, HEADER_SIZE as u32), (224, CHECK_SLICE_SIZE)] {
            put_bytes(&mut page, offset, &val.to_le_bytes());
        }
        for (offset, val) in [
            (16, archive_size),
            (24, cat_off),
            (32, cat_size),
            (56, data_off),
            (64, data_size),
            (72, man_off),
            (80, man_size),
            (88, idx_off),
            (96, blocks.len() as u64),
            (104, int_off),
            (112, int_size),
            (216, 1),
        ] {
            put_bytes(&mut page, offset, &val.to_le_bytes());
        }
        put_bytes(&mut page, 120, &cat_sha);
        put_bytes(&mut page, 152, &man_sha);
        put_bytes(&mut page, 184, &idx_sha);
        let crc = crc32c(&page[..252]).to_le_bytes();
        put_bytes(&mut page, 252, &crc);
        put_bytes(&mut out, 0, &page);
        put_bytes(&mut out, HEADER_PAGE_SIZE, &page);
        out
    }

    #[test]
    fn streaming_open_verify_and_extract() {
        let tmp = tempfile::tempdir().unwrap();
        let archive_path = tmp.path().join("sample.nx");
        let zstd_data = b"hello zstd world ".repeat(1024);
        let raw_data = b"raw-file-bytes".to_vec();
        fs::write(
            &archive_path,
            build_nx(
                &[
                    ("a_zstd.bin", &zstd_data, true),
                    ("b_raw.bin", &raw_data, false),
                ],
                true,
            ),
        )
        .unwrap();
        let archive = NxArchive::open(&archive_path).unwrap();
        assert_eq!(
            (
                archive.snapshots().len(),
                archive.snapshots()[0].is_tree,
                archive.snapshots()[0].file_count
            ),
            (1, true, 2)
        );
        archive.verify_full().unwrap();
        let out_dir = tmp.path().join("out");
        extract_nx(
            &archive_path,
            &out_dir,
            true,
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(fs::read(out_dir.join("a_zstd.bin")).unwrap(), zstd_data);
        assert_eq!(fs::read(out_dir.join("b_raw.bin")).unwrap(), raw_data);
    }

    #[test]
    fn corrupt_dnca_errors_while_non_dnca_falls_back() {
        let tmp = tempfile::tempdir().unwrap();
        let mut non_dnca = vec![0u8; 0xC00];
        put_bytes(&mut non_dnca, 0x200, b"NCA3");
        let ok_path = tmp.path().join("ok.nx");
        fs::write(&ok_path, build_nx(&[("enc.nca", &non_dnca, false)], false)).unwrap();
        assert!(NxArchive::open(&ok_path).unwrap().snapshots()[0].is_tree);

        let mut bad_dnca = vec![0u8; 0x1000];
        put_bytes(&mut bad_dnca, 0x200, b"DNCA");
        bad_dnca[0x205] = 1;
        put_bytes(&mut bad_dnca, 0x240, &6u32.to_le_bytes());
        put_bytes(&mut bad_dnca, 0x244, &8u32.to_le_bytes());
        bad_dnca[0x248] = 1;
        let bad_path = tmp.path().join("bad.nx");
        fs::write(
            &bad_path,
            build_nx(&[("broken.cnmt.nca", &bad_dnca, false)], false),
        )
        .unwrap();
        assert!(
            NxArchive::open(&bad_path)
                .err()
                .unwrap()
                .contains("FsHeader SHA-256 mismatch")
        );
    }
}
