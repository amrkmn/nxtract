use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::extractor::ProgressEvent;
use crate::nup::{checked_name, cleanup_output_dir, format_size, prepare_empty_output_dir};
use crate::switch::cnmt::{Cnmt, ContentType};
use crate::switch::nca::{FsType, Nca, NcaContentType};

const HEADER_MAGIC: &[u8; 4] = b"NXAR";
const HEADER_SIZE: usize = 256;
const HEADER_PAGE_SIZE: usize = 4096;
const HEADER_AREA_SIZE: u64 = 8192;
const REQUIRED_FEATURES_PROFILE: u16 = 1;
const CHECK_SIZE_BYTES: u32 = 16 * 1024;
const DATA_START_OFFSET: u64 = 8192;
const ALIGN_16: u64 = 16;
const ALIGN_8: u64 = 8;
const ABSENT_U32: u32 = u32::MAX;
const NO_PROGRAM_ID: u64 = u64::MAX;

const CATALOG_MAGIC: &[u8; 4] = b"NXCT";
const CATALOG_HEADER_SIZE: usize = 128;
const APPLICATION_SIZE: usize = 80;
const PROGRAM_SIZE: usize = 64;
const SNAPSHOT_SIZE: usize = 120;
const LOCALIZED_SIZE: usize = 24;
const DEPENDENCY_SIZE: usize = 56;
const EXTENSION_SIZE: usize = 32;

const MEDIA_MAGIC: &[u8; 4] = b"NXMD";
const MEDIA_HEADER_SIZE: usize = 32;
const MEDIA_RECORD_SIZE: usize = 64;

const MANIFEST_MAGIC: &[u8; 4] = b"NXMF";
const MANIFEST_HEADER_SIZE: usize = 96;
const DIRECTORY_SIZE: usize = 16;
const FILE_SIZE: usize = 64;
const ENTRY_SIZE: usize = 24;
const BLOCK_REF_SIZE: usize = 4;

const BLOCK_SIZE: usize = 24;
const INTEGRITY_ENTRY_SIZE: usize = 4;

const EXT_REQ_FIRMWARE: u32 = 0x0001_0001;
const EXT_SUPPORTED_LANGUAGES: u32 = 0x0001_0002;
const EXT_REGIONS: u32 = 0x0001_0003;
const EXT_METADATA_HISTORY: u32 = 0x0001_0004;
const EXT_NATIVE_METADATA: u32 = 0x0001_0005;
const EXT_REBUILD_RECIPES: u32 = 0x0001_0006;
const EXT_SOURCE_RESOURCES: u32 = 0x0001_0008;
const EXT_EXTRA_FILES: u32 = 0x0001_0009;

const APP_FLAG_HAS_BASE: u8 = 0x01;
const APP_FLAG_HAS_DLC: u8 = 0x02;
const PROG_FLAG_CONTENT_ID: u8 = 0x01;
const SNAP_FLAG_BUILD_ID: u8 = 0x01;
const SNAP_FLAG_ADDON_TITLE_ID: u8 = 0x02;

const MEDIA_TYPE_PNG: u16 = 1;
const MEDIA_TYPE_JPEG: u16 = 2;
const MEDIA_TYPE_NPDM: u16 = 3;
const MEDIA_TYPE_NACP: u16 = 4;
const MEDIA_TYPE_OPAQUE: u16 = 5;

const MAX_ARCHIVE_SIZE: u64 = i64::MAX as u64;
const MAX_CATALOG_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MEDIA_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_MEDIA_RECORD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_MANIFEST_PATH_POOL: u64 = 2 * 1024 * 1024 * 1024;
const MAX_APPLICATIONS: usize = 4_096;
const MAX_PROGRAMS: usize = 16_384;
const MAX_SNAPSHOTS: usize = 65_536;
const MAX_LOCALIZED: usize = 16_384;
const MAX_DEPENDENCIES: usize = 32_768;
const MAX_EXTENSIONS: usize = 4_096;
const MAX_MEDIA_RECORDS: usize = 65_535;
const MAX_DIRECTORIES: usize = 16_777_216;
const MAX_FILES: usize = 33_554_432;
const MAX_ENTRIES: usize = 50_331_648;
const MAX_SOURCE_RESOURCES: usize = 4_096;
const MAX_DIR_DEPTH: usize = 256;
const MAX_BLOCK_LOGICAL_SIZE: u32 = 1024 * 1024;
const MAX_BLOCK_STORED_SIZE: u32 = 1024 * 1024 + 64 * 1024;
const NX_READER_CACHE_BLOCKS: usize = 8;
const DEP_KIND_REQUIRED_BASE: u8 = 1;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const EMPTY_SHA256: [u8; 32] = [
    0xE3, 0xB0, 0xC4, 0x42, 0x98, 0xFC, 0x1C, 0x14, 0x9A, 0xFB, 0xF4, 0xC8, 0x99, 0x6F, 0xB9, 0x24,
    0x27, 0xAE, 0x41, 0xE4, 0x64, 0x9B, 0x93, 0x4C, 0xA4, 0x95, 0x99, 0x1B, 0x78, 0x52, 0xB8, 0x55,
];
const IO_BUF_SIZE: usize = 256 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(50);

// Castagnoli CRC-32C slicing-by-8 tables (polynomial 0x82f63b78).
const CRC32C_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut b = 0;
        while b < 8 {
            c = (c >> 1) ^ if (c & 1) != 0 { 0x82F6_3B78 } else { 0 };
            b += 1;
        }
        tables[0][i] = c;
        i += 1;
    }
    let mut k = 1;
    while k < 8 {
        let mut i = 0;
        while i < 256 {
            let prev = tables[k - 1][i];
            tables[k][i] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            i += 1;
        }
        k += 1;
    }
    tables
};

/// Compute CRC-32C (Castagnoli) over `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let lo = crc ^ u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = CRC32C_TABLES[7][(lo & 0xFF) as usize]
            ^ CRC32C_TABLES[6][((lo >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[5][((lo >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[4][((lo >> 24) & 0xFF) as usize]
            ^ CRC32C_TABLES[3][(hi & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((hi >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((hi >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][((hi >> 24) & 0xFF) as usize];
    }
    for &b in remainder {
        crc = CRC32C_TABLES[0][((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFFu32
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NxPlatform {
    Unknown,
    Switch1,
    Switch2,
}

impl NxPlatform {
    fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Switch1),
            2 => Ok(Self::Switch2),
            other => Err(format!("Unsupported NX platform value: {other}")),
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Switch1 => 1,
            Self::Switch2 => 2,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Switch1 => "Switch 1",
            Self::Switch2 => "Switch 2",
        }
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
    fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Base),
            1 => Ok(Self::Update),
            2 => Ok(Self::Dlc),
            3 => Ok(Self::StandaloneUpdate),
            4 => Ok(Self::Unknown),
            other => Err(format!("Unsupported NX snapshot type: {other}")),
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::Base => 0,
            Self::Update => 1,
            Self::Dlc => 2,
            Self::StandaloneUpdate => 3,
            Self::Unknown => 4,
        }
    }

    pub fn is_update(self) -> bool {
        matches!(self, Self::Update | Self::StandaloneUpdate)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Base => "Base",
            Self::Update => "Update",
            Self::Dlc => "DLC",
            Self::StandaloneUpdate => "Standalone Update",
            Self::Unknown => "Unknown",
        }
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
        if (self.flags & SNAP_FLAG_ADDON_TITLE_ID) == 0 {
            return None;
        }
        Some(u64::from_le_bytes(
            self.content_id[0..8].try_into().unwrap(),
        ))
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
    block_index_offset: u64,
    block_count: u64,
    integrity_offset: u64,
    integrity_size: u64,
    catalog_sha256: [u8; 32],
    manifest_sha256: [u8; 32],
    index_sha256: [u8; 32],
    generation: u64,
    raw: [u8; HEADER_SIZE],
}

#[derive(Debug, Clone)]
struct MediaRecord {
    media_type: u16,
    stored_size: u64,
    data_offset: u64,
    sha256: [u8; 32],
}

#[derive(Debug, Clone)]
struct DirectoryRecord {
    first_entry: u32,
    entry_count: u32,
}

#[derive(Debug, Clone)]
struct FileRecord {
    logical_size: u64,
    first_block_ref: u32,
    block_count: u32,
    chunk_size_log2: u8,
    content_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
struct EntryRecord {
    name_offset: u64,
    name_length: u32,
    target_index: u32,
    kind: u8,
}

#[derive(Debug, Clone)]
struct BlockRecord {
    data_offset: u64,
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
    data_offset: u64,
    data_size: u64,
}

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
    directories: Vec<DirectoryRecord>,
    files: Vec<FileRecord>,
    entries: Vec<EntryRecord>,
    block_refs: Vec<u32>,
    path_pool: Vec<u8>,
    blocks: Vec<BlockRecord>,
    integrity: Vec<u32>,
}

fn u16_at(buf: &[u8], off: usize) -> Result<u16, String> {
    let end = off.checked_add(2).ok_or("integer overflow")?;
    let slice = buf.get(off..end).ok_or("unexpected end of buffer")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(buf: &[u8], off: usize) -> Result<u32, String> {
    let end = off.checked_add(4).ok_or("integer overflow")?;
    let slice = buf.get(off..end).ok_or("unexpected end of buffer")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn u64_at(buf: &[u8], off: usize) -> Result<u64, String> {
    let end = off.checked_add(8).ok_or("integer overflow")?;
    let slice = buf.get(off..end).ok_or("unexpected end of buffer")?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn sha256_at(buf: &[u8], off: usize) -> Result<[u8; 32], String> {
    let end = off.checked_add(32).ok_or("integer overflow")?;
    let slice = buf.get(off..end).ok_or("unexpected end of buffer")?;
    let mut out = [0u8; 32];
    out.copy_from_slice(slice);
    Ok(out)
}

fn align_up(value: u64, align: u64) -> Result<u64, String> {
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(align - rem)
            .ok_or_else(|| "alignment overflow".to_string())
    }
}

fn all_zero(slice: &[u8]) -> bool {
    slice.iter().all(|&b| b == 0)
}

fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<(), String> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("Failed to seek to offset {offset}: {e}"))?;
    file.read_exact(buf)
        .map_err(|e| format!("Failed to read {} bytes at offset {offset}: {e}", buf.len()))
}

fn check_zero_gap(file: &mut File, start: u64, end: u64, label: &str) -> Result<(), String> {
    if end < start {
        return Err(format!("Negative padding gap before {label}"));
    }
    let len = end - start;
    if len == 0 {
        return Ok(());
    }
    let mut buf = [0u8; 4096];
    let mut pos = start;
    while pos < end {
        let take = ((end - pos) as usize).min(buf.len());
        read_exact_at(file, pos, &mut buf[..take])?;
        if !all_zero(&buf[..take]) {
            return Err(format!("Non-zero alignment padding before {label}"));
        }
        pos += take as u64;
    }
    Ok(())
}

fn check_zero_gap_hashed(
    file: &mut File,
    start: u64,
    end: u64,
    label: &str,
    hasher: &mut Sha256,
) -> Result<(), String> {
    if end < start {
        return Err(format!("Negative padding gap before {label}"));
    }
    if end == start {
        return Ok(());
    }
    let mut buf = [0u8; 4096];
    let mut pos = start;
    while pos < end {
        let take = ((end - pos) as usize).min(buf.len());
        read_exact_at(file, pos, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        if !all_zero(&buf[..take]) {
            return Err(format!("Non-zero alignment padding before {label}"));
        }
        pos += take as u64;
    }
    Ok(())
}

fn hash_file_range(
    file: &mut File,
    start: u64,
    len: u64,
    hasher: &mut Sha256,
) -> Result<(), String> {
    let mut buf = vec![0u8; IO_BUF_SIZE];
    let mut remaining = len;
    let mut pos = start;
    while remaining > 0 {
        let take = remaining.min(buf.len() as u64) as usize;
        read_exact_at(file, pos, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        pos += take as u64;
        remaining -= take as u64;
    }
    Ok(())
}

fn check_zero_slice(buf: &[u8], start: u64, end: u64, label: &str) -> Result<(), String> {
    if end < start {
        return Err(format!("Negative padding gap before {label}"));
    }
    let s = usize::try_from(start).map_err(|_| format!("{label} offset overflow"))?;
    let e = usize::try_from(end).map_err(|_| format!("{label} offset overflow"))?;
    let slice = buf
        .get(s..e)
        .ok_or_else(|| format!("{label} padding out of bounds"))?;
    if !all_zero(slice) {
        return Err(format!("Non-zero alignment padding before {label}"));
    }
    Ok(())
}

fn check_count(logical_size: u32) -> u32 {
    logical_size.div_ceil(CHECK_SIZE_BYTES)
}

#[derive(Debug)]
enum HeaderValidationError {
    Unsupported(String),
    Recoverable(String),
}

fn parse_header_page(page: &[u8], slot_name: &str) -> Result<NxHeader, String> {
    if page.len() != HEADER_PAGE_SIZE {
        return Err(format!("{slot_name}: short header page"));
    }
    let h = &page[..HEADER_SIZE];
    if &h[0..4] != HEADER_MAGIC {
        return Err(format!("{slot_name}: invalid magic"));
    }
    let stored_crc = u32_at(h, 252).map_err(|e| format!("{slot_name}: {e}"))?;
    if crc32c(&h[0..252]) != stored_crc {
        return Err(format!("{slot_name}: header CRC-32C mismatch"));
    }
    if !all_zero(&page[HEADER_SIZE..]) {
        return Err(format!("{slot_name}: non-zero header page padding"));
    }

    let mut raw = [0u8; HEADER_SIZE];
    raw.copy_from_slice(h);
    Ok(NxHeader {
        major: u16_at(h, 4).unwrap_or(0),
        minor: u16_at(h, 6).unwrap_or(0),
        archive_size: u64_at(h, 16).unwrap_or(0),
        catalog_offset: u64_at(h, 24).unwrap_or(0),
        catalog_size: u64_at(h, 32).unwrap_or(0),
        media_offset: u64_at(h, 40).unwrap_or(0),
        media_size: u64_at(h, 48).unwrap_or(0),
        data_offset: u64_at(h, 56).unwrap_or(0),
        data_size: u64_at(h, 64).unwrap_or(0),
        manifest_offset: u64_at(h, 72).unwrap_or(0),
        manifest_size: u64_at(h, 80).unwrap_or(0),
        block_index_offset: u64_at(h, 88).unwrap_or(0),
        block_count: u64_at(h, 96).unwrap_or(0),
        integrity_offset: u64_at(h, 104).unwrap_or(0),
        integrity_size: u64_at(h, 112).unwrap_or(0),
        catalog_sha256: sha256_at(h, 120).unwrap_or([0; 32]),
        manifest_sha256: sha256_at(h, 152).unwrap_or([0; 32]),
        index_sha256: sha256_at(h, 184).unwrap_or([0; 32]),
        generation: u64_at(h, 216).unwrap_or(0),
        raw,
    })
}

fn validate_selected_header(
    header: &NxHeader,
    file_size: u64,
) -> Result<(), HeaderValidationError> {
    let h = &header.raw;
    if header.major != 0 || (header.minor != 2 && header.minor != 3) {
        return Err(HeaderValidationError::Unsupported(format!(
            "unsupported NX format version ({},{})",
            header.major, header.minor
        )));
    }
    let header_size = u32_at(h, 8).unwrap_or(0);
    if header_size != HEADER_SIZE as u32 {
        return Err(HeaderValidationError::Unsupported(format!(
            "unsupported header size {header_size}"
        )));
    }
    let required_features = u16_at(h, 12).unwrap_or(0);
    if required_features != REQUIRED_FEATURES_PROFILE {
        return Err(HeaderValidationError::Unsupported(format!(
            "unsupported required features bitmask 0x{required_features:04x}"
        )));
    }
    let optional_features = u16_at(h, 14).unwrap_or(0);
    if optional_features != 0 {
        return Err(HeaderValidationError::Unsupported(format!(
            "unsupported optional features bitmask 0x{optional_features:04x}"
        )));
    }
    if header.archive_size > MAX_ARCHIVE_SIZE {
        return Err(HeaderValidationError::Recoverable(
            "archive_size exceeds maximum".to_string(),
        ));
    }
    if header.archive_size > file_size {
        return Err(HeaderValidationError::Recoverable(format!(
            "truncated archive (declared {} bytes, file is {file_size} bytes)",
            header.archive_size
        )));
    }
    let check_size = u32_at(h, 224).unwrap_or(0);
    if check_size != CHECK_SIZE_BYTES {
        return Err(HeaderValidationError::Recoverable(format!(
            "unsupported integrity check_size {check_size}"
        )));
    }
    if !all_zero(&h[228..252]) {
        return Err(HeaderValidationError::Recoverable(
            "non-zero reserved header bytes".to_string(),
        ));
    }
    Ok(())
}

fn validate_string_ref(
    pool: &[u8],
    offset: u32,
    length: u32,
    max_len: usize,
    required: bool,
    label: &str,
) -> Result<Option<String>, String> {
    if offset == ABSENT_U32 && length == 0 {
        if required {
            return Err(format!("Missing required {label} string"));
        }
        return Ok(None);
    }
    if offset == ABSENT_U32 || length == 0 {
        return Err(format!(
            "Invalid absent/empty {label} string ref ({offset}, {length})"
        ));
    }
    let len = length as usize;
    if len > max_len {
        return Err(format!("{label} string length {len} exceeds {max_len}"));
    }
    let start = offset as usize;
    let end = start
        .checked_add(len)
        .ok_or_else(|| format!("{label} string overflow"))?;
    let bytes = pool
        .get(start..end)
        .ok_or_else(|| format!("{label} string out of pool bounds"))?;
    if bytes.contains(&0) {
        return Err(format!("{label} string contains NUL byte"));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| format!("{label} string is invalid UTF-8"))?;
    Ok(Some(text.to_string()))
}

fn validate_language_tag(tag: &str) -> Result<(), String> {
    if tag.is_empty() || tag.len() > 63 {
        return Err(format!("Invalid language tag length: {tag:?}"));
    }
    let mut seg = 0usize;
    for b in tag.bytes() {
        if b == b'-' {
            if seg == 0 || seg > 8 {
                return Err(format!("Invalid language tag subtag: {tag:?}"));
            }
            seg = 0;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            seg += 1;
            if seg > 8 {
                return Err(format!("Language tag subtag too long: {tag:?}"));
            }
        } else {
            return Err(format!(
                "Language tag must be lowercase ASCII BCP 47: {tag:?}"
            ));
        }
    }
    if seg == 0 {
        return Err(format!("Language tag ends with '-': {tag:?}"));
    }
    Ok(())
}

/// Validate a single NX Manifest path component (spec §6 & §10) plus OS safety.
fn validate_manifest_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 4096 || name == "." || name == ".." {
        return Err(format!("Invalid NX path component: {name:?}"));
    }
    if name.bytes().any(|b| matches!(b, 0 | b'/' | b'\\')) {
        return Err(format!("Unsafe NX path component: {name:?}"));
    }
    Ok(())
}

fn validate_zstd_frame_header(frame: &[u8], expected_logical_size: usize) -> Result<(), String> {
    if frame.len() < 6 {
        return Err("Truncated Zstandard frame".to_string());
    }
    if frame[0..4] != ZSTD_MAGIC {
        return Err("Invalid Zstandard frame magic".to_string());
    }
    let fhd = frame[4];
    // Bits 0-1: Dictionary_ID_flag (must be 0), bit 3: reserved (0), bit 4: unused (0).
    if (fhd & 0x1B) != 0 {
        return Err("Unsupported Zstandard frame header flags".to_string());
    }
    let single_segment = (fhd & 0x20) != 0;
    let fcs_flag = (fhd >> 6) & 0x03;
    let mut pos = 5usize;
    if !single_segment {
        let wd = *frame
            .get(pos)
            .ok_or("Truncated Zstandard window descriptor")?;
        pos += 1;
        let exponent = (wd >> 3) as u32;
        let mantissa = (wd & 0x07) as u64;
        let base = 1u64
            .checked_shl(10 + exponent)
            .ok_or("Zstandard window overflow")?;
        let window_size = base + (base >> 3) * mantissa;
        if window_size > MAX_BLOCK_LOGICAL_SIZE as u64 {
            return Err(format!(
                "Zstandard window size {window_size} exceeds 1 MiB limit"
            ));
        }
    }
    let fcs = match (single_segment, fcs_flag) {
        (true, 0) => u64::from(*frame.get(pos).ok_or("Truncated Zstandard FCS")?),
        (false, 0) => {
            return Err("Zstandard frame must declare content size".to_string());
        }
        (_, 1) => {
            let b = frame.get(pos..pos + 2).ok_or("Truncated Zstandard FCS")?;
            u64::from(u16::from_le_bytes([b[0], b[1]])) + 256
        }
        (_, 2) => {
            let b = frame.get(pos..pos + 4).ok_or("Truncated Zstandard FCS")?;
            u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }
        (_, 3) => {
            let b = frame.get(pos..pos + 8).ok_or("Truncated Zstandard FCS")?;
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        }
        _ => unreachable!(),
    };
    if fcs != expected_logical_size as u64 {
        return Err(format!(
            "Zstandard frame content size {fcs} does not match block logical size {expected_logical_size}"
        ));
    }
    Ok(())
}

fn decode_zstd_block_with_ctx(
    dctx: &mut zstd::zstd_safe::DCtx<'_>,
    frame: &[u8],
    expected_logical_size: usize,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    validate_zstd_frame_header(frame, expected_logical_size)?;
    // Confirm the frame occupies the entire stored block (no concatenated frames / trailing bytes).
    let frame_len = zstd::zstd_safe::find_frame_compressed_size(frame)
        .map_err(|_| "Invalid Zstandard frame structure".to_string())?;
    if frame_len != frame.len() {
        return Err(format!(
            "Zstandard block has trailing bytes or concatenated frames ({frame_len} != {})",
            frame.len()
        ));
    }

    out.clear();
    out.resize(expected_logical_size, 0);
    dctx.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(20))
        .map_err(|_| "Failed to set Zstandard window limit".to_string())?;
    let written = dctx.decompress(out.as_mut_slice(), frame).map_err(|code| {
        format!(
            "Zstandard block decompression failed: {}",
            zstd::zstd_safe::get_error_name(code)
        )
    })?;
    if written != expected_logical_size {
        return Err(format!(
            "Zstandard block decoded to {written} bytes, expected {expected_logical_size}"
        ));
    }
    Ok(())
}

/// Random-access `Read + Seek` view over a logical file inside an `NxArchive`,
/// verifying per-block CRC-32C slices on cache misses.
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
        let rec = archive
            .files
            .get(file_idx)
            .ok_or_else(|| format!("NX file index {file_idx} out of bounds"))?;
        let src = File::open(&archive.path)
            .map_err(|e| format!("Failed to open {}: {e}", archive.path.display()))?;
        Ok(Self {
            archive,
            src,
            file_idx,
            logical_size: rec.logical_size,
            chunk_size: 1u64 << rec.chunk_size_log2,
            pos: 0,
            cache: VecDeque::with_capacity(NX_READER_CACHE_BLOCKS),
            raw_buf: Vec::new(),
            dctx: zstd::zstd_safe::DCtx::create(),
        })
    }

    fn load_block(&mut self, block_ref_offset: usize) -> Result<&[u8], String> {
        let rec = &self.archive.files[self.file_idx];
        let block_id = self.archive.block_refs[rec.first_block_ref as usize + block_ref_offset];
        if let Some(pos) = self.cache.iter().position(|(id, _)| *id == block_id)
            && let Some(entry) = self.cache.remove(pos)
        {
            self.cache.push_front(entry);
            return Ok(self.cache[0].1.as_slice());
        }

        let blk = &self.archive.blocks[block_id as usize];
        let mut logical = Vec::with_capacity(blk.logical_size as usize);
        match blk.codec {
            NxCodec::Raw => {
                logical.resize(blk.stored_size as usize, 0);
                read_exact_at(&mut self.src, blk.data_offset, &mut logical)?;
            }
            NxCodec::Zstd => {
                self.raw_buf.resize(blk.stored_size as usize, 0);
                read_exact_at(&mut self.src, blk.data_offset, &mut self.raw_buf)?;
                decode_zstd_block_with_ctx(
                    &mut self.dctx,
                    &self.raw_buf,
                    blk.logical_size as usize,
                    &mut logical,
                )?;
            }
        }
        verify_block_slice_crcs(
            &logical,
            &self.archive.integrity,
            blk.first_check,
            block_id as usize,
        )?;
        if self.cache.len() >= NX_READER_CACHE_BLOCKS {
            self.cache.pop_back();
        }
        self.cache.push_front((block_id, logical));
        Ok(self.cache[0].1.as_slice())
    }
}

impl Read for NxFileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.logical_size {
            return Ok(0);
        }
        let block_idx = (self.pos / self.chunk_size) as usize;
        let in_block = (self.pos % self.chunk_size) as usize;
        let max_file = (self.logical_size - self.pos) as usize;
        let block = self
            .load_block(block_idx)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let avail = block.len().saturating_sub(in_block);
        let n = buf.len().min(avail).min(max_file);
        buf[..n].copy_from_slice(&block[in_block..in_block + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for NxFileReader<'_> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = match style {
            SeekFrom::Start(off) => off as i128,
            SeekFrom::Current(delta) => self.pos as i128 + delta as i128,
            SeekFrom::End(delta) => self.logical_size as i128 + delta as i128,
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

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn verify_block_slice_crcs(
    data: &[u8],
    integrity: &[u32],
    first_check: u32,
    block_idx: usize,
) -> Result<(), String> {
    let expected_checks = check_count(data.len() as u32) as usize;
    let start = first_check as usize;
    let end = start
        .checked_add(expected_checks)
        .ok_or("integrity index overflow")?;
    let expected = integrity
        .get(start..end)
        .ok_or_else(|| format!("Block {block_idx} integrity range out of bounds"))?;
    for (k, &want) in expected.iter().enumerate() {
        let s = k * CHECK_SIZE_BYTES as usize;
        let e = (s + CHECK_SIZE_BYTES as usize).min(data.len());
        let got = crc32c(&data[s..e]);
        if got != want {
            return Err(format!(
                "CRC-32C mismatch in block {block_idx} slice {k} (expected 0x{want:08x}, got 0x{got:08x})"
            ));
        }
    }
    Ok(())
}

struct PartitionLogState {
    name: String,
    total_files: usize,
    total_bytes: u64,
    done_files: usize,
    done_bytes: u64,
    next_percent_milestone: usize,
    verbose_files: bool,
}

struct ArchiveProgress {
    completed_bytes: u64,
    total_bytes: u64,
    last_progress: Instant,
}

struct ExtractState<'a, L: FnMut(String), P: FnMut(ProgressEvent)> {
    src: &'a mut File,
    verify_hashes: bool,
    cancelled: &'a AtomicBool,
    raw_buf: Vec<u8>,
    decoded_buf: Vec<u8>,
    dctx: zstd::zstd_safe::DCtx<'static>,
    completed_files: usize,
    completed_bytes: u64,
    total_bytes: u64,
    last_progress: Instant,
    log: &'a mut L,
    progress: &'a mut P,
}

type ParsedManifest = (
    Vec<DirectoryRecord>,
    Vec<FileRecord>,
    Vec<EntryRecord>,
    Vec<u32>,
    Vec<u8>,
);

type ExecSnapshotKey = (u32, u8, u32, [u8; 16], [u8; 32]);

impl NxArchive {
    /// Quick magic check for `.nx` archives (`NXAR`).
    pub fn is_nx_file(path: &Path) -> bool {
        let Ok(mut f) = File::open(path) else {
            return false;
        };
        let mut magic = [0u8; 4];
        f.read_exact(&mut magic).is_ok() && &magic == HEADER_MAGIC
    }

    /// Open and structurally validate an `.nx` archive (versions `0.2` and `0.3`).
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut file =
            File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
        let file_size = file
            .metadata()
            .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?
            .len();
        if file_size < HEADER_AREA_SIZE {
            return Err(format!(
                "File too small to be an NX archive ({file_size} bytes, minimum {HEADER_AREA_SIZE})"
            ));
        }

        let mut page_a = vec![0u8; HEADER_PAGE_SIZE];
        let mut page_b = vec![0u8; HEADER_PAGE_SIZE];
        let res_a = read_exact_at(&mut file, 0, &mut page_a);
        let res_b = read_exact_at(&mut file, HEADER_PAGE_SIZE as u64, &mut page_b);

        let slot_a = match res_a {
            Ok(()) => parse_header_page(&page_a, "slot A"),
            Err(e) => Err(format!("slot A: {e}")),
        };
        let slot_b = match res_b {
            Ok(()) => parse_header_page(&page_b, "slot B"),
            Err(e) => Err(format!("slot B: {e}")),
        };

        let candidates: Vec<NxHeader> = match (slot_a, slot_b) {
            (Err(ea), Err(eb)) => {
                return Err(format!("No valid NX header slot ({ea}; {eb})"));
            }
            (Ok(a), Err(_)) => vec![a],
            (Err(_), Ok(b)) => vec![b],
            (Ok(a), Ok(b)) => {
                if a.generation == b.generation {
                    if a.raw != b.raw {
                        return Err(format!(
                            "Conflicting NX header slots with identical generation {}",
                            a.generation
                        ));
                    }
                    vec![a]
                } else if a.generation > b.generation {
                    vec![a, b]
                } else {
                    vec![b, a]
                }
            }
        };

        let mut first_err: Option<String> = None;
        for header in candidates {
            if let Err(err) = validate_selected_header(&header, file_size) {
                match err {
                    HeaderValidationError::Unsupported(e) => return Err(e),
                    HeaderValidationError::Recoverable(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                        continue;
                    }
                }
            }
            match Self::mount_with_header(path, &mut file, file_size, header) {
                Ok(archive) => return Ok(archive),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        Err(first_err.unwrap_or_else(|| "No valid NX header slot".to_string()))
    }

    fn mount_with_header(
        path: &Path,
        file: &mut File,
        file_size: u64,
        header: NxHeader,
    ) -> Result<Self, String> {
        let has_blocks = header.block_count > 0;
        let has_media = header.media_offset != 0 || header.media_size != 0;

        if has_blocks {
            if header.block_count > u32::MAX as u64 {
                return Err("NX block_count exceeds 2^32".to_string());
            }
            if header.data_offset != DATA_START_OFFSET || header.data_size == 0 {
                return Err("Invalid NX data region bounds".to_string());
            }
            if !header.block_index_offset.is_multiple_of(ALIGN_16)
                || !header.integrity_offset.is_multiple_of(ALIGN_16)
            {
                return Err("NX block index or integrity table is not 16-byte aligned".to_string());
            }
        } else if header.data_offset != 0
            || header.data_size != 0
            || header.block_index_offset != 0
            || header.integrity_offset != 0
            || header.integrity_size != 0
        {
            return Err(
                "NX archive with 0 blocks must have zero data/index/integrity fields".to_string(),
            );
        }

        if has_media
            && (!header.media_offset.is_multiple_of(ALIGN_16)
                || header.media_size < MEDIA_HEADER_SIZE as u64
                || header.media_size > MAX_MEDIA_BYTES)
        {
            return Err("Invalid NX media region bounds".to_string());
        }

        if !header.catalog_offset.is_multiple_of(ALIGN_16)
            || header.catalog_size < CATALOG_HEADER_SIZE as u64
            || header.catalog_size > MAX_CATALOG_BYTES
        {
            return Err("Invalid NX catalog bounds".to_string());
        }
        if !header.manifest_offset.is_multiple_of(ALIGN_16)
            || header.manifest_size < MANIFEST_HEADER_SIZE as u64
            || header.manifest_size > MAX_MANIFEST_BYTES
        {
            return Err("Invalid NX manifest bounds".to_string());
        }

        let data_end = if has_blocks {
            header
                .data_offset
                .checked_add(header.data_size)
                .ok_or("data_end overflow")?
        } else {
            DATA_START_OFFSET
        };
        let min_tail_start = align_up(data_end, ALIGN_16)?;
        let tail_start = if has_media {
            header.media_offset
        } else {
            header.catalog_offset
        };
        if tail_start < min_tail_start || tail_start % ALIGN_16 != 0 {
            return Err("NX metadata tail overlaps data region or is misaligned".to_string());
        }

        let mut cursor = tail_start;
        if has_media {
            let media_end = cursor
                .checked_add(header.media_size)
                .ok_or("media_end overflow")?;
            let next = align_up(media_end, ALIGN_16)?;
            if header.catalog_offset != next {
                return Err(
                    "NX catalog does not immediately follow aligned media region".to_string(),
                );
            }
            check_zero_gap(file, media_end, next, "catalog")?;
            cursor = next;
        }
        let catalog_end = cursor
            .checked_add(header.catalog_size)
            .ok_or("catalog_end overflow")?;
        let next = align_up(catalog_end, ALIGN_16)?;
        if header.manifest_offset != next {
            return Err("NX manifest does not immediately follow aligned catalog".to_string());
        }
        check_zero_gap(file, catalog_end, next, "manifest")?;
        cursor = next;

        let manifest_end = cursor
            .checked_add(header.manifest_size)
            .ok_or("manifest_end overflow")?;
        let declared_end = if has_blocks {
            let idx_start = align_up(manifest_end, ALIGN_16)?;
            if header.block_index_offset != idx_start {
                return Err(
                    "NX block index does not immediately follow aligned manifest".to_string(),
                );
            }
            check_zero_gap(file, manifest_end, idx_start, "block index")?;
            let idx_bytes = header
                .block_count
                .checked_mul(BLOCK_SIZE as u64)
                .ok_or("block index size overflow")?;
            let idx_end = idx_start
                .checked_add(idx_bytes)
                .ok_or("block index end overflow")?;
            let int_start = align_up(idx_end, ALIGN_16)?;
            if header.integrity_offset != int_start {
                return Err(
                    "NX integrity table does not immediately follow aligned block index"
                        .to_string(),
                );
            }
            check_zero_gap(file, idx_end, int_start, "integrity table")?;
            if !header
                .integrity_size
                .is_multiple_of(INTEGRITY_ENTRY_SIZE as u64)
            {
                return Err("NX integrity_size is not a multiple of 4".to_string());
            }
            int_start
                .checked_add(header.integrity_size)
                .ok_or("integrity end overflow")?
        } else {
            manifest_end
        };

        if declared_end != header.archive_size {
            return Err(format!(
                "NX archive_size mismatch (header {}, computed {declared_end})",
                header.archive_size
            ));
        }
        if declared_end > file_size {
            return Err("NX tail extends past end of file".to_string());
        }

        // Read and verify Catalog SHA-256 (<= 16 MiB).
        let mut catalog_bytes = vec![0u8; header.catalog_size as usize];
        read_exact_at(file, header.catalog_offset, &mut catalog_bytes)?;
        let cat_hash: [u8; 32] = Sha256::digest(&catalog_bytes).into();
        if cat_hash != header.catalog_sha256 {
            return Err("NX catalog SHA-256 mismatch".to_string());
        }

        // Parse Media header & record table directly from disk (avoids buffering up to 4 GiB of payloads).
        let media = if has_media {
            parse_media_from_file(file, header.media_offset, header.media_size)?
        } else {
            Vec::new()
        };

        // Stream-hash and parse Hot Block Index + Integrity Table without duplicating raw buffers.
        let (blocks, integrity) = if has_blocks {
            read_blocks_and_integrity(
                file,
                header.block_index_offset,
                header.block_count as usize,
                header.integrity_offset,
                header.integrity_size,
                header.data_offset,
                data_end,
                &header.index_sha256,
            )?
        } else {
            if header.index_sha256 != EMPTY_SHA256 {
                return Err(
                    "NX index_sha256 must match SHA-256 of empty bytes when block_count is 0"
                        .to_string(),
                );
            }
            (Vec::new(), Vec::new())
        };

        // Stream-hash and parse Manifest directly from disk (avoids buffering full manifest + copying path pool).
        let (directories, files, entries, block_refs, path_pool) = read_and_parse_manifest(
            file,
            header.manifest_offset,
            header.manifest_size,
            &header.manifest_sha256,
            &blocks,
        )?;

        // Parse and cross-validate Catalog + Extensions, then release catalog buffer early.
        let mut parsed = parse_catalog(
            &catalog_bytes,
            &header,
            &media,
            directories.len(),
            entries.len(),
            &entries,
            &path_pool,
        )?;
        drop(catalog_bytes);

        // Validate snapshot trees, source resources, extra files, and canonical identities.
        validate_trees_and_identities(&mut parsed, &directories, &files, &entries, &path_pool)?;

        let mut archive = Self {
            path: path.to_path_buf(),
            file_size,
            header,
            applications: parsed.applications,
            programs: parsed.programs,
            snapshots: parsed.snapshots,
            dependencies: parsed.dependencies,
            source_resources: parsed.source_resources,
            extra_files_root: parsed.extra_files_root,
            media,
            directories,
            files,
            entries,
            block_refs,
            path_pool,
            blocks,
            integrity,
        };

        // Refine snapshot classification: snapshots with a readable Meta (CNMT) DNCA remain
        // native DNCA snapshots; snapshots with no Meta DNCA are tree snapshots; corrupt DNCAs
        // or block/CRC errors surface immediately instead of silently falling back.
        for si in 0..archive.snapshots.len() {
            if !archive.snapshots[si].is_tree
                && archive
                    .probe_snapshot_cnmt(&archive.snapshots[si])?
                    .is_none()
            {
                archive.snapshots[si].is_tree = true;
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
        self.snapshots.iter().any(|s| !s.is_tree)
    }

    pub fn has_tree_snapshots(&self) -> bool {
        self.snapshots.iter().any(|s| s.is_tree)
    }

    /// Full archive verification (level 4): media SHA-256s, all physical blocks (including orphans),
    /// Zstd single-frame decoding, slice CRC-32Cs, and every file's SHA-256.
    pub fn verify_full(&self) -> Result<(), String> {
        let mut file = File::open(&self.path)
            .map_err(|e| format!("Failed to open {}: {e}", self.path.display()))?;

        // Media payload hashes.
        for (mi, rec) in self.media.iter().enumerate() {
            let mut buf = vec![0u8; rec.stored_size as usize];
            read_exact_at(
                &mut file,
                self.header.media_offset + rec.data_offset,
                &mut buf,
            )?;
            let got: [u8; 32] = Sha256::digest(&buf).into();
            if got != rec.sha256 {
                return Err(format!("NX media record {mi} SHA-256 mismatch"));
            }
        }

        // Verify every logical file SHA-256 and each referenced block's slice CRCs in a single pass.
        let mut raw_buf = Vec::new();
        let mut decoded_buf = Vec::new();
        let mut dctx = zstd::zstd_safe::DCtx::create();
        let mut verified_blocks = vec![false; self.blocks.len()];

        for (fi, f) in self.files.iter().enumerate() {
            let mut hasher = Sha256::new();
            let mut remaining = f.logical_size;
            for r in 0..f.block_count as usize {
                let block_id = self.block_refs[f.first_block_ref as usize + r] as usize;
                let blk = &self.blocks[block_id];
                raw_buf.resize(blk.stored_size as usize, 0);
                read_exact_at(&mut file, blk.data_offset, &mut raw_buf)?;
                let logical = match blk.codec {
                    NxCodec::Raw => &raw_buf[..],
                    NxCodec::Zstd => {
                        decode_zstd_block_with_ctx(
                            &mut dctx,
                            &raw_buf,
                            blk.logical_size as usize,
                            &mut decoded_buf,
                        )?;
                        &decoded_buf[..]
                    }
                };
                if !verified_blocks[block_id] {
                    verify_block_slice_crcs(logical, &self.integrity, blk.first_check, block_id)?;
                    verified_blocks[block_id] = true;
                }
                if logical.len() as u64 > remaining {
                    return Err(format!("File {fi} block exceeds declared logical_size"));
                }
                hasher.update(logical);
                remaining -= logical.len() as u64;
            }
            if remaining != 0 {
                return Err(format!("File {fi} blocks do not cover logical_size"));
            }
            let got: [u8; 32] = hasher.finalize().into();
            if got != f.content_sha256 {
                return Err(format!("NX file {fi} SHA-256 mismatch"));
            }
        }

        // Verify any remaining unreferenced (orphan) physical blocks.
        for (bi, blk) in self.blocks.iter().enumerate() {
            if verified_blocks[bi] {
                continue;
            }
            raw_buf.resize(blk.stored_size as usize, 0);
            read_exact_at(&mut file, blk.data_offset, &mut raw_buf)?;
            let logical = match blk.codec {
                NxCodec::Raw => &raw_buf[..],
                NxCodec::Zstd => {
                    decode_zstd_block_with_ctx(
                        &mut dctx,
                        &raw_buf,
                        blk.logical_size as usize,
                        &mut decoded_buf,
                    )?;
                    &decoded_buf[..]
                }
            };
            verify_block_slice_crcs(logical, &self.integrity, blk.first_check, bi)?;
        }

        Ok(())
    }

    fn program_root(&self, app_root: &Path, app_idx: usize, prog_idx: Option<u32>) -> PathBuf {
        let app = &self.applications[app_idx];
        let multi_prog = app.program_count > 1;
        let primary_prog_idx = if app.program_count > 0 {
            Some(app.first_program)
        } else {
            None
        };
        match prog_idx {
            Some(pi) if multi_prog && Some(pi) != primary_prog_idx => app_root
                .join("programs")
                .join(format!("{:016X}", self.programs[pi as usize].id)),
            _ => app_root.to_path_buf(),
        }
    }

    /// Compute destination directory for each snapshot (mirrors `.nup` layout conventions).
    pub fn snapshot_destinations(&self, out_dir: &Path) -> Vec<PathBuf> {
        let multi_app = self.applications.len() > 1;
        let mut app_id_counts = std::collections::HashMap::<u64, usize>::new();
        for app in &self.applications {
            *app_id_counts.entry(app.id).or_default() += 1;
        }

        let app_root = |app_idx: usize| -> PathBuf {
            if !multi_app {
                return out_dir.to_path_buf();
            }
            let app = &self.applications[app_idx];
            if app_id_counts.get(&app.id).copied().unwrap_or(0) > 1 {
                out_dir.join(format!("{:016X}_p{}", app.id, app.platform.as_u8()))
            } else {
                out_dir.join(format!("{:016X}", app.id))
            }
        };

        let bare_single = self.applications.len() == 1
            && self.snapshots.len() == 1
            && self.snapshots[0].kind == NxSnapshotKind::Base;
        if bare_single {
            return vec![out_dir.to_path_buf()];
        }

        self.snapshots
            .iter()
            .map(|snap| {
                let app_idx = snap.application_index as usize;
                let root = app_root(app_idx);
                let app = &self.applications[app_idx];
                let multi_prog = app.program_count > 1;
                let primary_prog_idx = if app.program_count > 0 {
                    Some(app.first_program)
                } else {
                    None
                };

                let prog_dir = self.program_root(&root, app_idx, snap.program_index);

                match snap.kind {
                    NxSnapshotKind::Base => {
                        if multi_prog && snap.program_index != primary_prog_idx {
                            prog_dir
                        } else {
                            root.join("base")
                        }
                    }
                    NxSnapshotKind::Update | NxSnapshotKind::StandaloneUpdate => prog_dir
                        .join("updates")
                        .join(snap.numeric_version.to_string()),
                    NxSnapshotKind::Dlc => {
                        let dlc_id = snap.addon_title_id().unwrap_or(app.id);
                        root.join("dlc")
                            .join(format!("{dlc_id:016X}"))
                            .join(snap.numeric_version.to_string())
                    }
                    NxSnapshotKind::Unknown => prog_dir
                        .join("unknown")
                        .join(snap.numeric_version.to_string()),
                }
            })
            .collect()
    }

    fn snapshot_nca_map(&self, root_dir: u32) -> HashMap<String, usize> {
        let mut map = HashMap::new();
        let dir = &self.directories[root_dir as usize];
        for ei in dir.first_entry..dir.first_entry + dir.entry_count {
            let entry = &self.entries[ei as usize];
            if entry.kind == 2 {
                let name = self.dir_name(entry).to_ascii_lowercase();
                if name.ends_with(".nca") {
                    map.insert(name, entry.target_index as usize);
                }
            }
        }
        map
    }

    /// Probe whether `snap` contains a Meta (CNMT) DNCA.
    ///
    /// Returns `Ok(Some(cnmt))` for a native DNCA snapshot, `Ok(None)` when no Meta DNCA is
    /// present (a legitimate tree snapshot), and `Err(_)` if a root `.nca` fails block/CRC
    /// decoding or a `DNCA` / Meta CNMT fails validation.
    fn probe_snapshot_cnmt(&self, snap: &NxSnapshotInfo) -> Result<Option<Cnmt>, String> {
        let nca_map = self.snapshot_nca_map(snap.root_directory);
        let probe_file = |fi: usize| -> Result<Option<Cnmt>, String> {
            if self.files[fi].logical_size < 0xC00 {
                return Ok(None);
            }
            let mut reader = NxFileReader::open(self, fi)?;
            let mut magic = [0u8; 4];
            reader
                .seek(SeekFrom::Start(0x200))
                .and_then(|_| reader.read_exact(&mut magic))
                .map_err(|e| format!("Failed to read NX NCA header: {e}"))?;
            if &magic != b"DNCA" {
                return Ok(None);
            }
            reader
                .seek(SeekFrom::Start(0))
                .map_err(|e| format!("Failed to rewind NX DNCA: {e}"))?;
            let mut nca = Nca::open_decrypted(reader)?;
            if nca.header().content_type == NcaContentType::Meta {
                return nca.read_cnmt().map(Some);
            }
            Ok(None)
        };

        let mut checked = HashSet::new();
        if snap.content_id != [0u8; 16] {
            let hex = hex_lower(&snap.content_id);
            for candidate in [format!("{hex}.nca"), format!("{hex}.cnmt.nca")] {
                if let Some(&fi) = nca_map.get(&candidate) {
                    checked.insert(fi);
                    if let Some(cnmt) = probe_file(fi)? {
                        return Ok(Some(cnmt));
                    }
                }
            }
        }
        let mut rest: Vec<(&String, &usize)> = nca_map
            .iter()
            .filter(|(_, fi)| !checked.contains(*fi))
            .collect();
        rest.sort_by_key(|(name, _)| *name);
        for (_, &fi) in rest {
            if let Some(cnmt) = probe_file(fi)? {
                return Ok(Some(cnmt));
            }
        }
        Ok(None)
    }

    fn read_snapshot_cnmt(&self, snap: &NxSnapshotInfo) -> Result<Cnmt, String> {
        self.probe_snapshot_cnmt(snap)?
            .ok_or_else(|| "No readable Meta (CNMT) DNCA found in NX snapshot".to_string())
    }

    fn find_snapshot_by_identity(&self, identity: &[u8; 32]) -> Option<usize> {
        self.snapshots.iter().position(|s| &s.identity == identity)
    }

    fn find_content_file_in_snapshot(&self, snap: &NxSnapshotInfo, id: &[u8; 16]) -> Option<usize> {
        let hex = hex_lower(id);
        let nca_map = self.snapshot_nca_map(snap.root_directory);
        nca_map
            .get(&format!("{hex}.nca"))
            .or_else(|| nca_map.get(&format!("{hex}.cnmt.nca")))
            .copied()
    }

    fn resolve_program_nca_for_snapshot(&self, start_si: usize) -> Result<(usize, usize), String> {
        let mut cur_si = start_si;
        let mut visited = HashSet::new();
        loop {
            if !visited.insert(cur_si) {
                return Err("Cycle while resolving native NX program NCA".to_string());
            }
            let snap = &self.snapshots[cur_si];
            let cnmt = self.read_snapshot_cnmt(snap)?;
            if let Some(rec) = cnmt
                .contents
                .iter()
                .find(|r| r.content_type == ContentType::Program)
            {
                if let Some(fi) = self.find_content_file_in_snapshot(snap, &rec.content_id) {
                    return Ok((cur_si, fi));
                }
                for (osi, osnap) in self.snapshots.iter().enumerate() {
                    if osnap.application_index == snap.application_index
                        && let Some(fi) = self.find_content_file_in_snapshot(osnap, &rec.content_id)
                    {
                        return Ok((osi, fi));
                    }
                }
                return Err(format!(
                    "Program DNCA {}.nca not found in NX snapshot {cur_si}",
                    hex_lower(&rec.content_id)
                ));
            }
            let next_si = (snap.first_dependency..snap.first_dependency + snap.dependency_count)
                .filter_map(|di| self.dependencies.get(di as usize))
                .find(|d| d.kind == DEP_KIND_REQUIRED_BASE)
                .and_then(|d| self.find_snapshot_by_identity(&d.target_identity))
                .ok_or_else(|| {
                    format!("Native NX snapshot {cur_si} has no Program NCA or RequiredBase link")
                })?;
            cur_si = next_si;
        }
    }

    fn find_bktr_base_nca_file(
        &self,
        active_si: usize,
        patch_fi: usize,
        app_idx: u32,
        program_id: u64,
    ) -> Result<usize, String> {
        let active_snap = &self.snapshots[active_si];
        // 1. Check RequiredBase dependencies first (exact base snapshot identity).
        for di in active_snap.first_dependency
            ..active_snap.first_dependency + active_snap.dependency_count
        {
            if let Some(dep) = self.dependencies.get(di as usize)
                && dep.kind == DEP_KIND_REQUIRED_BASE
                && let Some(base_si) = self.find_snapshot_by_identity(&dep.target_identity)
                && let Ok((_, base_fi)) = self.resolve_program_nca_for_snapshot(base_si)
                && base_fi != patch_fi
            {
                return Ok(base_fi);
            }
        }
        // 2. Check the app's Base snapshot.
        for (bsi, bsnap) in self.snapshots.iter().enumerate() {
            if bsnap.application_index == app_idx
                && bsnap.kind == NxSnapshotKind::Base
                && let Ok((_, base_fi)) = self.resolve_program_nca_for_snapshot(bsi)
                && base_fi != patch_fi
            {
                return Ok(base_fi);
            }
        }
        // 3. Fallback: scan other non-BKTR Program DNCAs in the active snapshot itself.
        let nca_map = self.snapshot_nca_map(active_snap.root_directory);
        for &fi in nca_map.values() {
            if fi == patch_fi {
                continue;
            }
            let reader = NxFileReader::open(self, fi)?;
            if let Ok(nca) = Nca::open_decrypted(reader)
                && nca.header().content_type == NcaContentType::Program
                && nca.header().program_id == program_id
                && (0..4).any(|i| {
                    nca.header().fs_headers[i]
                        .as_ref()
                        .is_some_and(|h| h.fs_type == FsType::RomFs)
                        && !nca.has_bktr_patch(i)
                })
            {
                return Ok(fi);
            }
        }
        Err(format!(
            "Could not find base Program DNCA for BKTR-patched program {program_id:016X}"
        ))
    }

    fn measure_dnca_exefs_bytes(&self, nca_fi: usize) -> Result<u64, String> {
        let reader = NxFileReader::open(self, nca_fi)?;
        let mut nca = Nca::open_decrypted(reader)?;
        let mut chosen_sec = None;
        for i in 0..4 {
            let is_pfs = nca.header().fs_headers[i]
                .as_ref()
                .is_some_and(|h| h.fs_type == FsType::PartitionFs);
            if !is_pfs {
                continue;
            }
            let pfs = nca.open_pfs0_section(i)?;
            let is_logo_only = !pfs.entries().is_empty()
                && pfs
                    .entries()
                    .iter()
                    .all(|e| matches!(e.name.as_str(), "NintendoLogo.png" | "StartupMovie.gif"));
            if is_logo_only {
                continue;
            }
            let has_main = pfs
                .entries()
                .iter()
                .any(|e| e.name == "main" || e.name == "main.npdm");
            if has_main {
                return Ok(pfs.entries().iter().map(|e| e.size).sum());
            }
            if chosen_sec.is_none() {
                chosen_sec = Some(pfs.entries().iter().map(|e| e.size).sum());
            }
        }
        Ok(chosen_sec.unwrap_or(0))
    }

    fn measure_dnca_romfs_bytes(
        &self,
        active_si: usize,
        nca_fi: usize,
        app_idx: u32,
    ) -> Result<u64, String> {
        let reader = NxFileReader::open(self, nca_fi)?;
        let mut active_nca = Nca::open_decrypted(reader)?;
        let romfs_idx = (0..4).find(|&i| {
            active_nca.header().fs_headers[i]
                .as_ref()
                .is_some_and(|h| h.fs_type == FsType::RomFs)
        });
        let Some(sec_idx) = romfs_idx else {
            return Ok(0);
        };
        if active_nca.has_bktr_patch(sec_idx) {
            let program_id = active_nca.header().program_id;
            let base_fi = self.find_bktr_base_nca_file(active_si, nca_fi, app_idx, program_id)?;
            let base_reader = NxFileReader::open(self, base_fi)?;
            let mut base_nca = Nca::open_decrypted(base_reader)?;
            let base_sec_idx = (0..4)
                .find(|&i| {
                    base_nca.header().fs_headers[i]
                        .as_ref()
                        .is_some_and(|h| h.fs_type == FsType::RomFs)
                })
                .ok_or_else(|| "Base Program DNCA has no RomFS section".to_string())?;
            let romfs = active_nca.open_decrypted_patched_romfs_section(
                sec_idx,
                &mut base_nca,
                base_sec_idx,
            )?;
            Ok(romfs.total_bytes())
        } else {
            let romfs = active_nca.open_romfs_section(sec_idx)?;
            Ok(romfs.total_bytes())
        }
    }

    fn measure_native_dnca_app(&self, app_idx: u32) -> Result<u64, String> {
        let mut total_bytes = 0u64;
        let app = &self.applications[app_idx as usize];
        let app_snaps: Vec<usize> = (app.first_snapshot..app.first_snapshot + app.snapshot_count)
            .map(|si| si as usize)
            .filter(|&si| !self.snapshots[si].is_tree)
            .collect();

        let mut program_indices: Vec<Option<u32>> = if app.program_count > 0 {
            (app.first_program..app.first_program + app.program_count)
                .map(Some)
                .collect()
        } else {
            vec![]
        };
        if program_indices.is_empty()
            && app_snaps
                .iter()
                .any(|&si| self.snapshots[si].kind != NxSnapshotKind::Dlc)
        {
            program_indices.push(None);
        }
        for prog_idx_opt in program_indices {
            let chosen_si = app_snaps
                .iter()
                .copied()
                .filter(|&si| {
                    let s = &self.snapshots[si];
                    s.program_index == prog_idx_opt && s.kind != NxSnapshotKind::Dlc
                })
                .max_by_key(|&si| {
                    let s = &self.snapshots[si];
                    (s.numeric_version, s.kind.is_update(), si)
                });
            let Some(active_si) = chosen_si else {
                continue;
            };
            let (nca_si, nca_fi) = self.resolve_program_nca_for_snapshot(active_si)?;
            total_bytes = total_bytes.saturating_add(self.measure_dnca_exefs_bytes(nca_fi)?);
            total_bytes =
                total_bytes.saturating_add(self.measure_dnca_romfs_bytes(nca_si, nca_fi, app_idx)?);
        }

        let mut dlc_by_id: std::collections::BTreeMap<u64, usize> =
            std::collections::BTreeMap::new();
        for &si in &app_snaps {
            let s = &self.snapshots[si];
            if s.kind != NxSnapshotKind::Dlc {
                continue;
            }
            let Ok(cnmt) = self.read_snapshot_cnmt(s) else {
                continue;
            };
            let tid = cnmt.title_id;
            match dlc_by_id.get(&tid) {
                Some(&prev_si) if self.snapshots[prev_si].numeric_version > s.numeric_version => {}
                _ => {
                    dlc_by_id.insert(tid, si);
                }
            }
        }
        for (_, si) in dlc_by_id {
            let snap = &self.snapshots[si];
            let cnmt = self.read_snapshot_cnmt(snap)?;
            for rec in cnmt
                .contents
                .iter()
                .filter(|r| r.content_type == ContentType::Data)
            {
                if let Some(fi) = self.find_content_file_in_snapshot(snap, &rec.content_id) {
                    total_bytes =
                        total_bytes.saturating_add(self.measure_dnca_romfs_bytes(si, fi, app_idx)?);
                }
            }
        }
        Ok(total_bytes)
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_exefs_from_dnca<L: FnMut(String), P: FnMut(ProgressEvent)>(
        &self,
        nca_fi: usize,
        exefs_dir: &Path,
        stage_label: &str,
        cancelled: &AtomicBool,
        archive_progress: &mut ArchiveProgress,
        log: &mut L,
        progress: &mut P,
    ) -> Result<(usize, u64), String> {
        let reader = NxFileReader::open(self, nca_fi)?;
        let mut nca = Nca::open_decrypted(reader)?;
        let mut chosen_sec = None;
        for i in 0..4 {
            let is_pfs = nca.header().fs_headers[i]
                .as_ref()
                .is_some_and(|h| h.fs_type == FsType::PartitionFs);
            if !is_pfs {
                continue;
            }
            let pfs = nca.open_pfs0_section(i)?;
            let is_logo_only = !pfs.entries().is_empty()
                && pfs
                    .entries()
                    .iter()
                    .all(|e| matches!(e.name.as_str(), "NintendoLogo.png" | "StartupMovie.gif"));
            if is_logo_only {
                continue;
            }
            let has_main = pfs
                .entries()
                .iter()
                .any(|e| e.name == "main" || e.name == "main.npdm");
            if has_main {
                chosen_sec = Some(i);
                break;
            }
            if chosen_sec.is_none() {
                chosen_sec = Some(i);
            }
        }
        let Some(sec_idx) = chosen_sec else {
            return Ok((0, 0));
        };
        let mut pfs = nca.open_pfs0_section(sec_idx)?;
        fs::create_dir_all(exefs_dir)
            .map_err(|e| format!("Failed to create {}: {e}", exefs_dir.display()))?;
        let entries: Vec<_> = pfs.entries().to_vec();
        let total_files = entries.len();
        let total_bytes: u64 = entries.iter().map(|e| e.size).sum();
        log(format!(
            "  [exefs] {total_files} files ({})",
            format_size(total_bytes)
        ));
        let verbose_files = total_files <= 32;
        let mut next_milestone = 10usize;
        let mut done_bytes = 0u64;
        let mut done_files = 0usize;
        let mut buf = vec![0u8; IO_BUF_SIZE];
        progress(ProgressEvent::bytes(
            stage_label,
            archive_progress.completed_bytes,
            archive_progress
                .total_bytes
                .max(archive_progress.completed_bytes),
            String::new(),
        ));
        for (idx, entry) in entries.iter().enumerate() {
            if cancelled.load(Ordering::SeqCst) {
                return Err("Extraction cancelled.".to_string());
            }
            checked_name(&entry.name)?;
            let dest = exefs_dir.join(&entry.name);
            let mut sub = pfs.open_index(idx)?;
            let out_file = File::create(&dest)
                .map_err(|e| format!("Failed to create {}: {e}", dest.display()))?;
            let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, out_file);
            loop {
                if cancelled.load(Ordering::SeqCst) {
                    return Err("Extraction cancelled.".to_string());
                }
                let n = sub
                    .read(&mut buf)
                    .map_err(|e| format!("Failed to read ExeFS {}: {e}", entry.name))?;
                if n == 0 {
                    break;
                }
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| format!("Failed to write {}: {e}", dest.display()))?;
                done_bytes = done_bytes.saturating_add(n as u64);
                archive_progress.completed_bytes =
                    archive_progress.completed_bytes.saturating_add(n as u64);
                if archive_progress.last_progress.elapsed() >= PROGRESS_INTERVAL {
                    progress(ProgressEvent::bytes(
                        stage_label,
                        archive_progress.completed_bytes,
                        archive_progress
                            .total_bytes
                            .max(archive_progress.completed_bytes),
                        format!("exefs/{}", entry.name),
                    ));
                    archive_progress.last_progress = Instant::now();
                }
            }
            writer
                .flush()
                .map_err(|e| format!("Failed to flush {}: {e}", dest.display()))?;
            done_files += 1;
            if verbose_files {
                log(format!(
                    "    exefs/{} ({})",
                    entry.name,
                    format_size(entry.size)
                ));
            } else if let Some(pct) = (done_files * 100).checked_div(total_files)
                && pct >= next_milestone
                && next_milestone < 100
            {
                log(format!(
                    "  [exefs] {pct}% · {done_files} / {total_files} files ({} / {})",
                    format_size(done_bytes),
                    format_size(total_bytes),
                ));
                next_milestone = ((pct / 10) + 1) * 10;
            }
        }
        if !verbose_files && total_files > 0 {
            log(format!(
                "  [exefs] done · {done_files} files ({})",
                format_size(done_bytes)
            ));
        }
        Ok((done_files, done_bytes))
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_romfs_from_dnca<L: FnMut(String), P: FnMut(ProgressEvent)>(
        &self,
        active_si: usize,
        nca_fi: usize,
        app_idx: u32,
        romfs_dir: &Path,
        stage_label: &str,
        part_label: &str,
        cancelled: &AtomicBool,
        archive_progress: &mut ArchiveProgress,
        log: &mut L,
        progress: &mut P,
    ) -> Result<(usize, u64), String> {
        let reader = NxFileReader::open(self, nca_fi)?;
        let mut active_nca = Nca::open_decrypted(reader)?;
        let romfs_idx = (0..4).find(|&i| {
            active_nca.header().fs_headers[i]
                .as_ref()
                .is_some_and(|h| h.fs_type == FsType::RomFs)
        });
        let Some(sec_idx) = romfs_idx else {
            return Ok((0, 0));
        };
        let base_completed = archive_progress.completed_bytes;
        let grand_total = archive_progress.total_bytes;

        if active_nca.has_bktr_patch(sec_idx) {
            let program_id = active_nca.header().program_id;
            let base_fi = self.find_bktr_base_nca_file(active_si, nca_fi, app_idx, program_id)?;
            let base_reader = NxFileReader::open(self, base_fi)?;
            let mut base_nca = Nca::open_decrypted(base_reader)?;
            let base_sec_idx = (0..4)
                .find(|&i| {
                    base_nca.header().fs_headers[i]
                        .as_ref()
                        .is_some_and(|h| h.fs_type == FsType::RomFs)
                })
                .ok_or_else(|| "Base Program DNCA has no RomFS section".to_string())?;
            let mut romfs = active_nca.open_decrypted_patched_romfs_section(
                sec_idx,
                &mut base_nca,
                base_sec_idx,
            )?;
            let total_files = romfs.files().len();
            let total_bytes = romfs.total_bytes();
            let mut prefix_sums = Vec::with_capacity(total_files);
            let mut acc = 0u64;
            for f in romfs.files() {
                prefix_sums.push(acc);
                acc = acc.saturating_add(f.data_size);
            }
            log(format!(
                "  [{part_label}] {total_files} files ({}, BKTR patched)",
                format_size(total_bytes)
            ));
            let verbose_files = total_files <= 32;
            let mut next_milestone = 10usize;
            let mut romfs_progress = |ev: ProgressEvent| {
                let in_romfs = if ev.completed < prefix_sums.len() {
                    prefix_sums[ev.completed].saturating_add(ev.current_bytes)
                } else {
                    total_bytes
                };
                let overall = base_completed.saturating_add(in_romfs);
                let current = if ev.current.is_empty() {
                    String::new()
                } else {
                    format!("{part_label}/{}", ev.current)
                };
                progress(ProgressEvent::bytes(
                    &ev.stage,
                    overall,
                    grand_total.max(overall),
                    current,
                ));
            };
            let (done_files, done_bytes) = romfs.extract_all_with_callback(
                romfs_dir,
                stage_label,
                cancelled,
                &mut romfs_progress,
                &mut |rel, sz, done, bytes| {
                    if verbose_files {
                        log(format!("    {part_label}/{rel} ({})", format_size(sz)));
                    } else if let Some(pct) = (done * 100).checked_div(total_files)
                        && pct >= next_milestone
                        && next_milestone < 100
                    {
                        log(format!(
                            "  [{part_label}] {pct}% · {done} / {total_files} files ({} / {})",
                            format_size(bytes),
                            format_size(total_bytes),
                        ));
                        next_milestone = ((pct / 10) + 1) * 10;
                    }
                },
            )?;
            archive_progress.completed_bytes = base_completed.saturating_add(done_bytes);
            archive_progress.last_progress = Instant::now();
            if !verbose_files && total_files > 0 {
                log(format!(
                    "  [{part_label}] done · {done_files} files ({})",
                    format_size(done_bytes)
                ));
            }
            Ok((done_files, done_bytes))
        } else {
            let mut romfs = active_nca.open_romfs_section(sec_idx)?;
            let total_files = romfs.files().len();
            let total_bytes = romfs.total_bytes();
            let mut prefix_sums = Vec::with_capacity(total_files);
            let mut acc = 0u64;
            for f in romfs.files() {
                prefix_sums.push(acc);
                acc = acc.saturating_add(f.data_size);
            }
            log(format!(
                "  [{part_label}] {total_files} files ({})",
                format_size(total_bytes)
            ));
            let verbose_files = total_files <= 32;
            let mut next_milestone = 10usize;
            let mut romfs_progress = |ev: ProgressEvent| {
                let in_romfs = if ev.completed < prefix_sums.len() {
                    prefix_sums[ev.completed].saturating_add(ev.current_bytes)
                } else {
                    total_bytes
                };
                let overall = base_completed.saturating_add(in_romfs);
                let current = if ev.current.is_empty() {
                    String::new()
                } else {
                    format!("{part_label}/{}", ev.current)
                };
                progress(ProgressEvent::bytes(
                    &ev.stage,
                    overall,
                    grand_total.max(overall),
                    current,
                ));
            };
            let (done_files, done_bytes) = romfs.extract_all_with_callback(
                romfs_dir,
                stage_label,
                cancelled,
                &mut romfs_progress,
                &mut |rel, sz, done, bytes| {
                    if verbose_files {
                        log(format!("    {part_label}/{rel} ({})", format_size(sz)));
                    } else if let Some(pct) = (done * 100).checked_div(total_files)
                        && pct >= next_milestone
                        && next_milestone < 100
                    {
                        log(format!(
                            "  [{part_label}] {pct}% · {done} / {total_files} files ({} / {})",
                            format_size(bytes),
                            format_size(total_bytes),
                        ));
                        next_milestone = ((pct / 10) + 1) * 10;
                    }
                },
            )?;
            archive_progress.completed_bytes = base_completed.saturating_add(done_bytes);
            archive_progress.last_progress = Instant::now();
            if !verbose_files && total_files > 0 {
                log(format!(
                    "  [{part_label}] done · {done_files} files ({})",
                    format_size(done_bytes)
                ));
            }
            Ok((done_files, done_bytes))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_native_dnca_app<L: FnMut(String), P: FnMut(ProgressEvent)>(
        &self,
        app_idx: u32,
        app_root: &Path,
        used_dests: &mut BTreeSet<PathBuf>,
        cancelled: &AtomicBool,
        archive_progress: &mut ArchiveProgress,
        log: &mut L,
        progress: &mut P,
    ) -> Result<(usize, u64), String> {
        let mut total_files = 0usize;
        let mut total_bytes = 0u64;
        let app = &self.applications[app_idx as usize];
        let app_snaps: Vec<usize> = (app.first_snapshot..app.first_snapshot + app.snapshot_count)
            .map(|si| si as usize)
            .filter(|&si| !self.snapshots[si].is_tree)
            .collect();

        let mut program_indices: Vec<Option<u32>> = if app.program_count > 0 {
            (app.first_program..app.first_program + app.program_count)
                .map(Some)
                .collect()
        } else {
            vec![]
        };
        if program_indices.is_empty()
            && app_snaps
                .iter()
                .any(|&si| self.snapshots[si].kind != NxSnapshotKind::Dlc)
        {
            program_indices.push(None);
        }
        for prog_idx_opt in program_indices {
            let chosen_si = app_snaps
                .iter()
                .copied()
                .filter(|&si| {
                    let s = &self.snapshots[si];
                    s.program_index == prog_idx_opt && s.kind != NxSnapshotKind::Dlc
                })
                .max_by_key(|&si| {
                    let s = &self.snapshots[si];
                    (s.numeric_version, s.kind.is_update(), si)
                });
            let Some(active_si) = chosen_si else {
                continue;
            };
            let active_snap = &self.snapshots[active_si];
            let prog_root = self.program_root(app_root, app_idx as usize, prog_idx_opt);
            if !used_dests.insert(prog_root.clone()) {
                return Err(format!(
                    "Duplicate NX snapshot destination: {}",
                    prog_root.display()
                ));
            }
            let tid = prog_idx_opt
                .and_then(|pi| self.programs.get(pi as usize))
                .map(|p| p.id)
                .unwrap_or(app.id);
            let title_suffix = app
                .title
                .as_deref()
                .map(|n| format!(" ({n})"))
                .unwrap_or_default();
            let updated_tag = if active_snap.kind.is_update() {
                " [updated]"
            } else {
                ""
            };
            log(format!(
                "Extracting {} {tid:016X} v{}{title_suffix}{updated_tag} -> {}",
                if active_snap.kind.is_update() {
                    "Base"
                } else {
                    active_snap.kind.label()
                },
                active_snap.numeric_version,
                prog_root.display()
            ));

            let (nca_si, nca_fi) = self.resolve_program_nca_for_snapshot(active_si)?;
            let (ef, eb) = self.extract_exefs_from_dnca(
                nca_fi,
                &prog_root.join("exefs"),
                "Extracting ExeFS…",
                cancelled,
                archive_progress,
                log,
                progress,
            )?;
            total_files += ef;
            total_bytes = total_bytes.saturating_add(eb);

            let (rf, rb) = self.extract_romfs_from_dnca(
                nca_si,
                nca_fi,
                app_idx,
                &prog_root.join("romfs"),
                "Extracting RomFS…",
                "romfs",
                cancelled,
                archive_progress,
                log,
                progress,
            )?;
            total_files += rf;
            total_bytes = total_bytes.saturating_add(rb);
        }

        // Extract DLC snapshots (newest version per DLC title ID).
        let mut dlc_by_id: std::collections::BTreeMap<u64, usize> =
            std::collections::BTreeMap::new();
        for &si in &app_snaps {
            let s = &self.snapshots[si];
            if s.kind != NxSnapshotKind::Dlc {
                continue;
            }
            let Ok(cnmt) = self.read_snapshot_cnmt(s) else {
                continue;
            };
            let tid = cnmt.title_id;
            match dlc_by_id.get(&tid) {
                Some(&prev_si) if self.snapshots[prev_si].numeric_version > s.numeric_version => {}
                _ => {
                    dlc_by_id.insert(tid, si);
                }
            }
        }
        for (dlc_tid, si) in dlc_by_id {
            let snap = &self.snapshots[si];
            let cnmt = self.read_snapshot_cnmt(snap)?;
            let data_ids: Vec<[u8; 16]> = cnmt
                .contents
                .iter()
                .filter(|r| r.content_type == ContentType::Data)
                .map(|r| r.content_id)
                .collect();
            if data_ids.is_empty() {
                log(format!(
                    "  DLC {dlc_tid:016X}: entitlement-only (no data NCA)"
                ));
                continue;
            }
            let multi_data = data_ids.len() > 1;
            for (ci, cid) in data_ids.iter().enumerate() {
                let Some(fi) = self.find_content_file_in_snapshot(snap, cid) else {
                    log(format!(
                        "  DLC {dlc_tid:016X}: missing data NCA {}.nca",
                        hex_lower(cid)
                    ));
                    continue;
                };
                let dest = if multi_data {
                    app_root
                        .join("DLC")
                        .join(format!("{dlc_tid:016X}"))
                        .join(format!("content-{ci}"))
                        .join("romfs")
                } else {
                    app_root
                        .join("DLC")
                        .join(format!("{dlc_tid:016X}"))
                        .join("romfs")
                };
                if !used_dests.insert(dest.clone()) {
                    return Err(format!(
                        "Duplicate NX snapshot destination: {}",
                        dest.display()
                    ));
                }
                log(format!(
                    "Extracting DLC {dlc_tid:016X} v{} -> {}",
                    snap.numeric_version,
                    dest.display()
                ));
                let (df, db) = self.extract_romfs_from_dnca(
                    si,
                    fi,
                    app_idx,
                    &dest,
                    "Extracting DLC…",
                    "romfs",
                    cancelled,
                    archive_progress,
                    log,
                    progress,
                )?;
                total_files += df;
                total_bytes = total_bytes.saturating_add(db);
            }
        }

        Ok((total_files, total_bytes))
    }

    fn dir_name(&self, entry: &EntryRecord) -> &str {
        let s = entry.name_offset as usize;
        let e = s + entry.name_length as usize;
        std::str::from_utf8(&self.path_pool[s..e]).unwrap_or("")
    }

    fn snapshot_totals(&self, root_dir: u32) -> (usize, u64) {
        let mut files = 0usize;
        let mut bytes = 0u64;
        let mut stack = vec![root_dir];
        while let Some(dir_idx) = stack.pop() {
            let dir = &self.directories[dir_idx as usize];
            for ei in dir.first_entry..dir.first_entry + dir.entry_count {
                let entry = &self.entries[ei as usize];
                if entry.kind == 1 {
                    stack.push(entry.target_index);
                } else {
                    files += 1;
                    bytes =
                        bytes.saturating_add(self.files[entry.target_index as usize].logical_size);
                }
            }
        }
        (files, bytes)
    }

    fn extract_file_to<L: FnMut(String), P: FnMut(ProgressEvent)>(
        &self,
        state: &mut ExtractState<'_, L, P>,
        file_idx: usize,
        dest_path: &Path,
        stage_label: &str,
        display_name: &str,
    ) -> Result<u64, String> {
        let rec = &self.files[file_idx];
        let out_file = File::create(dest_path)
            .map_err(|e| format!("Failed to create {}: {e}", dest_path.display()))?;
        let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, out_file);
        let mut hasher = state.verify_hashes.then(Sha256::new);
        let mut remaining = rec.logical_size;

        for r in 0..rec.block_count as usize {
            if state.cancelled.load(Ordering::SeqCst) {
                return Err("Extraction cancelled.".to_string());
            }
            let block_id = self.block_refs[rec.first_block_ref as usize + r] as usize;
            let blk = &self.blocks[block_id];
            state.raw_buf.resize(blk.stored_size as usize, 0);
            read_exact_at(state.src, blk.data_offset, &mut state.raw_buf)?;
            let logical = match blk.codec {
                NxCodec::Raw => &state.raw_buf[..],
                NxCodec::Zstd => {
                    decode_zstd_block_with_ctx(
                        &mut state.dctx,
                        &state.raw_buf,
                        blk.logical_size as usize,
                        &mut state.decoded_buf,
                    )?;
                    &state.decoded_buf[..]
                }
            };
            verify_block_slice_crcs(logical, &self.integrity, blk.first_check, block_id)?;
            if logical.len() as u64 > remaining {
                return Err(format!(
                    "Block {block_id} overflows logical size of {}",
                    dest_path.display()
                ));
            }
            writer
                .write_all(logical)
                .map_err(|e| format!("Failed to write {}: {e}", dest_path.display()))?;
            if let Some(ref mut h) = hasher {
                h.update(logical);
            }
            remaining -= logical.len() as u64;
            state.completed_bytes = state.completed_bytes.saturating_add(logical.len() as u64);
            if state.last_progress.elapsed() >= PROGRESS_INTERVAL {
                (state.progress)(ProgressEvent::bytes(
                    stage_label,
                    state.completed_bytes,
                    state.total_bytes.max(state.completed_bytes),
                    display_name.to_string(),
                ));
                state.last_progress = Instant::now();
            }
        }

        if remaining != 0 {
            return Err(format!(
                "Truncated block sequence for {}",
                dest_path.display()
            ));
        }

        writer
            .flush()
            .map_err(|e| format!("Failed to flush {}: {e}", dest_path.display()))?;

        if let Some(h) = hasher {
            let got: [u8; 32] = h.finalize().into();
            if got != rec.content_sha256 {
                return Err(format!("SHA-256 mismatch for {}", dest_path.display()));
            }
        }
        Ok(rec.logical_size)
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_dir_recursive<L: FnMut(String), P: FnMut(ProgressEvent)>(
        &self,
        state: &mut ExtractState<'_, L, P>,
        dir_idx: u32,
        dest_dir: &Path,
        rel_prefix: &str,
        depth: usize,
        snap_kind: NxSnapshotKind,
        stage_label: &str,
        part: &mut PartitionLogState,
    ) -> Result<(), String> {
        fs::create_dir_all(dest_dir)
            .map_err(|e| format!("Failed to create directory {}: {e}", dest_dir.display()))?;

        let dir = &self.directories[dir_idx as usize];
        for ei in dir.first_entry..dir.first_entry + dir.entry_count {
            if state.cancelled.load(Ordering::SeqCst) {
                return Err("Extraction cancelled.".to_string());
            }
            let entry = &self.entries[ei as usize];
            let name = self.dir_name(entry);
            checked_name(name)?;
            let rel_path = if rel_prefix.is_empty() {
                name.to_string()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let target = dest_dir.join(name);
            if entry.kind == 1 {
                if depth == 0 {
                    let sub_stage = if snap_kind == NxSnapshotKind::Dlc {
                        "Extracting DLC…"
                    } else if name == "exefs" {
                        "Extracting ExeFS…"
                    } else if name == "romfs" {
                        "Extracting RomFS…"
                    } else {
                        stage_label
                    };
                    let (sub_files, sub_bytes) = self.snapshot_totals(entry.target_index);
                    (state.log)(format!(
                        "  [{rel_path}] {sub_files} files ({})",
                        format_size(sub_bytes)
                    ));
                    (state.progress)(ProgressEvent::bytes(
                        sub_stage,
                        state.completed_bytes,
                        state.total_bytes.max(state.completed_bytes),
                        String::new(),
                    ));
                    let mut sub_part = PartitionLogState {
                        name: rel_path.clone(),
                        total_files: sub_files,
                        total_bytes: sub_bytes,
                        done_files: 0,
                        done_bytes: 0,
                        next_percent_milestone: 10,
                        verbose_files: sub_files <= 32,
                    };
                    self.extract_dir_recursive(
                        state,
                        entry.target_index,
                        &target,
                        &rel_path,
                        depth + 1,
                        snap_kind,
                        sub_stage,
                        &mut sub_part,
                    )?;
                    if !sub_part.verbose_files && sub_part.total_files > 0 {
                        let hash_desc = if state.verify_hashes {
                            ", sha256 ok"
                        } else {
                            ""
                        };
                        (state.log)(format!(
                            "  [{}] done · {} files ({}{hash_desc})",
                            sub_part.name,
                            sub_part.done_files,
                            format_size(sub_part.done_bytes),
                        ));
                    }
                } else {
                    self.extract_dir_recursive(
                        state,
                        entry.target_index,
                        &target,
                        &rel_path,
                        depth + 1,
                        snap_kind,
                        stage_label,
                        part,
                    )?;
                }
            } else {
                let file_size = self.extract_file_to(
                    state,
                    entry.target_index as usize,
                    &target,
                    stage_label,
                    &rel_path,
                )?;
                state.completed_files += 1;
                part.done_files += 1;
                part.done_bytes = part.done_bytes.saturating_add(file_size);

                if depth == 0 || part.verbose_files {
                    let size_desc = if file_size == 0 {
                        "empty, 0 B".to_string()
                    } else {
                        format_size(file_size)
                    };
                    let hash_desc = if state.verify_hashes {
                        ", sha256 ok"
                    } else {
                        ""
                    };
                    (state.log)(format!("    {rel_path} ({size_desc}{hash_desc})"));
                } else if let Some(pct) = (part.done_files * 100).checked_div(part.total_files)
                    && pct >= part.next_percent_milestone
                    && part.next_percent_milestone < 100
                {
                    (state.log)(format!(
                        "  [{}] {}% · {} / {} files ({} / {})",
                        part.name,
                        pct,
                        part.done_files,
                        part.total_files,
                        format_size(part.done_bytes),
                        format_size(part.total_bytes),
                    ));
                    part.next_percent_milestone = ((pct / 10) + 1) * 10;
                }
            }
        }
        Ok(())
    }
}

fn parse_media_from_file(
    file: &mut File,
    media_offset: u64,
    media_size: u64,
) -> Result<Vec<MediaRecord>, String> {
    if media_size < MEDIA_HEADER_SIZE as u64 {
        return Err("Truncated NX media header".to_string());
    }
    let mut hdr = [0u8; MEDIA_HEADER_SIZE];
    read_exact_at(file, media_offset, &mut hdr)?;
    if &hdr[0..4] != MEDIA_MAGIC {
        return Err("Invalid NX media magic".to_string());
    }
    let ver = u16_at(&hdr, 4)?;
    let hdr_size = u16_at(&hdr, 6)?;
    let total_size = u64_at(&hdr, 8)?;
    let count = u32_at(&hdr, 16)? as usize;
    let rec_size = u16_at(&hdr, 20)?;
    let reserved0 = u16_at(&hdr, 22)?;
    let table_off = u32_at(&hdr, 24)?;
    let payload_off = u32_at(&hdr, 28)?;

    if ver != 1 || hdr_size != MEDIA_HEADER_SIZE as u16 || reserved0 != 0 {
        return Err("Unsupported NX media header fields".to_string());
    }
    if total_size != media_size {
        return Err("NX media total_size mismatch".to_string());
    }
    if count == 0 || count > MAX_MEDIA_RECORDS {
        return Err(format!("Invalid NX media record_count: {count}"));
    }
    if rec_size != MEDIA_RECORD_SIZE as u16 || table_off != MEDIA_HEADER_SIZE as u32 {
        return Err("Invalid NX media record table layout".to_string());
    }
    let table_bytes_u64 = (count as u64)
        .checked_mul(MEDIA_RECORD_SIZE as u64)
        .ok_or("media table overflow")?;
    let table_end = (MEDIA_HEADER_SIZE as u64)
        .checked_add(table_bytes_u64)
        .ok_or("media table overflow")?;
    let expected_payload = align_up(table_end, ALIGN_16)?;
    if payload_off as u64 != expected_payload {
        return Err("Invalid NX media payload_area_offset".to_string());
    }
    if expected_payload > total_size {
        return Err("NX media record table out of bounds".to_string());
    }

    let mut table_buf = vec![0u8; table_bytes_u64 as usize];
    read_exact_at(
        file,
        media_offset + MEDIA_HEADER_SIZE as u64,
        &mut table_buf,
    )?;
    check_zero_gap(
        file,
        media_offset + table_end,
        media_offset + expected_payload,
        "media payloads",
    )?;

    let mut records = Vec::with_capacity(count);
    let mut cursor = expected_payload;
    for i in 0..count {
        let at = i * MEDIA_RECORD_SIZE;
        let media_type = u16_at(&table_buf, at)?;
        let codec = table_buf[at + 2];
        let flags = table_buf[at + 3];
        let stored_size = u64_at(&table_buf, at + 4)?;
        let logical_size = u64_at(&table_buf, at + 12)?;
        let data_offset = u64_at(&table_buf, at + 20)?;
        let sha256 = sha256_at(&table_buf, at + 28)?;
        let reserved = u32_at(&table_buf, at + 60)?;

        if !(1..=5).contains(&media_type) || codec != 0 || flags != 0 || reserved != 0 {
            return Err(format!("Invalid NX media record {i}"));
        }
        if stored_size == 0 || stored_size > MAX_MEDIA_RECORD_BYTES || logical_size != stored_size {
            return Err(format!("Invalid NX media record {i} size"));
        }
        let expected_off = align_up(cursor, ALIGN_16)?;
        if data_offset != expected_off {
            return Err(format!(
                "NX media record {i} payload offset misaligned or out of order"
            ));
        }
        check_zero_gap(
            file,
            media_offset + cursor,
            media_offset + expected_off,
            "media payload",
        )?;
        cursor = data_offset
            .checked_add(stored_size)
            .ok_or("media payload overflow")?;
        if cursor > total_size {
            return Err(format!("NX media record {i} payload out of bounds"));
        }
        records.push(MediaRecord {
            media_type,
            stored_size,
            data_offset,
            sha256,
        });
    }
    if cursor != total_size {
        return Err("NX media region has trailing bytes".to_string());
    }
    Ok(records)
}

#[allow(clippy::too_many_arguments)]
fn read_blocks_and_integrity(
    file: &mut File,
    block_index_offset: u64,
    block_count: usize,
    integrity_offset: u64,
    integrity_size: u64,
    data_offset: u64,
    data_end: u64,
    expected_sha256: &[u8; 32],
) -> Result<(Vec<BlockRecord>, Vec<u32>), String> {
    let idx_total_u64 = (block_count as u64)
        .checked_mul(BLOCK_SIZE as u64)
        .ok_or("NX block index size overflow")?;
    let mut hasher = Sha256::new();

    let parse_res = (|| -> Result<(Vec<BlockRecord>, Vec<u32>), String> {
        let mut blocks = Vec::with_capacity(block_count);
        let mut prev_end = data_offset;
        let mut total_checks = 0u64;

        let chunk_recs = (IO_BUF_SIZE / BLOCK_SIZE).max(1);
        let mut chunk_buf = vec![0u8; chunk_recs * BLOCK_SIZE];
        let mut done = 0usize;
        let mut pos = block_index_offset;
        while done < block_count {
            let take_recs = (block_count - done).min(chunk_recs);
            let take_bytes = take_recs * BLOCK_SIZE;
            read_exact_at(file, pos, &mut chunk_buf[..take_bytes])?;
            hasher.update(&chunk_buf[..take_bytes]);
            pos += take_bytes as u64;

            for j in 0..take_recs {
                let i = done + j;
                let at = j * BLOCK_SIZE;
                let blk_off = u64_at(&chunk_buf, at)?;
                let stored_size = u32_at(&chunk_buf, at + 8)?;
                let logical_size = u32_at(&chunk_buf, at + 12)?;
                let codec_raw = chunk_buf[at + 16];
                let flags = chunk_buf[at + 17];
                let reserved0 = u16_at(&chunk_buf, at + 18)?;
                let first_check = u32_at(&chunk_buf, at + 20)?;

                if flags != 0 || reserved0 != 0 {
                    return Err(format!("Invalid NX block {i} flags/reserved"));
                }
                if stored_size == 0 || stored_size > MAX_BLOCK_STORED_SIZE {
                    return Err(format!("Invalid NX block {i} stored_size {stored_size}"));
                }
                if logical_size == 0 || logical_size > MAX_BLOCK_LOGICAL_SIZE {
                    return Err(format!("Invalid NX block {i} logical_size {logical_size}"));
                }
                let codec = match codec_raw {
                    0 => {
                        if stored_size != logical_size {
                            return Err(format!("RAW block {i} stored_size != logical_size"));
                        }
                        NxCodec::Raw
                    }
                    1 => NxCodec::Zstd,
                    other => return Err(format!("Unsupported NX block codec {other}")),
                };
                if blk_off % ALIGN_16 != 0 || blk_off < align_up(prev_end, ALIGN_16)? {
                    return Err(format!("NX block {i} offset overlaps or is misaligned"));
                }
                let end = blk_off
                    .checked_add(stored_size as u64)
                    .ok_or("block end overflow")?;
                if end > data_end {
                    return Err(format!("NX block {i} exceeds data region"));
                }
                if first_check as u64 != total_checks {
                    return Err(format!("NX block {i} first_check mismatch"));
                }
                total_checks = total_checks
                    .checked_add(check_count(logical_size) as u64)
                    .ok_or("integrity check count overflow")?;
                prev_end = end;
                blocks.push(BlockRecord {
                    data_offset: blk_off,
                    stored_size,
                    logical_size,
                    codec,
                    first_check,
                });
            }
            done += take_recs;
        }
        if prev_end != data_end {
            return Err("NX data_size does not end at the last block byte".to_string());
        }
        if total_checks.checked_mul(INTEGRITY_ENTRY_SIZE as u64) != Some(integrity_size) {
            return Err(
                "NX integrity table size does not match total slice check count".to_string(),
            );
        }

        let total_checks_usize =
            usize::try_from(total_checks).map_err(|_| "NX integrity table too large for memory")?;
        let mut integrity = Vec::with_capacity(total_checks_usize);
        let int_chunk_bytes = (IO_BUF_SIZE / INTEGRITY_ENTRY_SIZE).max(1) * INTEGRITY_ENTRY_SIZE;
        chunk_buf.resize(int_chunk_bytes, 0);
        let mut rem = integrity_size;
        let mut ipos = integrity_offset;
        while rem > 0 {
            let take = rem.min(int_chunk_bytes as u64) as usize;
            read_exact_at(file, ipos, &mut chunk_buf[..take])?;
            hasher.update(&chunk_buf[..take]);
            for c in chunk_buf[..take].as_chunks::<4>().0 {
                integrity.push(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
            }
            ipos += take as u64;
            rem -= take as u64;
        }
        Ok((blocks, integrity))
    })();

    match parse_res {
        Ok(parsed) => {
            let idx_hash: [u8; 32] = hasher.finalize().into();
            if &idx_hash != expected_sha256 {
                return Err("NX index_sha256 mismatch".to_string());
            }
            Ok(parsed)
        }
        Err(parse_err) => {
            // Preserve hash-mismatch priority if the index/integrity bytes were corrupt.
            let mut verify_hasher = Sha256::new();
            hash_file_range(file, block_index_offset, idx_total_u64, &mut verify_hasher)?;
            hash_file_range(file, integrity_offset, integrity_size, &mut verify_hasher)?;
            let idx_hash: [u8; 32] = verify_hasher.finalize().into();
            if &idx_hash != expected_sha256 {
                return Err("NX index_sha256 mismatch".to_string());
            }
            Err(parse_err)
        }
    }
}

fn read_and_parse_manifest(
    file: &mut File,
    manifest_offset: u64,
    manifest_size: u64,
    expected_sha256: &[u8; 32],
    blocks: &[BlockRecord],
) -> Result<ParsedManifest, String> {
    let mut hasher = Sha256::new();

    let parse_res = (|| -> Result<ParsedManifest, String> {
        if manifest_size < MANIFEST_HEADER_SIZE as u64 {
            return Err("Truncated NX manifest header".to_string());
        }
        let mut hdr = [0u8; MANIFEST_HEADER_SIZE];
        read_exact_at(file, manifest_offset, &mut hdr)?;
        hasher.update(hdr);

        if &hdr[0..4] != MANIFEST_MAGIC {
            return Err("Invalid NX manifest magic".to_string());
        }
        let ver = u16_at(&hdr, 4)?;
        let hdr_size = u16_at(&hdr, 6)?;
        let total_size = u64_at(&hdr, 8)?;
        let dir_count = u32_at(&hdr, 16)? as usize;
        let file_count = u32_at(&hdr, 20)? as usize;
        let entry_count = u32_at(&hdr, 24)? as usize;
        let block_ref_count = u32_at(&hdr, 28)? as usize;
        let dir_off = u64_at(&hdr, 32)?;
        let file_off = u64_at(&hdr, 40)?;
        let entry_off = u64_at(&hdr, 48)?;
        let block_ref_off = u64_at(&hdr, 56)?;
        let path_pool_off = u64_at(&hdr, 64)?;
        let path_pool_size = u64_at(&hdr, 72)?;

        if ver != 1 || hdr_size != MANIFEST_HEADER_SIZE as u16 || !all_zero(&hdr[80..96]) {
            return Err("Unsupported NX manifest header fields".to_string());
        }
        if total_size != manifest_size {
            return Err("NX manifest total_size mismatch".to_string());
        }
        if dir_count == 0
            || dir_count > MAX_DIRECTORIES
            || file_count > MAX_FILES
            || entry_count > MAX_ENTRIES
            || path_pool_size > MAX_MANIFEST_PATH_POOL
        {
            return Err("NX manifest count exceeds format limits".to_string());
        }

        let mut cursor = MANIFEST_HEADER_SIZE as u64;
        let place = |cursor: &mut u64,
                     off: u64,
                     count: usize,
                     elem_size: usize,
                     align: u64,
                     label: &str|
         -> Result<(u64, u64), String> {
            if count == 0 {
                if off != 0 {
                    return Err(format!(
                        "Empty NX manifest {label} table must have offset 0"
                    ));
                }
                return Ok((*cursor, *cursor));
            }
            let expected = align_up(*cursor, align)?;
            if off != expected {
                return Err(format!("Invalid NX manifest {label} table offset"));
            }
            let gap_start = *cursor;
            let size = (count as u64)
                .checked_mul(elem_size as u64)
                .ok_or_else(|| format!("NX manifest {label} overflow"))?;
            *cursor = expected
                .checked_add(size)
                .ok_or_else(|| format!("NX manifest {label} end overflow"))?;
            if *cursor > total_size {
                return Err(format!("NX manifest {label} out of bounds"));
            }
            Ok((gap_start, expected))
        };

        let (dir_gap_s, dir_gap_e) = place(
            &mut cursor,
            dir_off,
            dir_count,
            DIRECTORY_SIZE,
            ALIGN_8,
            "directory",
        )?;
        let (file_gap_s, file_gap_e) = place(
            &mut cursor,
            file_off,
            file_count,
            FILE_SIZE,
            ALIGN_8,
            "file",
        )?;
        let (entry_gap_s, entry_gap_e) = place(
            &mut cursor,
            entry_off,
            entry_count,
            ENTRY_SIZE,
            ALIGN_8,
            "entry",
        )?;
        let (bref_gap_s, bref_gap_e) = place(
            &mut cursor,
            block_ref_off,
            block_ref_count,
            BLOCK_REF_SIZE,
            4,
            "block_ref",
        )?;

        let pool_gap_s = cursor;
        let expected_pool = align_up(cursor, ALIGN_8)?;
        if path_pool_off != expected_pool {
            return Err("Invalid NX manifest path_pool_offset".to_string());
        }
        let pool_end = expected_pool
            .checked_add(path_pool_size)
            .ok_or("path pool overflow")?;
        if pool_end != total_size {
            return Err("NX manifest path pool does not end at total_size".to_string());
        }

        // 1. Stream directories.
        check_zero_gap_hashed(
            file,
            manifest_offset + dir_gap_s,
            manifest_offset + dir_gap_e,
            "directory",
            &mut hasher,
        )?;
        let mut chunk_buf = Vec::new();
        let mut directories = Vec::with_capacity(dir_count);
        let mut entry_cursor = 0u64;
        {
            let chunk_recs = (IO_BUF_SIZE / DIRECTORY_SIZE).max(1);
            chunk_buf.resize(chunk_recs * DIRECTORY_SIZE, 0);
            let mut done = 0usize;
            let mut pos = manifest_offset + dir_off;
            while done < dir_count {
                let take_recs = (dir_count - done).min(chunk_recs);
                let take_bytes = take_recs * DIRECTORY_SIZE;
                read_exact_at(file, pos, &mut chunk_buf[..take_bytes])?;
                hasher.update(&chunk_buf[..take_bytes]);
                pos += take_bytes as u64;
                for j in 0..take_recs {
                    let i = done + j;
                    let at = j * DIRECTORY_SIZE;
                    let first_entry = u32_at(&chunk_buf, at)?;
                    let count = u32_at(&chunk_buf, at + 4)?;
                    let flags = u32_at(&chunk_buf, at + 8)?;
                    let reserved = u32_at(&chunk_buf, at + 12)?;
                    if flags != 0 || reserved != 0 {
                        return Err(format!("Invalid NX directory {i} flags/reserved"));
                    }
                    if first_entry as u64 != entry_cursor {
                        return Err(format!(
                            "NX directory {i} entry range does not partition entry table"
                        ));
                    }
                    entry_cursor = entry_cursor
                        .checked_add(count as u64)
                        .ok_or("directory entry cursor overflow")?;
                    if entry_cursor > entry_count as u64 {
                        return Err(format!("NX directory {i} entry range out of bounds"));
                    }
                    directories.push(DirectoryRecord {
                        first_entry,
                        entry_count: count,
                    });
                }
                done += take_recs;
            }
        }
        if entry_cursor != entry_count as u64 {
            return Err("NX directory table does not cover all entries".to_string());
        }

        // 2. Stream files.
        check_zero_gap_hashed(
            file,
            manifest_offset + file_gap_s,
            manifest_offset + file_gap_e,
            "file",
            &mut hasher,
        )?;
        let mut files = Vec::with_capacity(file_count);
        let mut ref_cursor = 0u64;
        if file_count > 0 {
            let chunk_recs = (IO_BUF_SIZE / FILE_SIZE).max(1);
            chunk_buf.resize(chunk_recs * FILE_SIZE, 0);
            let mut done = 0usize;
            let mut pos = manifest_offset + file_off;
            while done < file_count {
                let take_recs = (file_count - done).min(chunk_recs);
                let take_bytes = take_recs * FILE_SIZE;
                read_exact_at(file, pos, &mut chunk_buf[..take_bytes])?;
                hasher.update(&chunk_buf[..take_bytes]);
                pos += take_bytes as u64;
                for j in 0..take_recs {
                    let i = done + j;
                    let at = j * FILE_SIZE;
                    let logical_size = u64_at(&chunk_buf, at)?;
                    let first_block_ref = u32_at(&chunk_buf, at + 8)?;
                    let block_count = u32_at(&chunk_buf, at + 12)?;
                    let chunk_log2 = chunk_buf[at + 16];
                    let flags = chunk_buf[at + 17];
                    let reserved0 = u16_at(&chunk_buf, at + 18)?;
                    let content_sha256 = sha256_at(&chunk_buf, at + 20)?;
                    if logical_size > MAX_ARCHIVE_SIZE {
                        return Err(format!("NX file {i} logical_size exceeds INT64_MAX"));
                    }
                    if !(16..=20).contains(&chunk_log2)
                        || flags != 0
                        || reserved0 != 0
                        || !all_zero(&chunk_buf[at + 52..at + 64])
                    {
                        return Err(format!("Invalid NX file {i} header fields"));
                    }
                    let chunk_size = 1u64 << chunk_log2;
                    let expected_blocks = if logical_size == 0 {
                        0
                    } else {
                        logical_size.div_ceil(chunk_size)
                    };
                    if block_count as u64 != expected_blocks {
                        return Err(format!("NX file {i} block_count mismatch"));
                    }
                    if first_block_ref as u64 != ref_cursor {
                        return Err(format!(
                            "NX file {i} block_ref range does not partition table"
                        ));
                    }
                    ref_cursor = ref_cursor
                        .checked_add(block_count as u64)
                        .ok_or("block_ref cursor overflow")?;
                    if ref_cursor > block_ref_count as u64 {
                        return Err(format!("NX file {i} block_ref range out of bounds"));
                    }
                    if logical_size == 0 && content_sha256 != EMPTY_SHA256 {
                        return Err(format!("Empty NX file {i} has non-empty SHA-256"));
                    }
                    files.push(FileRecord {
                        logical_size,
                        first_block_ref,
                        block_count,
                        chunk_size_log2: chunk_log2,
                        content_sha256,
                    });
                }
                done += take_recs;
            }
        }
        if ref_cursor != block_ref_count as u64 {
            return Err("NX file table does not cover all block references".to_string());
        }

        // 3. Stream entries.
        check_zero_gap_hashed(
            file,
            manifest_offset + entry_gap_s,
            manifest_offset + entry_gap_e,
            "entry",
            &mut hasher,
        )?;
        let mut entries = Vec::with_capacity(entry_count);
        if entry_count > 0 {
            let chunk_recs = (IO_BUF_SIZE / ENTRY_SIZE).max(1);
            chunk_buf.resize(chunk_recs * ENTRY_SIZE, 0);
            let mut done = 0usize;
            let mut pos = manifest_offset + entry_off;
            while done < entry_count {
                let take_recs = (entry_count - done).min(chunk_recs);
                let take_bytes = take_recs * ENTRY_SIZE;
                read_exact_at(file, pos, &mut chunk_buf[..take_bytes])?;
                hasher.update(&chunk_buf[..take_bytes]);
                pos += take_bytes as u64;
                for j in 0..take_recs {
                    let i = done + j;
                    let at = j * ENTRY_SIZE;
                    let name_off = u64_at(&chunk_buf, at)?;
                    let name_len = u32_at(&chunk_buf, at + 8)?;
                    let target_index = u32_at(&chunk_buf, at + 12)?;
                    let kind = chunk_buf[at + 16];
                    let flags = chunk_buf[at + 17];
                    let reserved0 = u16_at(&chunk_buf, at + 18)?;
                    let reserved1 = u32_at(&chunk_buf, at + 20)?;
                    if flags != 0 || reserved0 != 0 || reserved1 != 0 {
                        return Err(format!("Invalid NX entry {i} flags/reserved"));
                    }
                    let end = name_off
                        .checked_add(name_len as u64)
                        .ok_or("entry name overflow")?;
                    if name_len == 0 || name_off < path_pool_off || end > pool_end {
                        return Err(format!("NX entry {i} name out of path pool bounds"));
                    }
                    match kind {
                        1 => {
                            if target_index as usize >= dir_count {
                                return Err(format!("NX entry {i} directory target out of bounds"));
                            }
                        }
                        2 => {
                            if target_index as usize >= file_count {
                                return Err(format!("NX entry {i} file target out of bounds"));
                            }
                        }
                        other => return Err(format!("Unsupported NX entry kind {other}")),
                    }
                    entries.push(EntryRecord {
                        name_offset: name_off - path_pool_off,
                        name_length: name_len,
                        target_index,
                        kind,
                    });
                }
                done += take_recs;
            }
        }

        // 4. Stream block_refs.
        check_zero_gap_hashed(
            file,
            manifest_offset + bref_gap_s,
            manifest_offset + bref_gap_e,
            "block_ref",
            &mut hasher,
        )?;
        let mut block_refs = Vec::with_capacity(block_ref_count);
        if block_ref_count > 0 {
            let chunk_recs = (IO_BUF_SIZE / BLOCK_REF_SIZE).max(1);
            chunk_buf.resize(chunk_recs * BLOCK_REF_SIZE, 0);
            let mut done = 0usize;
            let mut pos = manifest_offset + block_ref_off;
            while done < block_ref_count {
                let take_recs = (block_ref_count - done).min(chunk_recs);
                let take_bytes = take_recs * BLOCK_REF_SIZE;
                read_exact_at(file, pos, &mut chunk_buf[..take_bytes])?;
                hasher.update(&chunk_buf[..take_bytes]);
                pos += take_bytes as u64;
                for (j, c) in chunk_buf[..take_bytes]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .enumerate()
                {
                    let i = done + j;
                    let block_id = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                    if block_id as usize >= blocks.len() {
                        return Err(format!("NX block reference {i} out of bounds"));
                    }
                    block_refs.push(block_id);
                }
                done += take_recs;
            }
        }
        drop(chunk_buf);

        // 5. Read path_pool directly into its single owned Vec<u8> (no extra copy).
        check_zero_gap_hashed(
            file,
            manifest_offset + pool_gap_s,
            manifest_offset + expected_pool,
            "path pool",
            &mut hasher,
        )?;
        let pool_len = usize::try_from(path_pool_size)
            .map_err(|_| "NX manifest path pool too large for memory")?;
        let mut path_pool = vec![0u8; pool_len];
        if !path_pool.is_empty() {
            read_exact_at(file, manifest_offset + path_pool_off, &mut path_pool)?;
            hasher.update(&path_pool);
        }

        // Verify Manifest SHA-256 before post-read cross-checks.
        let man_hash: [u8; 32] = hasher.finalize().into();
        if &man_hash != expected_sha256 {
            return Err("NX manifest SHA-256 mismatch".to_string());
        }

        // Cross-check referenced block logical sizes against file chunk boundaries.
        for (i, f) in files.iter().enumerate() {
            let chunk_size = 1u64 << f.chunk_size_log2;
            for r in 0..f.block_count as usize {
                let block_id = block_refs[f.first_block_ref as usize + r] as usize;
                let expected_len = if r + 1 == f.block_count as usize {
                    f.logical_size - (r as u64) * chunk_size
                } else {
                    chunk_size
                };
                if blocks[block_id].logical_size as u64 != expected_len {
                    return Err(format!(
                        "NX file {i} block {r} logical size mismatch (expected {expected_len}, got {})",
                        blocks[block_id].logical_size
                    ));
                }
            }
        }

        // Validate entry names (UTF-8 and path-component safety).
        for (i, e) in entries.iter().enumerate() {
            let s = e.name_offset as usize;
            let end = s + e.name_length as usize;
            let name = std::str::from_utf8(&path_pool[s..end])
                .map_err(|_| format!("NX entry {i} name is not valid UTF-8"))?;
            validate_manifest_name(name)?;
        }

        // Check strict bytewise sorting of entries within each directory.
        for (di, dir) in directories.iter().enumerate() {
            let mut prev: Option<&[u8]> = None;
            for ei in dir.first_entry..dir.first_entry + dir.entry_count {
                let e = &entries[ei as usize];
                let name = &path_pool
                    [e.name_offset as usize..(e.name_offset + e.name_length as u64) as usize];
                if let Some(p) = prev
                    && p >= name
                {
                    return Err(format!(
                        "NX directory {di} entries are duplicate or unsorted"
                    ));
                }
                prev = Some(name);
            }
        }

        Ok((directories, files, entries, block_refs, path_pool))
    })();

    match parse_res {
        Ok(parsed) => Ok(parsed),
        Err(parse_err) => {
            if parse_err == "NX manifest SHA-256 mismatch" {
                return Err(parse_err);
            }
            let mut verify_hasher = Sha256::new();
            hash_file_range(file, manifest_offset, manifest_size, &mut verify_hasher)?;
            let man_hash: [u8; 32] = verify_hasher.finalize().into();
            if &man_hash != expected_sha256 {
                return Err("NX manifest SHA-256 mismatch".to_string());
            }
            Err(parse_err)
        }
    }
}

struct ParsedCatalog {
    applications: Vec<NxApplicationInfo>,
    programs: Vec<NxProgramInfo>,
    snapshots: Vec<NxSnapshotInfo>,
    dependencies: Vec<NxDependencyInfo>,
    source_resources: Vec<NxSourceResourceInfo>,
    extra_files_root: Option<u32>,
}

fn parse_catalog(
    buf: &[u8],
    header: &NxHeader,
    media: &[MediaRecord],
    dir_count: usize,
    _entry_count: usize,
    entries: &[EntryRecord],
    path_pool: &[u8],
) -> Result<ParsedCatalog, String> {
    if buf.len() < CATALOG_HEADER_SIZE {
        return Err("Truncated NX catalog header".to_string());
    }
    if &buf[0..4] != CATALOG_MAGIC {
        return Err("Invalid NX catalog magic".to_string());
    }
    let ver = u16_at(buf, 4)?;
    let hdr_size = u16_at(buf, 6)?;
    let total_size = u64_at(buf, 8)?;
    let catalog_flags = u32_at(buf, 16)?;
    let app_count = u32_at(buf, 20)? as usize;
    let prog_count = u32_at(buf, 24)? as usize;
    let snap_count = u32_at(buf, 28)? as usize;
    let loc_count = u32_at(buf, 32)? as usize;
    let dep_count = u32_at(buf, 36)? as usize;
    let ext_count = u32_at(buf, 40)? as usize;
    let reserved0 = u32_at(buf, 44)?;

    if ver != 1
        || hdr_size != CATALOG_HEADER_SIZE as u16
        || catalog_flags != 0
        || reserved0 != 0
        || !all_zero(&buf[112..128])
    {
        return Err("Unsupported NX catalog header fields".to_string());
    }
    if total_size != buf.len() as u64 {
        return Err("NX catalog total_size mismatch".to_string());
    }
    if app_count == 0
        || app_count > MAX_APPLICATIONS
        || prog_count > MAX_PROGRAMS
        || snap_count == 0
        || snap_count > MAX_SNAPSHOTS
        || loc_count > MAX_LOCALIZED
        || dep_count > MAX_DEPENDENCIES
        || ext_count > MAX_EXTENSIONS
    {
        return Err("NX catalog table count exceeds format limits".to_string());
    }

    let app_off = u64_at(buf, 48)?;
    let prog_off = u64_at(buf, 56)?;
    let snap_off = u64_at(buf, 64)?;
    let loc_off = u64_at(buf, 72)?;
    let dep_off = u64_at(buf, 80)?;
    let ext_off = u64_at(buf, 88)?;
    let pool_off = u64_at(buf, 96)?;
    let pool_size = u64_at(buf, 104)?;

    let mut cursor = CATALOG_HEADER_SIZE as u64;
    let place = |cursor: &mut u64,
                 off: u64,
                 count: usize,
                 elem_size: usize,
                 label: &str|
     -> Result<(), String> {
        if count == 0 {
            if off != 0 {
                return Err(format!("Empty NX catalog {label} table must have offset 0"));
            }
            return Ok(());
        }
        let expected = align_up(*cursor, ALIGN_8)?;
        if off != expected {
            return Err(format!("Invalid NX catalog {label} table offset"));
        }
        check_zero_slice(buf, *cursor, expected, label)?;
        let size = (count as u64)
            .checked_mul(elem_size as u64)
            .ok_or_else(|| format!("NX catalog {label} overflow"))?;
        *cursor = expected
            .checked_add(size)
            .ok_or_else(|| format!("NX catalog {label} end overflow"))?;
        if *cursor > total_size {
            return Err(format!("NX catalog {label} out of bounds"));
        }
        Ok(())
    };

    place(
        &mut cursor,
        app_off,
        app_count,
        APPLICATION_SIZE,
        "application",
    )?;
    place(&mut cursor, prog_off, prog_count, PROGRAM_SIZE, "program")?;
    place(&mut cursor, snap_off, snap_count, SNAPSHOT_SIZE, "snapshot")?;
    place(&mut cursor, loc_off, loc_count, LOCALIZED_SIZE, "localized")?;
    place(
        &mut cursor,
        dep_off,
        dep_count,
        DEPENDENCY_SIZE,
        "dependency",
    )?;
    place(&mut cursor, ext_off, ext_count, EXTENSION_SIZE, "extension")?;

    let expected_pool = align_up(cursor, ALIGN_8)?;
    if pool_off != expected_pool {
        return Err("Invalid NX catalog string_pool_offset".to_string());
    }
    check_zero_slice(buf, cursor, expected_pool, "catalog string pool")?;
    cursor = expected_pool
        .checked_add(pool_size)
        .ok_or("catalog string pool overflow")?;
    if cursor > total_size {
        return Err("NX catalog string pool out of bounds".to_string());
    }
    let str_pool = &buf[pool_off as usize..cursor as usize];

    let mut media_refs = vec![0usize; media.len()];
    let mut check_media_ref =
        |idx: u32, allowed: &[u16], shared: bool, label: &str| -> Result<(), String> {
            if idx == ABSENT_U32 {
                return Ok(());
            }
            let i = idx as usize;
            let rec = media
                .get(i)
                .ok_or_else(|| format!("{label} media index {idx} out of bounds"))?;
            if !allowed.contains(&rec.media_type) {
                return Err(format!(
                    "{label} media index {idx} has wrong type {}",
                    rec.media_type
                ));
            }
            if !shared && media_refs[i] > 0 {
                return Err(format!(
                    "Non-icon media record {idx} referenced more than once"
                ));
            }
            media_refs[i] += 1;
            Ok(())
        };

    // Extensions first (for checking required types and reading metadata/resources after tables).
    let mut extensions = Vec::with_capacity(ext_count);
    let mut ext_payload_cursor = cursor;
    let mut prev_ext_key: Option<(u32, u16, u32)> = None;
    for i in 0..ext_count {
        let at = ext_off as usize + i * EXTENSION_SIZE;
        let type_id = u32_at(buf, at)?;
        let flags = u32_at(buf, at + 4)?;
        let owner_kind = u16_at(buf, at + 8)?;
        let reserved = u16_at(buf, at + 10)?;
        let owner_index = u32_at(buf, at + 12)?;
        let data_offset = u64_at(buf, at + 16)?;
        let data_size = u64_at(buf, at + 24)?;
        if reserved != 0 || (flags & !1) != 0 {
            return Err(format!("Invalid NX extension {i} flags/reserved"));
        }
        let key = (type_id, owner_kind, owner_index);
        if let Some(prev) = prev_ext_key
            && prev >= key
        {
            return Err(format!(
                "NX extensions are duplicate or unsorted at index {i}"
            ));
        }
        prev_ext_key = Some(key);

        let expected_off = align_up(ext_payload_cursor, ALIGN_8)?;
        if data_offset != expected_off {
            return Err(format!(
                "NX extension {i} payload offset misaligned or out of order"
            ));
        }
        check_zero_slice(buf, ext_payload_cursor, expected_off, "extension payload")?;
        ext_payload_cursor = data_offset
            .checked_add(data_size)
            .ok_or("extension payload overflow")?;
        if ext_payload_cursor > total_size {
            return Err(format!("NX extension {i} payload out of bounds"));
        }

        // Validate owner bounds.
        match owner_kind {
            0 => {
                if owner_index != ABSENT_U32 {
                    return Err(format!("Global extension {i} must use absent owner_index"));
                }
            }
            1 => {
                if owner_index as usize >= app_count {
                    return Err(format!("Extension {i} application owner out of bounds"));
                }
            }
            2 => {
                if owner_index as usize >= prog_count {
                    return Err(format!("Extension {i} program owner out of bounds"));
                }
            }
            3 => {
                if owner_index as usize >= snap_count {
                    return Err(format!("Extension {i} snapshot owner out of bounds"));
                }
            }
            other => return Err(format!("Invalid NX extension owner_kind {other}")),
        }

        // Reject unknown required extensions.
        let required = (flags & 1) != 0;
        let known = matches!(
            type_id,
            EXT_REQ_FIRMWARE
                | EXT_SUPPORTED_LANGUAGES
                | EXT_REGIONS
                | EXT_METADATA_HISTORY
                | EXT_NATIVE_METADATA
                | EXT_REBUILD_RECIPES
                | EXT_SOURCE_RESOURCES
                | EXT_EXTRA_FILES
        );
        if required && !known {
            return Err(format!("Unknown required NX extension 0x{type_id:08x}"));
        }

        extensions.push(ExtensionRecord {
            type_id,
            flags,
            owner_kind,
            owner_index,
            data_offset,
            data_size,
        });
    }
    if ext_payload_cursor != total_size {
        return Err("NX catalog has trailing bytes after extension payloads".to_string());
    }

    // Parse Dependencies.
    let mut dependencies = Vec::with_capacity(dep_count);
    for i in 0..dep_count {
        let at = dep_off as usize + i * DEPENDENCY_SIZE;
        let kind = buf[at];
        let flags = buf[at + 1];
        let reserved0 = u16_at(buf, at + 2)?;
        let content_id = &buf[at + 4..at + 20];
        let target_identity = sha256_at(buf, at + 20)?;
        let reserved1 = u32_at(buf, at + 52)?;
        if !(1..=3).contains(&kind) || (flags & !1) != 0 || reserved0 != 0 || reserved1 != 0 {
            return Err(format!("Invalid NX dependency {i}"));
        }
        if (flags & 1) == 0 && !all_zero(content_id) {
            return Err(format!(
                "NX dependency {i} has content_id without flag bit 0"
            ));
        }
        if all_zero(&target_identity) {
            return Err(format!(
                "NX dependency {i} has zero target_snapshot_identity"
            ));
        }
        dependencies.push(NxDependencyInfo {
            kind,
            target_identity,
        });
    }

    // Parse Applications (temporary raw ranges kept for validation).
    struct RawApp {
        info: NxApplicationInfo,
        first_loc: u32,
        loc_count: u32,
    }
    let mut raw_apps = Vec::with_capacity(app_count);
    let mut prev_app_key: Option<(u8, u64)> = None;
    let mut prog_cursor = 0u64;
    let mut snap_cursor = 0u64;
    let mut loc_cursor = 0u64;

    for i in 0..app_count {
        let at = app_off as usize + i * APPLICATION_SIZE;
        let app_id = u64_at(buf, at)?;
        let platform = NxPlatform::from_u8(buf[at + 8])?;
        let flags = buf[at + 9];
        let reserved0 = u16_at(buf, at + 10)?;
        let first_program = u32_at(buf, at + 12)?;
        let program_count = u32_at(buf, at + 16)?;
        let first_snapshot = u32_at(buf, at + 20)?;
        let snapshot_count = u32_at(buf, at + 24)?;
        let title_off = u32_at(buf, at + 28)?;
        let title_len = u32_at(buf, at + 32)?;
        let pub_off = u32_at(buf, at + 36)?;
        let pub_len = u32_at(buf, at + 40)?;
        let default_icon = u32_at(buf, at + 44)?;
        let first_loc = u32_at(buf, at + 48)?;
        let app_loc_count = u32_at(buf, at + 52)?;
        let nacp = u32_at(buf, at + 56)?;
        let first_opaque = u32_at(buf, at + 60)?;
        let opaque_count = u32_at(buf, at + 64)?;
        let meta_snap = u32_at(buf, at + 68)?;

        if app_id == 0
            || reserved0 != 0
            || (flags & !(APP_FLAG_HAS_BASE | APP_FLAG_HAS_DLC)) != 0
            || !all_zero(&buf[at + 72..at + 80])
        {
            return Err(format!("Invalid NX application {i} header fields"));
        }
        let app_key = (platform.as_u8(), app_id);
        if let Some(prev) = prev_app_key
            && prev >= app_key
        {
            return Err(format!(
                "NX applications are duplicate or unsorted at index {i}"
            ));
        }
        prev_app_key = Some(app_key);

        if program_count == 0 {
            if first_program != ABSENT_U32 {
                return Err(format!(
                    "NX application {i} with 0 programs must use absent first_program"
                ));
            }
        } else {
            if first_program as u64 != prog_cursor {
                return Err(format!(
                    "NX application {i} program range does not partition table"
                ));
            }
            prog_cursor = prog_cursor
                .checked_add(program_count as u64)
                .ok_or("program cursor overflow")?;
            if prog_cursor > prog_count as u64 {
                return Err(format!("NX application {i} program range out of bounds"));
            }
        }
        if snapshot_count == 0 || first_snapshot as u64 != snap_cursor {
            return Err(format!("NX application {i} snapshot range invalid"));
        }
        snap_cursor = snap_cursor
            .checked_add(snapshot_count as u64)
            .ok_or("snapshot cursor overflow")?;
        if snap_cursor > snap_count as u64 {
            return Err(format!("NX application {i} snapshot range out of bounds"));
        }
        if app_loc_count > 0 {
            if first_loc as u64 != loc_cursor {
                return Err(format!("NX application {i} localized range invalid"));
            }
            loc_cursor = loc_cursor
                .checked_add(app_loc_count as u64)
                .ok_or("localized cursor overflow")?;
            if loc_cursor > loc_count as u64 {
                return Err(format!("NX application {i} localized range out of bounds"));
            }
        } else if first_loc != ABSENT_U32 && first_loc as u64 != loc_cursor {
            return Err(format!("NX application {i} empty localized range invalid"));
        }

        let title = validate_string_ref(str_pool, title_off, title_len, 4096, false, "title")?;
        let publisher = validate_string_ref(str_pool, pub_off, pub_len, 4096, false, "publisher")?;

        check_media_ref(
            default_icon,
            &[MEDIA_TYPE_PNG, MEDIA_TYPE_JPEG],
            true,
            "icon",
        )?;
        check_media_ref(nacp, &[MEDIA_TYPE_NACP], false, "nacp")?;
        if opaque_count > 0 {
            if first_opaque == ABSENT_U32 {
                return Err(format!("NX application {i} missing opaque media range"));
            }
            for oi in 0..opaque_count {
                let idx = first_opaque
                    .checked_add(oi)
                    .ok_or("opaque media index overflow")?;
                check_media_ref(idx, &[MEDIA_TYPE_OPAQUE], false, "opaque")?;
            }
        }

        let has_any_meta = title.is_some()
            || publisher.is_some()
            || default_icon != ABSENT_U32
            || nacp != ABSENT_U32
            || app_loc_count > 0
            || opaque_count > 0;
        let metadata_snapshot = if meta_snap == ABSENT_U32 {
            if has_any_meta {
                return Err(format!(
                    "NX application {i} has display metadata without metadata_snapshot_index"
                ));
            }
            None
        } else {
            if !has_any_meta {
                return Err(format!(
                    "NX application {i} sets metadata_snapshot_index with no metadata"
                ));
            }
            if meta_snap < first_snapshot || meta_snap >= first_snapshot + snapshot_count {
                return Err(format!(
                    "NX application {i} metadata_snapshot_index out of application range"
                ));
            }
            Some(meta_snap)
        };

        raw_apps.push(RawApp {
            info: NxApplicationInfo {
                id: app_id,
                platform,
                flags,
                first_program,
                program_count,
                first_snapshot,
                snapshot_count,
                title,
                publisher,
                metadata_snapshot,
                required_firmware: None,
            },
            first_loc,
            loc_count: app_loc_count,
        });
    }
    if prog_cursor != prog_count as u64 {
        return Err("NX application program ranges do not cover program table".to_string());
    }
    if snap_cursor != snap_count as u64 {
        return Err("NX application snapshot ranges do not cover snapshot table".to_string());
    }
    if loc_cursor != loc_count as u64 {
        return Err("NX application localized ranges do not cover localized table".to_string());
    }

    // Parse Programs.
    let mut programs: Vec<NxProgramInfo> = Vec::with_capacity(prog_count);
    let mut prog_npdms = vec![ABSENT_U32; prog_count];
    for i in 0..prog_count {
        let at = prog_off as usize + i * PROGRAM_SIZE;
        let program_id = u64_at(buf, at)?;
        let app_idx = u32_at(buf, at + 8)?;
        let prog_kind = buf[at + 12];
        let flags = buf[at + 13];
        let reserved0 = u16_at(buf, at + 14)?;
        let mut content_id = [0u8; 16];
        content_id.copy_from_slice(&buf[at + 16..at + 32]);
        let first_snapshot = u32_at(buf, at + 32)?;
        let snapshot_count = u32_at(buf, at + 36)?;
        let npdm = u32_at(buf, at + 40)?;
        let reserved1 = u32_at(buf, at + 44)?;

        if program_id == 0
            || app_idx as usize >= app_count
            || prog_kind > 2
            || (flags & !PROG_FLAG_CONTENT_ID) != 0
            || reserved0 != 0
            || reserved1 != 0
            || !all_zero(&buf[at + 48..at + 64])
        {
            return Err(format!("Invalid NX program {i}"));
        }
        let app = &raw_apps[app_idx as usize].info;
        if (i as u32) < app.first_program
            || (i as u32) >= app.first_program.saturating_add(app.program_count)
        {
            return Err(format!("NX program {i} application_index mismatch"));
        }
        if i > 0 && programs[i - 1].application_index == app_idx && programs[i - 1].id >= program_id
        {
            return Err(format!(
                "NX programs are duplicate or unsorted in application {app_idx}"
            ));
        }
        if (flags & PROG_FLAG_CONTENT_ID) == 0 && !all_zero(&content_id) {
            return Err(format!("NX program {i} has content_id without flag bit 0"));
        }
        if snapshot_count == 0 {
            return Err(format!("NX program {i} has zero snapshots"));
        }
        if first_snapshot < app.first_snapshot
            || first_snapshot
                .checked_add(snapshot_count)
                .is_none_or(|end| end > app.first_snapshot + app.snapshot_count)
        {
            return Err(format!("NX program {i} snapshot range outside application"));
        }
        if npdm != ABSENT_U32 {
            if snapshot_count != 1 {
                return Err(format!(
                    "NX program {i} NPDM with multiple snapshots is ambiguous"
                ));
            }
            check_media_ref(npdm, &[MEDIA_TYPE_NPDM], false, "program npdm")?;
            prog_npdms[i] = npdm;
        }
        programs.push(NxProgramInfo {
            id: program_id,
            application_index: app_idx,
            kind: prog_kind,
            flags,
            content_id,
            first_snapshot,
            snapshot_count,
        });
    }

    // Parse Localized Entries.
    for raw_app in &raw_apps {
        let mut prev_lang: Option<String> = None;
        for offset in 0..raw_app.loc_count {
            let li = (raw_app.first_loc + offset) as usize;
            let at = loc_off as usize + li * LOCALIZED_SIZE;
            let lang_off = u32_at(buf, at)?;
            let lang_len = u32_at(buf, at + 4)?;
            let title_off = u32_at(buf, at + 8)?;
            let title_len = u32_at(buf, at + 12)?;
            let icon = u32_at(buf, at + 16)?;
            let flags = u32_at(buf, at + 20)?;
            if flags != 0 {
                return Err(format!("Invalid NX localized entry {li} flags"));
            }
            let lang =
                validate_string_ref(str_pool, lang_off, lang_len, 63, true, "language")?.unwrap();
            validate_language_tag(&lang)?;
            let title = validate_string_ref(
                str_pool,
                title_off,
                title_len,
                4096,
                false,
                "localized title",
            )?;
            check_media_ref(
                icon,
                &[MEDIA_TYPE_PNG, MEDIA_TYPE_JPEG],
                true,
                "localized icon",
            )?;
            if title.is_none() && icon == ABSENT_U32 {
                return Err(format!(
                    "NX localized entry {li} has neither title nor icon"
                ));
            }
            if let Some(ref p) = prev_lang
                && p >= &lang
            {
                return Err(format!(
                    "NX localized entries are duplicate or unsorted: {lang:?}"
                ));
            }
            prev_lang = Some(lang);
        }
    }

    // Parse Snapshots.
    let mut snapshots = Vec::with_capacity(snap_count);
    let mut dep_cursor = 0u64;
    let mut prog_seen_snaps = vec![0u32; prog_count];

    for (app_idx, raw_app) in raw_apps.iter().enumerate() {
        let app = &raw_app.info;
        let mut saw_base = false;
        let mut saw_dlc = false;
        let mut saw_unassoc_dlc = false;
        let mut prev_exec_key: Option<ExecSnapshotKey> = None;
        let mut prev_dlc_key: Option<(u32, [u8; 16], [u8; 32])> = None;

        for si in app.first_snapshot..app.first_snapshot + app.snapshot_count {
            let at = snap_off as usize + si as usize * SNAPSHOT_SIZE;
            let prog_idx_raw = u32_at(buf, at)?;
            let snap_type = NxSnapshotKind::from_u8(buf[at + 4])?;
            let flags = buf[at + 5];
            let reserved0 = u16_at(buf, at + 6)?;
            let numeric_version = u32_at(buf, at + 8)?;
            let root_dir = u32_at(buf, at + 12)?;
            let logical_size = u64_at(buf, at + 16)?;
            let dv_off = u32_at(buf, at + 24)?;
            let dv_len = u32_at(buf, at + 28)?;
            let mut content_id = [0u8; 16];
            content_id.copy_from_slice(&buf[at + 32..at + 48]);
            let first_dep = u32_at(buf, at + 48)?;
            let dep_cnt = u32_at(buf, at + 52)?;
            let identity = sha256_at(buf, at + 56)?;
            let build_id = sha256_at(buf, at + 88)?;

            if reserved0 != 0 || (flags & !(SNAP_FLAG_BUILD_ID | SNAP_FLAG_ADDON_TITLE_ID)) != 0 {
                return Err(format!("Invalid NX snapshot {si} flags/reserved"));
            }
            let has_build_id = !all_zero(&build_id);
            if ((flags & SNAP_FLAG_BUILD_ID) != 0) != has_build_id {
                return Err(format!(
                    "NX snapshot {si} BUILD_ID_PRESENT flag disagrees with build_id"
                ));
            }
            if root_dir as usize >= dir_count {
                return Err(format!("NX snapshot {si} root directory out of bounds"));
            }
            if snap_type == NxSnapshotKind::Base {
                saw_base = true;
            }
            if snap_type == NxSnapshotKind::Dlc {
                saw_dlc = true;
            }

            let program_index = if prog_idx_raw == ABSENT_U32 {
                if snap_type != NxSnapshotKind::Dlc {
                    return Err(format!("Non-DLC snapshot {si} missing program_index"));
                }
                saw_unassoc_dlc = true;
                let key = (numeric_version, content_id, build_id);
                if let Some(prev) = prev_dlc_key
                    && prev >= key
                {
                    return Err(format!(
                        "NX unassociated DLC snapshots duplicate or unsorted at {si}"
                    ));
                }
                prev_dlc_key = Some(key);
                None
            } else {
                if saw_unassoc_dlc {
                    return Err(format!(
                        "Executable snapshot {si} appears after unassociated DLC"
                    ));
                }
                if prog_idx_raw as usize >= prog_count {
                    return Err(format!("NX snapshot {si} program_index out of bounds"));
                }
                let prog = &programs[prog_idx_raw as usize];
                if prog.application_index as usize != app_idx {
                    return Err(format!(
                        "NX snapshot {si} program belongs to another application"
                    ));
                }
                if si < prog.first_snapshot || si >= prog.first_snapshot + prog.snapshot_count {
                    return Err(format!(
                        "NX snapshot {si} outside its program's snapshot range"
                    ));
                }
                prog_seen_snaps[prog_idx_raw as usize] += 1;
                let key = (
                    prog_idx_raw,
                    snap_type.as_u8(),
                    numeric_version,
                    content_id,
                    build_id,
                );
                if let Some(prev) = prev_exec_key
                    && prev >= key
                {
                    return Err(format!(
                        "NX program snapshots duplicate or unsorted at {si}"
                    ));
                }
                prev_exec_key = Some(key);
                Some(prog_idx_raw)
            };

            if (flags & SNAP_FLAG_ADDON_TITLE_ID) != 0 {
                if snap_type != NxSnapshotKind::Dlc || program_index.is_some() {
                    return Err(format!(
                        "ADDON_TITLE_ID flag only allowed on unassociated DLC snapshot {si}"
                    ));
                }
                if all_zero(&content_id[0..8]) || !all_zero(&content_id[8..16]) {
                    return Err(format!("Invalid ADDON_TITLE_ID encoding on snapshot {si}"));
                }
            }

            if dep_cnt > 0 {
                if first_dep as u64 != dep_cursor {
                    return Err(format!(
                        "NX snapshot {si} dependency range does not partition table"
                    ));
                }
                dep_cursor = dep_cursor
                    .checked_add(dep_cnt as u64)
                    .ok_or("dependency cursor overflow")?;
                if dep_cursor > dep_count as u64 {
                    return Err(format!("NX snapshot {si} dependency range out of bounds"));
                }
            } else if first_dep as u64 != dep_cursor {
                return Err(format!("NX snapshot {si} empty dependency range invalid"));
            }

            let display_version =
                validate_string_ref(str_pool, dv_off, dv_len, 256, false, "display_version")?;

            // Check metadata_snapshot is non-DLC.
            if app.metadata_snapshot == Some(si) && snap_type == NxSnapshotKind::Dlc {
                return Err(format!(
                    "NX application {app_idx} metadata_snapshot_index points to DLC snapshot {si}"
                ));
            }

            snapshots.push(NxSnapshotInfo {
                application_index: app_idx as u32,
                program_index,
                kind: snap_type,
                flags,
                numeric_version,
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

        if ((app.flags & APP_FLAG_HAS_BASE) != 0) != saw_base {
            return Err(format!("NX application {app_idx} HAS_BASE flag mismatch"));
        }
        if ((app.flags & APP_FLAG_HAS_DLC) != 0) != saw_dlc {
            return Err(format!("NX application {app_idx} HAS_DLC flag mismatch"));
        }
    }

    if dep_cursor != dep_count as u64 {
        return Err("NX snapshot dependency ranges do not cover dependency table".to_string());
    }
    for (pi, prog) in programs.iter().enumerate() {
        if prog_seen_snaps[pi] != prog.snapshot_count {
            return Err(format!("NX program {pi} snapshot_count mismatch"));
        }
    }

    // Parse known Extensions (validate payloads and wire up metadata/resources).
    let mut applications: Vec<NxApplicationInfo> = raw_apps.into_iter().map(|r| r.info).collect();
    let mut source_resources = Vec::new();
    let mut extra_files_root = None;
    let mut total_src_res = 0usize;

    for ext in &extensions {
        let s = ext.data_offset as usize;
        let e = s + ext.data_size as usize;
        let payload = &buf[s..e];
        match ext.type_id {
            EXT_REQ_FIRMWARE => {
                if ext.owner_kind != 1 || payload.len() != 4 {
                    return Err("Invalid required-firmware extension".to_string());
                }
                let app = &mut applications[ext.owner_index as usize];
                if app.metadata_snapshot.is_none() {
                    return Err(
                        "required-firmware extension requires metadata_snapshot_index".to_string(),
                    );
                }
                app.required_firmware = Some(u32_at(payload, 0)?);
            }
            EXT_SUPPORTED_LANGUAGES => {
                if ext.owner_kind != 1 || payload.len() < 3 {
                    return Err("Invalid supported-languages extension".to_string());
                }
                if applications[ext.owner_index as usize]
                    .metadata_snapshot
                    .is_none()
                {
                    return Err(
                        "supported-languages extension requires metadata_snapshot_index"
                            .to_string(),
                    );
                }
                let count = u16_at(payload, 0)? as usize;
                if count == 0 || count > 64 {
                    return Err("Invalid supported-languages count".to_string());
                }
                let mut pos = 2usize;
                let mut prev: Option<&str> = None;
                for _ in 0..count {
                    let len = *payload.get(pos).ok_or("Truncated supported-languages")? as usize;
                    pos += 1;
                    let end = pos + len;
                    let lang_bytes = payload
                        .get(pos..end)
                        .ok_or("Truncated supported-languages entry")?;
                    let lang = std::str::from_utf8(lang_bytes)
                        .map_err(|_| "Invalid UTF-8 in supported-languages".to_string())?;
                    validate_language_tag(lang)?;
                    if let Some(p) = prev
                        && p >= lang
                    {
                        return Err("supported-languages entries duplicate or unsorted".to_string());
                    }
                    prev = Some(lang);
                    pos = end;
                }
                if pos != payload.len() {
                    return Err("Trailing bytes in supported-languages extension".to_string());
                }
            }
            EXT_REGIONS => {
                if ext.owner_kind != 1 || payload.len() < 4 {
                    return Err("Invalid regions extension".to_string());
                }
                if applications[ext.owner_index as usize]
                    .metadata_snapshot
                    .is_none()
                {
                    return Err("regions extension requires metadata_snapshot_index".to_string());
                }
                let count = u16_at(payload, 0)? as usize;
                if count == 0 || count > 249 || 2 + count * 2 != payload.len() {
                    return Err("Invalid regions extension count/size".to_string());
                }
                let mut prev: Option<&[u8]> = None;
                for i in 0..count {
                    let code = &payload[2 + i * 2..4 + i * 2];
                    if !code.iter().all(|b| b.is_ascii_uppercase()) {
                        return Err("Invalid region code".to_string());
                    }
                    if let Some(p) = prev
                        && p >= code
                    {
                        return Err("regions entries duplicate or unsorted".to_string());
                    }
                    prev = Some(code);
                }
            }
            EXT_METADATA_HISTORY => {
                if ext.owner_kind != 1 || (ext.flags & 1) == 0 || payload.len() < 24 {
                    return Err("Invalid Snapshot Metadata History extension".to_string());
                }
                if &payload[0..4] != b"NXSM"
                    || u16_at(payload, 4)? != 1
                    || u16_at(payload, 6)? != 24
                    || u32_at(payload, 20)? != 0
                {
                    return Err("Invalid NXSM header".to_string());
                }
                let rec_cnt = u32_at(payload, 8)? as usize;
                let loc_cnt = u32_at(payload, 12)? as usize;
                let opq_cnt = u32_at(payload, 16)? as usize;
                let expected = 24usize
                    .checked_add(rec_cnt.checked_mul(48).ok_or("NXSM overflow")?)
                    .and_then(|v| {
                        v.checked_add(loc_cnt.checked_mul(24).ok_or("NXSM overflow").ok()?)
                    })
                    .and_then(|v| {
                        v.checked_add(opq_cnt.checked_mul(4).ok_or("NXSM overflow").ok()?)
                    })
                    .ok_or("NXSM size overflow")?;
                if rec_cnt == 0
                    || rec_cnt > MAX_SNAPSHOTS
                    || loc_cnt > MAX_LOCALIZED
                    || expected != payload.len()
                {
                    return Err("Invalid NXSM payload size/counts".to_string());
                }
                let app = &applications[ext.owner_index as usize];
                let locs_base = 24 + rec_cnt * 48;
                let opq_base = locs_base + loc_cnt * 24;
                let mut prev_si: Option<u32> = None;
                let mut lcur = 0usize;
                let mut ocur = 0usize;
                for ri in 0..rec_cnt {
                    let at = 24 + ri * 48;
                    let si = u32_at(payload, at)?;
                    let t_off = u32_at(payload, at + 4)?;
                    let t_len = u32_at(payload, at + 8)?;
                    let p_off = u32_at(payload, at + 12)?;
                    let p_len = u32_at(payload, at + 16)?;
                    let icon = u32_at(payload, at + 20)?;
                    let nacp = u32_at(payload, at + 24)?;
                    let first_l = u32_at(payload, at + 28)?;
                    let cnt_l = u32_at(payload, at + 32)? as usize;
                    let first_o = u32_at(payload, at + 36)?;
                    let cnt_o = u32_at(payload, at + 40)? as usize;
                    let res = u32_at(payload, at + 44)?;
                    if res != 0 {
                        return Err("Non-zero reserved field in NXSM row".to_string());
                    }
                    if si < app.first_snapshot
                        || si >= app.first_snapshot + app.snapshot_count
                        || app.metadata_snapshot == Some(si)
                    {
                        return Err("Invalid snapshot_index in NXSM row".to_string());
                    }
                    if let Some(p) = prev_si
                        && p >= si
                    {
                        return Err("NXSM rows duplicate or unsorted".to_string());
                    }
                    prev_si = Some(si);
                    let t =
                        validate_string_ref(str_pool, t_off, t_len, 4096, false, "history title")?;
                    let p = validate_string_ref(
                        str_pool,
                        p_off,
                        p_len,
                        4096,
                        false,
                        "history publisher",
                    )?;
                    check_media_ref(
                        icon,
                        &[MEDIA_TYPE_PNG, MEDIA_TYPE_JPEG],
                        true,
                        "history icon",
                    )?;
                    check_media_ref(nacp, &[MEDIA_TYPE_NACP], false, "history nacp")?;
                    if first_l as usize != lcur {
                        return Err("NXSM localized range mismatch".to_string());
                    }
                    if first_o as usize != ocur {
                        return Err("NXSM opaque range mismatch".to_string());
                    }
                    if lcur.checked_add(cnt_l).is_none_or(|v| v > loc_cnt)
                        || ocur.checked_add(cnt_o).is_none_or(|v| v > opq_cnt)
                    {
                        return Err("NXSM range out of bounds".to_string());
                    }
                    let mut prev_lang: Option<String> = None;
                    for li in lcur..lcur + cnt_l {
                        let lat = locs_base + li * 24;
                        let lang = validate_string_ref(
                            str_pool,
                            u32_at(payload, lat)?,
                            u32_at(payload, lat + 4)?,
                            63,
                            true,
                            "history language",
                        )?
                        .unwrap();
                        validate_language_tag(&lang)?;
                        let lt = validate_string_ref(
                            str_pool,
                            u32_at(payload, lat + 8)?,
                            u32_at(payload, lat + 12)?,
                            4096,
                            false,
                            "history localized title",
                        )?;
                        let lic = u32_at(payload, lat + 16)?;
                        if u32_at(payload, lat + 20)? != 0 {
                            return Err("Invalid NXSM localized flags".to_string());
                        }
                        check_media_ref(
                            lic,
                            &[MEDIA_TYPE_PNG, MEDIA_TYPE_JPEG],
                            true,
                            "history localized icon",
                        )?;
                        if lt.is_none() && lic == ABSENT_U32 {
                            return Err("Empty NXSM localized entry".to_string());
                        }
                        if let Some(ref pl) = prev_lang
                            && pl >= &lang
                        {
                            return Err("NXSM localized entries duplicate or unsorted".to_string());
                        }
                        prev_lang = Some(lang);
                    }
                    for oi in ocur..ocur + cnt_o {
                        let mid = u32_at(payload, opq_base + oi * 4)?;
                        check_media_ref(mid, &[MEDIA_TYPE_OPAQUE], false, "history opaque")?;
                    }
                    lcur += cnt_l;
                    ocur += cnt_o;
                    if t.is_none()
                        && p.is_none()
                        && icon == ABSENT_U32
                        && nacp == ABSENT_U32
                        && cnt_l == 0
                        && cnt_o == 0
                    {
                        return Err("Empty NXSM row".to_string());
                    }
                }
                if lcur != loc_cnt || ocur != opq_cnt {
                    return Err("NXSM ranges do not cover entire payload".to_string());
                }
            }
            EXT_NATIVE_METADATA => {
                if ext.owner_kind != 1 || (ext.flags & 1) == 0 || payload.len() < 16 {
                    return Err("Invalid Snapshot Native Metadata extension".to_string());
                }
                if &payload[0..4] != b"NXNM"
                    || u16_at(payload, 4)? != 1
                    || u16_at(payload, 6)? != 16
                    || u32_at(payload, 12)? != 0
                {
                    return Err("Invalid NXNM header".to_string());
                }
                let app = &applications[ext.owner_index as usize];
                let cnt = u32_at(payload, 8)? as usize;
                if cnt == 0 || cnt > app.snapshot_count as usize || 16 + cnt * 16 != payload.len() {
                    return Err("Invalid NXNM count/size".to_string());
                }
                let mut prev_si: Option<u32> = None;
                for ri in 0..cnt {
                    let at = 16 + ri * 16;
                    let si = u32_at(payload, at)?;
                    let npdm = u32_at(payload, at + 4)?;
                    let fw = u32_at(payload, at + 8)?;
                    let flags = u32_at(payload, at + 12)?;
                    if (flags & !1) != 0 {
                        return Err("Invalid NXNM row flags".to_string());
                    }
                    let fw_present = (flags & 1) != 0;
                    if !fw_present && fw != 0 {
                        return Err("NXNM row has firmware value without present flag".to_string());
                    }
                    if npdm == ABSENT_U32 && !fw_present {
                        return Err("Empty NXNM row".to_string());
                    }
                    if si < app.first_snapshot || si >= app.first_snapshot + app.snapshot_count {
                        return Err("NXNM snapshot_index out of application range".to_string());
                    }
                    if let Some(p) = prev_si
                        && p >= si
                    {
                        return Err("NXNM rows duplicate or unsorted".to_string());
                    }
                    prev_si = Some(si);
                    if npdm != ABSENT_U32 {
                        let pi = snapshots[si as usize]
                            .program_index
                            .ok_or("NXNM NPDM requires executable program association")?;
                        if prog_npdms[pi as usize] != ABSENT_U32 {
                            return Err("NXNM NPDM conflicts with program NPDM".to_string());
                        }
                        check_media_ref(npdm, &[MEDIA_TYPE_NPDM], false, "snapshot npdm")?;
                    }
                    if fw_present {
                        snapshots[si as usize].required_firmware = Some(fw);
                    }
                }
            }
            EXT_REBUILD_RECIPES => {
                if ext.owner_kind != 1 || (ext.flags & 1) != 0 {
                    return Err("Invalid Rebuild Recipes extension".to_string());
                }
                // Optional extension: range already validated; recipes aren't needed for extraction.
            }
            EXT_SOURCE_RESOURCES => {
                if header.minor < 3 {
                    return Err("Source Resources extension is only valid in NX 0.3".to_string());
                }
                if ext.owner_kind != 1 || (ext.flags & 1) == 0 || payload.len() < 16 {
                    return Err("Invalid Source Resources extension".to_string());
                }
                if &payload[0..4] != b"NXSR"
                    || u16_at(payload, 4)? != 1
                    || u16_at(payload, 6)? != 16
                    || u32_at(payload, 12)? != 0
                {
                    return Err("Invalid NXSR header".to_string());
                }
                let cnt = u32_at(payload, 8)? as usize;
                if cnt == 0 || cnt > MAX_SOURCE_RESOURCES || 16 + cnt * 8 != payload.len() {
                    return Err("Invalid NXSR count/size".to_string());
                }
                total_src_res = total_src_res.saturating_add(cnt);
                if total_src_res > MAX_SOURCE_RESOURCES {
                    return Err("Total NX Source Resources exceed 4096".to_string());
                }
                let mut prev_key: Option<(u32, u32)> = None;
                for ri in 0..cnt {
                    let at = 16 + ri * 8;
                    let kind = u32_at(payload, at)?;
                    let root_dir = u32_at(payload, at + 4)?;
                    if kind > 1 {
                        return Err(format!("Unsupported NX Source Resource kind {kind}"));
                    }
                    if root_dir as usize >= dir_count {
                        return Err("NX Source Resource root directory out of bounds".to_string());
                    }
                    let key = (kind, root_dir);
                    if let Some(p) = prev_key
                        && p >= key
                    {
                        return Err("NX Source Resources duplicate or unsorted".to_string());
                    }
                    prev_key = Some(key);
                    source_resources.push(NxSourceResourceInfo {
                        application_index: ext.owner_index,
                        kind,
                        root_directory: root_dir,
                    });
                }
            }
            EXT_EXTRA_FILES => {
                if ext.owner_kind != 0 || (ext.flags & 1) != 0 || payload.len() != 16 {
                    return Err("Invalid Optional Extra Files extension".to_string());
                }
                if &payload[0..4] != b"NXEX"
                    || u16_at(payload, 4)? != 1
                    || u16_at(payload, 6)? != 16
                    || u32_at(payload, 12)? != 0
                {
                    return Err("Invalid NXEX payload".to_string());
                }
                let root_dir = u32_at(payload, 8)?;
                if root_dir as usize >= dir_count {
                    return Err("NXEX root directory out of bounds".to_string());
                }
                extra_files_root = Some(root_dir);
            }
            _ => {
                // Unknown optional extensions are skipped after range validation.
            }
        }
    }

    if header.minor == 3 && source_resources.is_empty() {
        return Err("NX 0.3 archive must contain at least one Source Resource".to_string());
    }
    if header.minor == 2 && !source_resources.is_empty() {
        return Err("NX 0.2 archive must not contain Source Resources".to_string());
    }

    // Spec §5: every Media record must be referenced at least once.
    for (mi, &count) in media_refs.iter().enumerate() {
        if count == 0 {
            return Err(format!("Unreferenced NX media record {mi}"));
        }
    }

    let _ = (entries, path_pool);

    Ok(ParsedCatalog {
        applications,
        programs,
        snapshots,
        dependencies,
        source_resources,
        extra_files_root,
    })
}

fn validate_trees_and_identities(
    parsed: &mut ParsedCatalog,
    directories: &[DirectoryRecord],
    files: &[FileRecord],
    entries: &[EntryRecord],
    path_pool: &[u8],
) -> Result<(), String> {
    let mut seen_identities = HashSet::<[u8; 32]>::new();
    let mut snapshot_dirs = HashSet::<u32>::new();
    let mut snapshot_files = HashSet::<u32>::new();

    for (si, snap) in parsed.snapshots.iter_mut().enumerate() {
        let app = &parsed.applications[snap.application_index as usize];
        let prog_id = snap
            .program_index
            .map(|pi| parsed.programs[pi as usize].id)
            .unwrap_or(NO_PROGRAM_ID);

        let mut visited_dirs = HashSet::<u32>::new();
        let mut visited_files = HashSet::<u32>::new();
        let mut nodes: Vec<(u8, String, u64, [u8; 32])> = Vec::new();
        let mut logical_sum = 0u64;
        let mut has_exefs = false;
        let mut has_romfs = false;
        let mut has_root_nca = false;
        let mut file_count = 0usize;

        // Iterative DFS to collect all nodes with cycle/duplicate detection and depth limit.
        let mut stack: Vec<(u32, String, usize)> = vec![(snap.root_directory, String::new(), 0)];
        visited_dirs.insert(snap.root_directory);
        nodes.push((1, String::new(), 0, [0; 32]));

        while let Some((dir_idx, rel_path, depth)) = stack.pop() {
            if depth > MAX_DIR_DEPTH {
                return Err(format!(
                    "NX snapshot {si} exceeds maximum directory depth {MAX_DIR_DEPTH}"
                ));
            }
            snapshot_dirs.insert(dir_idx);
            let dir = &directories[dir_idx as usize];
            for ei in dir.first_entry..dir.first_entry + dir.entry_count {
                let entry = &entries[ei as usize];
                let name = std::str::from_utf8(
                    &path_pool[entry.name_offset as usize
                        ..(entry.name_offset + entry.name_length as u64) as usize],
                )
                .map_err(|_| "Invalid UTF-8 path component".to_string())?;
                if depth == 0 {
                    if entry.kind == 1 {
                        if name == "exefs" {
                            has_exefs = true;
                        } else if name == "romfs" {
                            has_romfs = true;
                        }
                    } else if name.to_ascii_lowercase().ends_with(".nca") {
                        has_root_nca = true;
                    }
                }
                let child_path = if rel_path.is_empty() {
                    name.to_string()
                } else {
                    format!("{rel_path}/{name}")
                };
                if entry.kind == 1 {
                    if !visited_dirs.insert(entry.target_index) {
                        return Err(format!(
                            "NX snapshot {si} contains a cyclic or repeated directory ({child_path})"
                        ));
                    }
                    nodes.push((1, child_path.clone(), 0, [0; 32]));
                    stack.push((entry.target_index, child_path, depth + 1));
                } else {
                    if !visited_files.insert(entry.target_index) {
                        return Err(format!(
                            "NX snapshot {si} contains a repeated file record ({child_path})"
                        ));
                    }
                    snapshot_files.insert(entry.target_index);
                    let f = &files[entry.target_index as usize];
                    logical_sum = logical_sum
                        .checked_add(f.logical_size)
                        .ok_or("snapshot logical size overflow")?;
                    file_count += 1;
                    nodes.push((2, child_path, f.logical_size, f.content_sha256));
                }
            }
        }

        if logical_sum != snap.logical_size {
            return Err(format!(
                "NX snapshot {si} logical_content_size mismatch (declared {}, computed {logical_sum})",
                snap.logical_size
            ));
        }

        // Canonical snapshot identity v3 (spec §12).
        nodes.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
        let mut hasher = Sha256::new();
        hasher.update(b"NX-SNAPSHOT-ID\0");
        hasher.update(3u16.to_le_bytes());
        hasher.update([app.platform.as_u8()]);
        hasher.update(app.id.to_le_bytes());
        hasher.update(prog_id.to_le_bytes());
        hasher.update([snap.kind.as_u8()]);
        hasher.update(snap.numeric_version.to_le_bytes());
        hasher.update(snap.content_id);
        hasher.update((nodes.len() as u32).to_le_bytes());
        for (kind, path, size, sha) in &nodes {
            hasher.update([*kind]);
            hasher.update((path.len() as u32).to_le_bytes());
            hasher.update(path.as_bytes());
            if *kind == 2 {
                hasher.update(size.to_le_bytes());
                hasher.update(sha);
            }
        }
        let computed_id: [u8; 32] = hasher.finalize().into();
        if computed_id != snap.identity {
            return Err(format!("NX snapshot {si} canonical identity mismatch"));
        }
        if !seen_identities.insert(snap.identity) {
            return Err(format!("Duplicate NX snapshot identity at snapshot {si}"));
        }

        let is_dlc_tree =
            snap.kind == NxSnapshotKind::Dlc && (snap.flags & SNAP_FLAG_ADDON_TITLE_ID) != 0;

        // Tentatively treat snapshots with root .nca files (other than addon-title-id DLC trees)
        // as native DNCA; mount_with_header confirms whether a readable Meta (CNMT) DNCA exists.
        snap.is_tree = is_dlc_tree || !has_root_nca;
        snap.has_exefs = has_exefs;
        snap.has_romfs = has_romfs;
        snap.file_count = file_count;
    }

    // Validate Source Resource roots (independent flat dirs, disjoint from snapshots & each other).
    let mut res_dirs = HashSet::<u32>::new();
    let mut res_files = HashSet::<u32>::new();
    for (ri, res) in parsed.source_resources.iter().enumerate() {
        if snapshot_dirs.contains(&res.root_directory) || !res_dirs.insert(res.root_directory) {
            return Err(format!(
                "NX Source Resource {ri} root directory overlaps another tree"
            ));
        }
        let dir = &directories[res.root_directory as usize];
        if dir.entry_count == 0 {
            return Err(format!("NX Source Resource {ri} root directory is empty"));
        }
        for ei in dir.first_entry..dir.first_entry + dir.entry_count {
            let entry = &entries[ei as usize];
            if entry.kind != 2 {
                return Err(format!(
                    "NX Source Resource {ri} must be a flat set of files"
                ));
            }
            if snapshot_files.contains(&entry.target_index) || !res_files.insert(entry.target_index)
            {
                return Err(format!(
                    "NX Source Resource {ri} file overlaps another tree"
                ));
            }
        }
        if res.kind == 1 {
            if dir.entry_count != 1 {
                return Err(
                    "NX system-update HFS0 Source Resource must contain exactly one file"
                        .to_string(),
                );
            }
            let entry = &entries[dir.first_entry as usize];
            let name = std::str::from_utf8(
                &path_pool[entry.name_offset as usize
                    ..(entry.name_offset + entry.name_length as u64) as usize],
            )
            .unwrap_or("");
            if name != "partition.hfs0" {
                return Err(format!(
                    "NX system-update HFS0 Source Resource file must be 'partition.hfs0', got {name:?}"
                ));
            }
        }
    }

    // Validate Optional Extra Files tree (0x00010009) if present.
    if let Some(extra_root) = parsed.extra_files_root {
        if snapshot_dirs.contains(&extra_root) || res_dirs.contains(&extra_root) {
            return Err("NX optional extra files root overlaps another tree".to_string());
        }
        let root_dir = &directories[extra_root as usize];
        if root_dir.entry_count == 0 {
            return Err("NX optional extra files tree must not be empty".to_string());
        }
        let mut extra_dirs = HashSet::<u32>::new();
        let mut extra_files = HashSet::<u32>::new();
        extra_dirs.insert(extra_root);
        let mut stack = vec![(extra_root, 0usize)];
        while let Some((di, depth)) = stack.pop() {
            if depth > MAX_DIR_DEPTH {
                return Err("NX optional extra files tree exceeds max depth".to_string());
            }
            let dir = &directories[di as usize];
            for ei in dir.first_entry..dir.first_entry + dir.entry_count {
                let entry = &entries[ei as usize];
                if entry.kind == 1 {
                    if snapshot_dirs.contains(&entry.target_index)
                        || res_dirs.contains(&entry.target_index)
                        || !extra_dirs.insert(entry.target_index)
                    {
                        return Err(
                            "NX optional extra files directory overlaps or repeats".to_string()
                        );
                    }
                    stack.push((entry.target_index, depth + 1));
                } else if snapshot_files.contains(&entry.target_index)
                    || res_files.contains(&entry.target_index)
                    || !extra_files.insert(entry.target_index)
                {
                    return Err("NX optional extra files file overlaps or repeats".to_string());
                }
            }
        }
    }

    Ok(())
}

/// Extract a single `.nx` archive into `out_dir`.
///
/// `out_dir` must not exist or must be an empty directory.
/// On error or cancellation, any partially created files are cleaned up.
pub fn extract_nx<L, P>(
    archive_path: &Path,
    out_dir: &Path,
    verify_hashes: bool,
    cancelled: &AtomicBool,
    log: &mut L,
    progress: &mut P,
) -> Result<(), String>
where
    L: FnMut(String),
    P: FnMut(ProgressEvent),
{
    if cancelled.load(Ordering::SeqCst) {
        return Err("Extraction cancelled.".to_string());
    }

    let out_existed = prepare_empty_output_dir(out_dir)?;

    let result = extract_nx_into_prepared_dir(
        archive_path,
        out_dir,
        verify_hashes,
        cancelled,
        log,
        progress,
    )
    .map(|(completed_files, total_bytes)| {
        progress(ProgressEvent::determinate(
            "Complete",
            completed_files,
            completed_files,
            String::new(),
            0,
        ));
        log(format!(
            "Done. Extracted {completed_files} files ({}) to {}.",
            format_size(total_bytes),
            out_dir.display()
        ));
    });

    if result.is_err() {
        cleanup_output_dir(out_dir, out_existed);
    }

    result
}

/// Extract one or more `.nx` archives into `out_dir`.
///
/// - If a single `.nx` is provided, extracts directly into `out_dir`.
/// - If multiple `.nx` files are provided, extracts each into `out_dir/<stem>/`.
pub fn extract_nx_archives<L, P>(
    archives: &[PathBuf],
    out_dir: &Path,
    verify_hashes: bool,
    cancelled: &AtomicBool,
    log: &mut L,
    progress: &mut P,
) -> Result<(), String>
where
    L: FnMut(String),
    P: FnMut(ProgressEvent),
{
    if archives.is_empty() {
        return Err("Choose at least one NX archive.".to_string());
    }
    if cancelled.load(Ordering::SeqCst) {
        return Err("Extraction cancelled.".to_string());
    }
    for archive in archives {
        if !archive.is_file() {
            return Err(format!("File not found: {}", archive.display()));
        }
    }

    if archives.len() == 1 {
        return extract_nx(
            &archives[0],
            out_dir,
            verify_hashes,
            cancelled,
            log,
            progress,
        );
    }

    let out_existed = prepare_empty_output_dir(out_dir)?;
    let mut used_stems = HashSet::new();

    let result = (|| -> Result<(), String> {
        let mut grand_files = 0usize;
        let mut grand_bytes = 0u64;
        for (i, archive_path) in archives.iter().enumerate() {
            if cancelled.load(Ordering::SeqCst) {
                return Err("Extraction cancelled.".to_string());
            }
            let base_stem = archive_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("archive");
            let mut folder_name = base_stem.to_string();
            let mut suffix = 2usize;
            while !used_stems.insert(folder_name.clone()) {
                folder_name = format!("{base_stem}_{suffix}");
                suffix += 1;
            }
            let target_dir = out_dir.join(&folder_name);
            fs::create_dir_all(&target_dir)
                .map_err(|e| format!("Failed to create {}: {e}", target_dir.display()))?;
            log(format!(
                "[{}/{}] Extracting {}",
                i + 1,
                archives.len(),
                archive_path.display()
            ));
            let (files, bytes) = extract_nx_into_prepared_dir(
                archive_path,
                &target_dir,
                verify_hashes,
                cancelled,
                log,
                progress,
            )?;
            grand_files += files;
            grand_bytes = grand_bytes.saturating_add(bytes);
        }
        progress(ProgressEvent::determinate(
            "Complete",
            grand_files,
            grand_files,
            String::new(),
            0,
        ));
        log(format!(
            "Done. Extracted {grand_files} files ({}) from {} NX archives to {}.",
            format_size(grand_bytes),
            archives.len(),
            out_dir.display()
        ));
        Ok(())
    })();

    if result.is_err() {
        cleanup_output_dir(out_dir, out_existed);
    }

    result
}

fn extract_nx_into_prepared_dir<L, P>(
    archive_path: &Path,
    out_dir: &Path,
    verify_hashes: bool,
    cancelled: &AtomicBool,
    log: &mut L,
    progress: &mut P,
) -> Result<(usize, u64), String>
where
    L: FnMut(String),
    P: FnMut(ProgressEvent),
{
    let archive_name = archive_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| archive_path.display().to_string());

    progress(ProgressEvent::indeterminate("Reading metadata…"));

    let archive = NxArchive::open(archive_path)?;

    let (ver_major, ver_minor) = archive.version();
    let mut total_snap_files = 0usize;
    let mut total_snap_bytes = 0u64;
    for snap in archive.snapshots() {
        total_snap_files += snap.file_count;
        total_snap_bytes = total_snap_bytes.saturating_add(snap.logical_size);
    }

    log(format!(
        "[NX] {archive_name} ({}, v{ver_major}.{ver_minor}, gen {})",
        format_size(archive.file_size()),
        archive.generation(),
    ));
    log(format!(
        "[NX] Manifest & index verified · {} {}, {} blocks, {} files ({})",
        archive.snapshots().len(),
        if archive.snapshots().len() == 1 {
            "snapshot"
        } else {
            "snapshots"
        },
        archive.block_count(),
        total_snap_files,
        format_size(total_snap_bytes),
    ));

    let dests = archive.snapshot_destinations(out_dir);
    let snap_count = archive.snapshots().len();
    for (idx, (snap, dest)) in archive.snapshots().iter().zip(dests.iter()).enumerate() {
        let app = &archive.applications()[snap.application_index as usize];
        let (s_files, s_bytes) = (snap.file_count, snap.logical_size);
        let tid = if snap.kind == NxSnapshotKind::Dlc {
            snap.addon_title_id().unwrap_or(app.id)
        } else {
            snap.program_index
                .and_then(|pi| archive.programs().get(pi as usize))
                .map(|p| p.id)
                .unwrap_or(app.id)
        };
        let mut meta_parts = Vec::new();
        if snap.kind != NxSnapshotKind::Dlc
            && let Some(ref title) = app.title
        {
            meta_parts.push(title.clone());
        }
        if let Some(ref dv) = snap.display_version {
            if dv.starts_with('v') || dv.starts_with('V') {
                meta_parts.push(dv.clone());
            } else {
                meta_parts.push(format!("v{dv}"));
            }
        }
        if snap.kind != NxSnapshotKind::Dlc
            && let Some(ref pub_name) = app.publisher
        {
            meta_parts.push(pub_name.clone());
        }
        let meta_suffix = if meta_parts.is_empty() {
            String::new()
        } else {
            format!(" · {}", meta_parts.join(" · "))
        };
        if snap.is_tree {
            log(format!(
                "  [Snapshot {}/{snap_count}] {} {:016X} v{}{meta_suffix} — {s_files} files ({}) -> {}",
                idx + 1,
                snap.kind.label(),
                tid,
                snap.numeric_version,
                format_size(s_bytes),
                dest.display()
            ));
        } else {
            log(format!(
                "  [Snapshot {}/{snap_count}] {} {:016X} v{}{meta_suffix} [native] — {s_files} files ({})",
                idx + 1,
                snap.kind.label(),
                tid,
                snap.numeric_version,
                format_size(s_bytes),
            ));
        }
    }

    let mut completed_files = 0usize;
    let mut completed_bytes = 0u64;
    let mut used_dests = BTreeSet::new();

    // Compute unified byte denominator across all native DNCA partitions and tree snapshots.
    let extractable: Vec<usize> = archive
        .snapshots()
        .iter()
        .enumerate()
        .filter(|(_, snap)| snap.is_tree)
        .map(|(si, _)| si)
        .collect();
    let tree_total_bytes: u64 = extractable
        .iter()
        .map(|&si| archive.snapshots()[si].logical_size)
        .sum();
    let native_apps: Vec<usize> = archive
        .applications()
        .iter()
        .enumerate()
        .filter(|(_, app)| {
            (app.first_snapshot..app.first_snapshot + app.snapshot_count)
                .any(|si| !archive.snapshots()[si as usize].is_tree)
        })
        .map(|(ai, _)| ai)
        .collect();
    let mut native_total_bytes = 0u64;
    for &ai in &native_apps {
        native_total_bytes =
            native_total_bytes.saturating_add(archive.measure_native_dnca_app(ai as u32)?);
    }
    let mut archive_progress = ArchiveProgress {
        completed_bytes: 0,
        total_bytes: native_total_bytes.saturating_add(tree_total_bytes),
        last_progress: Instant::now(),
    };

    // 1. Extract native decrypted NCA (DNCA) applications.
    let multi_app = archive.applications().len() > 1;
    let mut app_id_counts = HashMap::<u64, usize>::new();
    for app in archive.applications() {
        *app_id_counts.entry(app.id).or_default() += 1;
    }
    for ai in native_apps {
        let app = &archive.applications()[ai];
        let app_root = if !multi_app {
            out_dir.to_path_buf()
        } else if app_id_counts.get(&app.id).copied().unwrap_or(0) > 1 {
            out_dir.join(format!("{:016X}_p{}", app.id, app.platform.as_u8()))
        } else {
            out_dir.join(format!("{:016X}", app.id))
        };
        let (f, b) = archive.extract_native_dnca_app(
            ai as u32,
            &app_root,
            &mut used_dests,
            cancelled,
            &mut archive_progress,
            log,
            progress,
        )?;
        completed_files += f;
        completed_bytes = completed_bytes.saturating_add(b);
    }

    // 2. Extract tree snapshots (exefs/ + romfs/ + DLC + generic file trees).
    if extractable.is_empty() {
        return Ok((completed_files, completed_bytes));
    }

    let mut src = File::open(archive_path)
        .map_err(|e| format!("Failed to open {}: {e}", archive_path.display()))?;
    let mut state = ExtractState {
        src: &mut src,
        verify_hashes,
        cancelled,
        raw_buf: Vec::new(),
        decoded_buf: Vec::new(),
        dctx: zstd::zstd_safe::DCtx::create(),
        completed_files,
        completed_bytes: archive_progress.completed_bytes,
        total_bytes: archive_progress.total_bytes.max(
            archive_progress
                .completed_bytes
                .saturating_add(tree_total_bytes),
        ),
        last_progress: archive_progress.last_progress,
        log,
        progress,
    };

    for si in extractable {
        if state.cancelled.load(Ordering::SeqCst) {
            return Err("Extraction cancelled.".to_string());
        }
        let snap = &archive.snapshots()[si];
        let app = &archive.applications()[snap.application_index as usize];
        let dest = &dests[si];
        if !used_dests.insert(dest.clone()) {
            return Err(format!(
                "Duplicate NX snapshot destination: {}",
                dest.display()
            ));
        }
        let (snap_files, snap_bytes) = (snap.file_count, snap.logical_size);
        let stage_label = match snap.kind {
            NxSnapshotKind::Dlc => "Extracting DLC…",
            NxSnapshotKind::Update | NxSnapshotKind::StandaloneUpdate => "Extracting update…",
            _ if snap.has_exefs => "Extracting ExeFS…",
            _ if snap.has_romfs => "Extracting RomFS…",
            _ => "Extracting files…",
        };
        let tid = if snap.kind == NxSnapshotKind::Dlc {
            snap.addon_title_id().unwrap_or(app.id)
        } else {
            snap.program_index
                .and_then(|pi| archive.programs().get(pi as usize))
                .map(|p| p.id)
                .unwrap_or(app.id)
        };
        let title_suffix = app
            .title
            .as_deref()
            .filter(|_| snap.kind != NxSnapshotKind::Dlc)
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        (state.log)(format!(
            "Extracting {} {:016X} v{}{title_suffix} -> {}",
            snap.kind.label(),
            tid,
            snap.numeric_version,
            dest.display()
        ));

        (state.progress)(ProgressEvent::bytes(
            stage_label,
            state.completed_bytes,
            state.total_bytes.max(state.completed_bytes),
            String::new(),
        ));

        let mut root_part = PartitionLogState {
            name: snap.kind.label().to_string(),
            total_files: snap_files,
            total_bytes: snap_bytes,
            done_files: 0,
            done_bytes: 0,
            next_percent_milestone: 10,
            verbose_files: snap_files <= 32,
        };
        archive.extract_dir_recursive(
            &mut state,
            snap.root_directory,
            dest,
            "",
            0,
            snap.kind,
            stage_label,
            &mut root_part,
        )?;
    }

    Ok((state.completed_files, state.completed_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_standard_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0x0000_0000);
    }

    #[test]
    fn language_tag_validation() {
        assert!(validate_language_tag("en").is_ok());
        assert!(validate_language_tag("en-us").is_ok());
        assert!(validate_language_tag("pt-br").is_ok());
        assert!(validate_language_tag("EN").is_err());
        assert!(validate_language_tag("en-").is_err());
        assert!(validate_language_tag("-en").is_err());
        assert!(validate_language_tag("en--us").is_err());
        assert!(validate_language_tag("en-123456789").is_err());
    }

    #[test]
    fn header_page_padding_and_slot_validation() {
        let mut page = vec![0u8; HEADER_PAGE_SIZE];
        page[0..4].copy_from_slice(HEADER_MAGIC);
        page[4..6].copy_from_slice(&0u16.to_le_bytes()); // major
        page[6..8].copy_from_slice(&2u16.to_le_bytes()); // minor
        page[8..12].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
        page[12..14].copy_from_slice(&REQUIRED_FEATURES_PROFILE.to_le_bytes());
        page[16..24].copy_from_slice(&HEADER_AREA_SIZE.to_le_bytes()); // archive_size
        page[224..228].copy_from_slice(&CHECK_SIZE_BYTES.to_le_bytes());
        let crc = crc32c(&page[0..252]);
        page[252..256].copy_from_slice(&crc.to_le_bytes());

        let parsed = parse_header_page(&page, "slot A").expect("valid header page");
        assert!(validate_selected_header(&parsed, HEADER_AREA_SIZE).is_ok());

        // Non-zero page padding invalidates only this slot so a valid sibling slot can be used.
        let mut bad_pad = page.clone();
        bad_pad[HEADER_SIZE] = 1;
        assert!(parse_header_page(&bad_pad, "slot A").is_err());

        // Unsupported feature bitmask is non-recoverable.
        let mut bad_feat = page.clone();
        bad_feat[12..14].copy_from_slice(&0x0002u16.to_le_bytes());
        let crc = crc32c(&bad_feat[0..252]);
        bad_feat[252..256].copy_from_slice(&crc.to_le_bytes());
        let parsed_feat = parse_header_page(&bad_feat, "slot A").expect("CRC and padding valid");
        assert!(matches!(
            validate_selected_header(&parsed_feat, HEADER_AREA_SIZE),
            Err(HeaderValidationError::Unsupported(_))
        ));

        // Declared archive_size past EOF is recoverable (allows fallback to older slot).
        assert!(matches!(
            validate_selected_header(&parsed, HEADER_AREA_SIZE - 1),
            Err(HeaderValidationError::Recoverable(_))
        ));
    }

    #[test]
    fn program_root_uses_hex_program_id_for_non_primary() {
        let archive = NxArchive {
            path: PathBuf::new(),
            file_size: 0,
            header: NxHeader {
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
                block_index_offset: 0,
                block_count: 0,
                integrity_offset: 0,
                integrity_size: 0,
                catalog_sha256: [0; 32],
                manifest_sha256: [0; 32],
                index_sha256: [0; 32],
                generation: 1,
                raw: [0; HEADER_SIZE],
            },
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
                NxProgramInfo {
                    id: 0x0100_0000_0001_0000,
                    application_index: 0,
                    kind: 0,
                    flags: 0,
                    content_id: [0; 16],
                    first_snapshot: 0,
                    snapshot_count: 0,
                },
                NxProgramInfo {
                    id: 0x0100_0000_0001_0001,
                    application_index: 0,
                    kind: 0,
                    flags: 0,
                    content_id: [0; 16],
                    first_snapshot: 0,
                    snapshot_count: 0,
                },
            ],
            snapshots: Vec::new(),
            dependencies: Vec::new(),
            source_resources: Vec::new(),
            extra_files_root: None,
            media: Vec::new(),
            directories: Vec::new(),
            files: Vec::new(),
            entries: Vec::new(),
            block_refs: Vec::new(),
            path_pool: Vec::new(),
            blocks: Vec::new(),
            integrity: Vec::new(),
        };

        let app_root = Path::new("/tmp/app_root");
        assert_eq!(archive.program_root(app_root, 0, Some(0)), app_root);
        assert_eq!(
            archive.program_root(app_root, 0, Some(1)),
            app_root.join("programs").join("0100000000010001")
        );
    }

    /// Build a minimal valid v0.3 `.nx` archive containing a single snapshot with the given
    /// root files `(name, contents, use_zstd)` and optional extra orphan block.
    fn build_synthetic_nx(files_spec: &[(&str, &[u8], bool)], add_orphan_block: bool) -> Vec<u8> {
        fn pad_to(buf: &mut Vec<u8>, align: usize) {
            let rem = buf.len() % align;
            if rem != 0 {
                buf.resize(buf.len() + (align - rem), 0);
            }
        }

        let mut out = vec![0u8; HEADER_AREA_SIZE as usize];

        // 1. Data region: encode blocks.
        struct Blk {
            off: u64,
            stored: u32,
            logical: u32,
            codec: u8,
            first_check: u32,
        }
        let mut blocks = Vec::new();
        let mut integrity = Vec::new();
        let mut file_recs = Vec::new();
        let mut block_refs = Vec::new();

        for &(_, data, use_zstd) in files_spec {
            let first_ref = block_refs.len() as u32;
            let sha: [u8; 32] = Sha256::digest(data).into();
            if !data.is_empty() {
                pad_to(&mut out, ALIGN_16 as usize);
                let blk_off = out.len() as u64;
                let (stored, codec) = if use_zstd {
                    let compressed = zstd::bulk::compress(data, 1).unwrap();
                    (compressed, 1u8)
                } else {
                    (data.to_vec(), 0u8)
                };
                out.extend_from_slice(&stored);
                let first_check = integrity.len() as u32;
                let checks = check_count(data.len() as u32) as usize;
                for k in 0..checks {
                    let s = k * CHECK_SIZE_BYTES as usize;
                    let e = (s + CHECK_SIZE_BYTES as usize).min(data.len());
                    integrity.push(crc32c(&data[s..e]));
                }
                let block_id = blocks.len() as u32;
                blocks.push(Blk {
                    off: blk_off,
                    stored: stored.len() as u32,
                    logical: data.len() as u32,
                    codec,
                    first_check,
                });
                block_refs.push(block_id);
                file_recs.push((data.len() as u64, first_ref, 1u32, sha));
            } else {
                file_recs.push((0u64, first_ref, 0u32, sha));
            }
        }
        if add_orphan_block {
            pad_to(&mut out, ALIGN_16 as usize);
            let orphan = b"orphan-block-payload";
            let blk_off = out.len() as u64;
            out.extend_from_slice(orphan);
            let first_check = integrity.len() as u32;
            integrity.push(crc32c(orphan));
            blocks.push(Blk {
                off: blk_off,
                stored: orphan.len() as u32,
                logical: orphan.len() as u32,
                codec: 0,
                first_check,
            });
        }
        let data_offset = if blocks.is_empty() {
            0
        } else {
            DATA_START_OFFSET
        };
        let data_size = if blocks.is_empty() {
            0
        } else {
            out.len() as u64 - DATA_START_OFFSET
        };

        // 2. Catalog (1 app, 1 program, 1 base snapshot).
        pad_to(&mut out, ALIGN_16 as usize);
        let catalog_offset = out.len() as u64;
        let app_id = 0x0100_0000_0001_0000u64;
        let prog_id = app_id;

        // Compute canonical snapshot identity v3.
        let mut nodes: Vec<(u8, &str, u64, [u8; 32])> = vec![(1, "", 0, [0; 32])];
        let mut logical_sum = 0u64;
        for (idx, &(name, data, _)) in files_spec.iter().enumerate() {
            nodes.push((2, name, data.len() as u64, file_recs[idx].3));
            logical_sum += data.len() as u64;
        }
        nodes.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
        let mut id_hasher = Sha256::new();
        id_hasher.update(b"NX-SNAPSHOT-ID\0");
        id_hasher.update(3u16.to_le_bytes());
        id_hasher.update([NxPlatform::Switch1.as_u8()]);
        id_hasher.update(app_id.to_le_bytes());
        id_hasher.update(prog_id.to_le_bytes());
        id_hasher.update([NxSnapshotKind::Base.as_u8()]);
        id_hasher.update(0u32.to_le_bytes());
        id_hasher.update([0u8; 16]);
        id_hasher.update((nodes.len() as u32).to_le_bytes());
        for (kind, path, size, sha) in &nodes {
            id_hasher.update([*kind]);
            id_hasher.update((path.len() as u32).to_le_bytes());
            id_hasher.update(path.as_bytes());
            if *kind == 2 {
                id_hasher.update(size.to_le_bytes());
                id_hasher.update(sha);
            }
        }
        let snap_identity: [u8; 32] = id_hasher.finalize().into();

        let app_off = CATALOG_HEADER_SIZE as u64;
        let prog_off = app_off + APPLICATION_SIZE as u64;
        let snap_off = prog_off + PROGRAM_SIZE as u64;
        let pool_off = snap_off + SNAPSHOT_SIZE as u64;
        let catalog_size = pool_off;

        let mut cat = vec![0u8; catalog_size as usize];
        cat[0..4].copy_from_slice(CATALOG_MAGIC);
        cat[4..6].copy_from_slice(&1u16.to_le_bytes());
        cat[6..8].copy_from_slice(&(CATALOG_HEADER_SIZE as u16).to_le_bytes());
        cat[8..16].copy_from_slice(&catalog_size.to_le_bytes());
        cat[20..24].copy_from_slice(&1u32.to_le_bytes()); // app_count
        cat[24..28].copy_from_slice(&1u32.to_le_bytes()); // prog_count
        cat[28..32].copy_from_slice(&1u32.to_le_bytes()); // snap_count
        cat[48..56].copy_from_slice(&app_off.to_le_bytes());
        cat[56..64].copy_from_slice(&prog_off.to_le_bytes());
        cat[64..72].copy_from_slice(&snap_off.to_le_bytes());
        cat[96..104].copy_from_slice(&pool_off.to_le_bytes());

        // App 0
        let a = app_off as usize;
        cat[a..a + 8].copy_from_slice(&app_id.to_le_bytes());
        cat[a + 8] = NxPlatform::Switch1.as_u8();
        cat[a + 9] = APP_FLAG_HAS_BASE;
        cat[a + 12..a + 16].copy_from_slice(&0u32.to_le_bytes()); // first_program
        cat[a + 16..a + 20].copy_from_slice(&1u32.to_le_bytes()); // program_count
        cat[a + 20..a + 24].copy_from_slice(&0u32.to_le_bytes()); // first_snapshot
        cat[a + 24..a + 28].copy_from_slice(&1u32.to_le_bytes()); // snapshot_count
        cat[a + 28..a + 32].copy_from_slice(&ABSENT_U32.to_le_bytes()); // title_off
        cat[a + 36..a + 40].copy_from_slice(&ABSENT_U32.to_le_bytes()); // pub_off
        cat[a + 44..a + 48].copy_from_slice(&ABSENT_U32.to_le_bytes()); // default_icon
        cat[a + 56..a + 60].copy_from_slice(&ABSENT_U32.to_le_bytes()); // nacp
        cat[a + 68..a + 72].copy_from_slice(&ABSENT_U32.to_le_bytes()); // meta_snap

        // Program 0
        let p = prog_off as usize;
        cat[p..p + 8].copy_from_slice(&prog_id.to_le_bytes());
        cat[p + 8..p + 12].copy_from_slice(&0u32.to_le_bytes()); // app_idx
        cat[p + 12] = 0; // kind = main
        cat[p + 32..p + 36].copy_from_slice(&0u32.to_le_bytes()); // first_snap
        cat[p + 36..p + 40].copy_from_slice(&1u32.to_le_bytes()); // snap_count
        cat[p + 40..p + 44].copy_from_slice(&ABSENT_U32.to_le_bytes()); // npdm

        // Snapshot 0
        let s = snap_off as usize;
        cat[s..s + 4].copy_from_slice(&0u32.to_le_bytes()); // prog_idx
        cat[s + 4] = NxSnapshotKind::Base.as_u8();
        cat[s + 12..s + 16].copy_from_slice(&0u32.to_le_bytes()); // root_dir
        cat[s + 16..s + 24].copy_from_slice(&logical_sum.to_le_bytes());
        cat[s + 24..s + 28].copy_from_slice(&ABSENT_U32.to_le_bytes()); // dv_off
        cat[s + 56..s + 88].copy_from_slice(&snap_identity);

        let catalog_sha256: [u8; 32] = Sha256::digest(&cat).into();
        out.extend_from_slice(&cat);

        // 3. Manifest (1 root dir, sorted entries).
        pad_to(&mut out, ALIGN_16 as usize);
        let manifest_offset = out.len() as u64;
        let mut sorted_indices: Vec<usize> = (0..files_spec.len()).collect();
        sorted_indices.sort_by(|&a, &b| files_spec[a].0.as_bytes().cmp(files_spec[b].0.as_bytes()));

        let mut path_pool = Vec::new();
        let mut name_spans = Vec::new();
        for &idx in &sorted_indices {
            let name = files_spec[idx].0.as_bytes();
            let rel = path_pool.len() as u64;
            path_pool.extend_from_slice(name);
            name_spans.push((rel, name.len() as u32, idx as u32));
        }

        let mut man = vec![0u8; MANIFEST_HEADER_SIZE];
        let dir_off = man.len() as u64;
        man.extend_from_slice(&0u32.to_le_bytes()); // first_entry
        man.extend_from_slice(&(sorted_indices.len() as u32).to_le_bytes()); // entry_count
        man.extend_from_slice(&0u32.to_le_bytes()); // flags
        man.extend_from_slice(&0u32.to_le_bytes()); // reserved

        let file_off = if file_recs.is_empty() {
            0
        } else {
            pad_to(&mut man, ALIGN_8 as usize);
            let off = man.len() as u64;
            for &(sz, fref, bcnt, sha) in &file_recs {
                man.extend_from_slice(&sz.to_le_bytes());
                man.extend_from_slice(&fref.to_le_bytes());
                man.extend_from_slice(&bcnt.to_le_bytes());
                man.push(20); // chunk_size_log2 = 1 MiB
                man.push(0); // flags
                man.extend_from_slice(&0u16.to_le_bytes());
                man.extend_from_slice(&sha);
                man.extend_from_slice(&[0u8; 12]);
            }
            off
        };

        let entry_off = if name_spans.is_empty() {
            0
        } else {
            pad_to(&mut man, ALIGN_8 as usize);
            let off = man.len() as u64;
            // Placeholder; we fill name_off once path_pool_off is known.
            man.resize(man.len() + name_spans.len() * ENTRY_SIZE, 0);
            off
        };

        let block_ref_off = if block_refs.is_empty() {
            0
        } else {
            pad_to(&mut man, 4);
            let off = man.len() as u64;
            for &bid in &block_refs {
                man.extend_from_slice(&bid.to_le_bytes());
            }
            off
        };

        pad_to(&mut man, ALIGN_8 as usize);
        let path_pool_off = man.len() as u64;
        man.extend_from_slice(&path_pool);

        // Fill entries now that path_pool_off is known.
        for (i, &(rel, len, target)) in name_spans.iter().enumerate() {
            let at = entry_off as usize + i * ENTRY_SIZE;
            man[at..at + 8].copy_from_slice(&(path_pool_off + rel).to_le_bytes());
            man[at + 8..at + 12].copy_from_slice(&len.to_le_bytes());
            man[at + 12..at + 16].copy_from_slice(&target.to_le_bytes());
            man[at + 16] = 2; // file
        }

        let manifest_size = man.len() as u64;
        man[0..4].copy_from_slice(MANIFEST_MAGIC);
        man[4..6].copy_from_slice(&1u16.to_le_bytes());
        man[6..8].copy_from_slice(&(MANIFEST_HEADER_SIZE as u16).to_le_bytes());
        man[8..16].copy_from_slice(&manifest_size.to_le_bytes());
        man[16..20].copy_from_slice(&1u32.to_le_bytes()); // dir_count
        man[20..24].copy_from_slice(&(file_recs.len() as u32).to_le_bytes());
        man[24..28].copy_from_slice(&(name_spans.len() as u32).to_le_bytes());
        man[28..32].copy_from_slice(&(block_refs.len() as u32).to_le_bytes());
        man[32..40].copy_from_slice(&dir_off.to_le_bytes());
        man[40..48].copy_from_slice(&file_off.to_le_bytes());
        man[48..56].copy_from_slice(&entry_off.to_le_bytes());
        man[56..64].copy_from_slice(&block_ref_off.to_le_bytes());
        man[64..72].copy_from_slice(&path_pool_off.to_le_bytes());
        man[72..80].copy_from_slice(&(path_pool.len() as u64).to_le_bytes());
        let manifest_sha256: [u8; 32] = Sha256::digest(&man).into();
        out.extend_from_slice(&man);

        // 4. Hot Block Index + Integrity Table.
        let (block_index_offset, integrity_offset, integrity_size, index_sha256) =
            if blocks.is_empty() {
                (0, 0, 0, EMPTY_SHA256)
            } else {
                pad_to(&mut out, ALIGN_16 as usize);
                let idx_off = out.len() as u64;
                let mut idx_bytes = Vec::with_capacity(blocks.len() * BLOCK_SIZE);
                for b in &blocks {
                    idx_bytes.extend_from_slice(&b.off.to_le_bytes());
                    idx_bytes.extend_from_slice(&b.stored.to_le_bytes());
                    idx_bytes.extend_from_slice(&b.logical.to_le_bytes());
                    idx_bytes.push(b.codec);
                    idx_bytes.push(0); // flags
                    idx_bytes.extend_from_slice(&0u16.to_le_bytes());
                    idx_bytes.extend_from_slice(&b.first_check.to_le_bytes());
                }
                out.extend_from_slice(&idx_bytes);

                pad_to(&mut out, ALIGN_16 as usize);
                let int_off = out.len() as u64;
                let mut int_bytes = Vec::with_capacity(integrity.len() * 4);
                for &c in &integrity {
                    int_bytes.extend_from_slice(&c.to_le_bytes());
                }
                out.extend_from_slice(&int_bytes);

                let mut h = Sha256::new();
                h.update(&idx_bytes);
                h.update(&int_bytes);
                let digest: [u8; 32] = h.finalize().into();
                (idx_off, int_off, int_bytes.len() as u64, digest)
            };

        let archive_size = out.len() as u64;

        // 5. Write header page in slot A (and identical mirror in slot B).
        let mut page = vec![0u8; HEADER_PAGE_SIZE];
        page[0..4].copy_from_slice(HEADER_MAGIC);
        page[4..6].copy_from_slice(&0u16.to_le_bytes());
        page[6..8].copy_from_slice(&2u16.to_le_bytes());
        page[8..12].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
        page[12..14].copy_from_slice(&REQUIRED_FEATURES_PROFILE.to_le_bytes());
        page[16..24].copy_from_slice(&archive_size.to_le_bytes());
        page[24..32].copy_from_slice(&catalog_offset.to_le_bytes());
        page[32..40].copy_from_slice(&catalog_size.to_le_bytes());
        page[56..64].copy_from_slice(&data_offset.to_le_bytes());
        page[64..72].copy_from_slice(&data_size.to_le_bytes());
        page[72..80].copy_from_slice(&manifest_offset.to_le_bytes());
        page[80..88].copy_from_slice(&manifest_size.to_le_bytes());
        page[88..96].copy_from_slice(&block_index_offset.to_le_bytes());
        page[96..104].copy_from_slice(&(blocks.len() as u64).to_le_bytes());
        page[104..112].copy_from_slice(&integrity_offset.to_le_bytes());
        page[112..120].copy_from_slice(&integrity_size.to_le_bytes());
        page[120..152].copy_from_slice(&catalog_sha256);
        page[152..184].copy_from_slice(&manifest_sha256);
        page[184..216].copy_from_slice(&index_sha256);
        page[216..224].copy_from_slice(&1u64.to_le_bytes()); // generation
        page[224..228].copy_from_slice(&CHECK_SIZE_BYTES.to_le_bytes());
        let crc = crc32c(&page[0..252]);
        page[252..256].copy_from_slice(&crc.to_le_bytes());

        out[0..HEADER_PAGE_SIZE].copy_from_slice(&page);
        out[HEADER_PAGE_SIZE..HEADER_AREA_SIZE as usize].copy_from_slice(&page);
        out
    }

    #[test]
    fn streaming_open_verify_full_and_tree_extract() {
        let tmp = tempfile::tempdir().unwrap();
        let nx_path = tmp.path().join("sample.nx");
        let payload_zstd = b"hello zstd world ".repeat(1024);
        let payload_raw = b"raw-file-bytes".to_vec();
        let bytes = build_synthetic_nx(
            &[
                ("a_zstd.bin", &payload_zstd, true),
                ("b_raw.bin", &payload_raw, false),
            ],
            true,
        );
        fs::write(&nx_path, &bytes).unwrap();

        let archive = NxArchive::open(&nx_path).expect("streaming open should succeed");
        assert_eq!(archive.snapshots().len(), 1);
        assert!(archive.snapshots()[0].is_tree);
        assert_eq!(archive.snapshots()[0].file_count, 2);
        archive
            .verify_full()
            .expect("single-pass verify_full (including orphan block) should succeed");

        let out_dir = tmp.path().join("out");
        let cancelled = AtomicBool::new(false);
        extract_nx(
            &nx_path,
            &out_dir,
            true,
            &cancelled,
            &mut |_| {},
            &mut |_| {},
        )
        .expect("extract_nx should succeed");
        assert_eq!(fs::read(out_dir.join("a_zstd.bin")).unwrap(), payload_zstd);
        assert_eq!(fs::read(out_dir.join("b_raw.bin")).unwrap(), payload_raw);
    }

    #[test]
    fn corrupt_dnca_snapshot_errors_while_non_dnca_falls_back_to_tree() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Snapshot with a root `.nca` carrying non-DNCA bytes (e.g. encrypted NCA) falls back to tree.
        let mut non_dnca = vec![0u8; 0xC00];
        non_dnca[0x200..0x204].copy_from_slice(b"NCA3");
        let ok_path = tmp.path().join("non_dnca.nx");
        fs::write(
            &ok_path,
            build_synthetic_nx(&[("encrypted.nca", &non_dnca, false)], false),
        )
        .unwrap();
        let ok_archive = NxArchive::open(&ok_path).expect("non-DNCA .nca should fall back to tree");
        assert!(ok_archive.snapshots()[0].is_tree);

        // 2. Snapshot with a root `.nca` carrying `DNCA` magic but corrupt section/FsHeader hash must error.
        let mut corrupt_dnca = vec![0u8; 0x1000];
        corrupt_dnca[0x200..0x204].copy_from_slice(b"DNCA");
        corrupt_dnca[0x205] = 1; // Meta
        // Present section 0 (media offsets 6..8 -> 0xC00..0x1000), leaving FsHeader SHA-256 zeroed (invalid).
        corrupt_dnca[0x240..0x244].copy_from_slice(&6u32.to_le_bytes());
        corrupt_dnca[0x244..0x248].copy_from_slice(&8u32.to_le_bytes());
        corrupt_dnca[0x248] = 1;
        let bad_path = tmp.path().join("corrupt_dnca.nx");
        fs::write(
            &bad_path,
            build_synthetic_nx(&[("broken.cnmt.nca", &corrupt_dnca, false)], false),
        )
        .unwrap();
        let err = NxArchive::open(&bad_path)
            .err()
            .expect("corrupt DNCA snapshot must not silently fall back to tree");
        assert!(
            err.contains("FsHeader SHA-256 mismatch"),
            "unexpected error: {err}"
        );
    }
}
