use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::extractor::ProgressEvent;

const SUPERBLOCK_MAGIC: &[u8; 4] = b"NUP\x01";
const SUPERBLOCK_MIN_SIZE: usize = 0x80;
const TOC_MAGIC: u32 = 0x0143_4F54; // b"TOC\x01"
const TOC_HEADER_SIZE: usize = 0x30;
const PACKAGE_RECORD_SIZE: usize = 0x40;
const DIR_RECORD_SIZE: usize = 0x18;
const FILE_RECORD_SIZE: usize = 0x50;
const NO_DIR_INDEX: u32 = 0xFFFF_FFFF;
const MAX_DIR_DEPTH: usize = 128;
const MAX_TOC_SIZE: u64 = 256 * 1024 * 1024;
const MAX_META_SIZE: u32 = 16 * 1024 * 1024;
const IO_CHUNK_SIZE: usize = 256 * 1024;

const PKG_FLAG_STANDALONE_UPDATE: u8 = 0x01;
const PKG_FLAG_LISTING: u8 = 0x02;
const PKG_FLAG_LAUNCH_PROGRAM: u8 = 0x04;
const PKG_KNOWN_FLAGS: u8 = PKG_FLAG_STANDALONE_UPDATE | PKG_FLAG_LISTING | PKG_FLAG_LAUNCH_PROGRAM;

const TLV_DISPLAY_VERSION: u16 = 0x0004;
const TLV_TITLE_NAME: u16 = 0x0005;
const TLV_PUBLISHER: u16 = 0x0006;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NupPackageKind {
    Base,
    Update,
    Addon,
}

impl NupPackageKind {
    fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Base),
            1 => Ok(Self::Update),
            2 => Ok(Self::Addon),
            other => Err(format!("Unsupported NUP package kind: {other}")),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Base => "Base",
            Self::Update => "Update",
            Self::Addon => "DLC",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NupCodec {
    Raw,
    Zstd,
}

impl NupCodec {
    fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Zstd),
            other => Err(format!("Unsupported NUP file codec: {other}")),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NupPackageMetadata {
    pub title_name: Option<String>,
    pub display_version: Option<String>,
    pub publisher: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NupPackageInfo {
    pub title_id: u64,
    pub root_dir: u32,
    pub exefs_dir: Option<u32>,
    pub romfs_dir: Option<u32>,
    pub version: u32,
    pub kind: NupPackageKind,
    pub flags: u8,
    pub meta_offset: u64,
    pub meta_size: u32,
    pub metadata: NupPackageMetadata,
}

impl NupPackageInfo {
    pub fn standalone_update(&self) -> bool {
        (self.flags & PKG_FLAG_STANDALONE_UPDATE) != 0
    }

    pub fn launch_program(&self) -> bool {
        (self.flags & PKG_FLAG_LAUNCH_PROGRAM) != 0
    }
}

#[derive(Debug, Clone)]
struct DirNode {
    name: String,
    first_child: u32,
    child_count: u32,
}

#[derive(Debug, Clone)]
struct FileNode {
    name: String,
    size: u64,
    extent_offset: u64,
    extent_size: u64,
    sha256: [u8; 32],
    codec: NupCodec,
}

#[derive(Debug, Clone)]
pub struct NupContainer {
    file_size: u64,
    uuid: [u8; 16],
    packages: Vec<NupPackageInfo>,
    dirs: Vec<DirNode>,
    files: Vec<FileNode>,
    children: Vec<u32>,
}

impl NupContainer {
    /// Quick 4-byte magic check for `"NUP\x01"`.
    pub fn is_nup_file(path: &Path) -> bool {
        let Ok(mut f) = File::open(path) else {
            return false;
        };
        let mut magic = [0u8; 4];
        f.read_exact(&mut magic).is_ok() && &magic == SUPERBLOCK_MAGIC
    }

    /// Open, verify TOC SHA-256, and validate the entire container structure.
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut file =
            File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
        let actual_file_size = file
            .metadata()
            .map_err(|e| format!("Failed to read metadata for {}: {e}", path.display()))?
            .len();

        if actual_file_size < SUPERBLOCK_MIN_SIZE as u64 {
            return Err(format!(
                "Invalid NUP file (too small: {} bytes)",
                actual_file_size
            ));
        }

        let mut sb = [0u8; SUPERBLOCK_MIN_SIZE];
        file.read_exact(&mut sb)
            .map_err(|e| format!("Failed to read NUP superblock: {e}"))?;

        if &sb[0x00..0x04] != SUPERBLOCK_MAGIC {
            return Err("Invalid NUP magic (expected NUP\\x01).".to_string());
        }
        let header_size = read_u16_le(&sb, 0x04);
        if (header_size as usize) < SUPERBLOCK_MIN_SIZE {
            return Err(format!("Invalid NUP header_size: 0x{header_size:X}"));
        }
        let header_version = read_u16_le(&sb, 0x06);
        if header_version != 1 {
            return Err(format!("Unsupported NUP header_version: {header_version}"));
        }
        let toc_offset = read_u64_le(&sb, 0x08);
        let toc_size = read_u64_le(&sb, 0x10);
        let mut toc_sha256 = [0u8; 32];
        toc_sha256.copy_from_slice(&sb[0x18..0x38]);
        let blob_offset = read_u64_le(&sb, 0x38);
        let file_size = read_u64_le(&sb, 0x40);
        let sb_package_count = read_u32_le(&sb, 0x48);
        let flags = read_u32_le(&sb, 0x4C);
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&sb[0x50..0x60]);

        if file_size != actual_file_size {
            return Err(format!(
                "NUP file_size mismatch: header says {file_size} bytes, disk has {actual_file_size} bytes."
            ));
        }
        if blob_offset > file_size || blob_offset % 16 != 0 {
            return Err(format!(
                "Invalid NUP blob_offset: 0x{blob_offset:X} (must be 16-byte aligned and <= file_size)."
            ));
        }
        if toc_offset < header_size as u64 || toc_offset > blob_offset {
            return Err(format!("Invalid NUP toc_offset: 0x{toc_offset:X}"));
        }
        if toc_size < TOC_HEADER_SIZE as u64 || toc_size > blob_offset - toc_offset {
            return Err(format!("Invalid NUP toc_size: 0x{toc_size:X}"));
        }
        if toc_size > MAX_TOC_SIZE {
            return Err(format!(
                "NUP toc_size (0x{toc_size:X}) exceeds maximum allowed size."
            ));
        }
        if sb_package_count == 0 {
            return Err("Invalid NUP: package_count must be greater than 0.".to_string());
        }
        if flags != 0 {
            return Err(format!("Unsupported NUP v1 superblock flags: 0x{flags:X}"));
        }

        let toc_end = toc_offset + toc_size;
        let toc_len = usize::try_from(toc_size)
            .map_err(|_| "NUP TOC size exceeds addressable memory.".to_string())?;
        let mut toc = vec![0u8; toc_len];
        file.seek(SeekFrom::Start(toc_offset))
            .map_err(|e| format!("Failed to seek to NUP TOC: {e}"))?;
        file.read_exact(&mut toc)
            .map_err(|e| format!("Failed to read NUP TOC: {e}"))?;

        let actual_toc_hash: [u8; 32] = Sha256::digest(&toc).into();
        if actual_toc_hash != toc_sha256 {
            return Err("NUP TOC SHA-256 verification failed (corrupted archive).".to_string());
        }

        // Parse TOC header
        let toc_magic = read_u32_le(&toc, 0x00);
        if toc_magic != TOC_MAGIC {
            return Err(format!("Invalid NUP TOC magic: 0x{toc_magic:08X}"));
        }
        let toc_package_count = read_u32_le(&toc, 0x04);
        if toc_package_count == 0 || toc_package_count != sb_package_count {
            return Err(format!(
                "NUP package_count mismatch: superblock={sb_package_count}, toc={toc_package_count}"
            ));
        }
        let dir_count_u64 = read_u64_le(&toc, 0x08);
        let file_count_u64 = read_u64_le(&toc, 0x10);
        let pool_offset_u64 = read_u64_le(&toc, 0x18);
        let pool_size_u64 = read_u64_le(&toc, 0x20);

        if dir_count_u64 > (toc.len() / DIR_RECORD_SIZE) as u64 {
            return Err(format!("Invalid NUP dir_count: {dir_count_u64}"));
        }
        if file_count_u64 > (toc.len() / FILE_RECORD_SIZE) as u64 {
            return Err(format!("Invalid NUP file_count: {file_count_u64}"));
        }

        let package_count = toc_package_count as usize;
        let dir_count = dir_count_u64 as usize;
        let file_count = file_count_u64 as usize;

        let needed = (TOC_HEADER_SIZE as u64)
            .checked_add(
                (package_count as u64)
                    .checked_mul(PACKAGE_RECORD_SIZE as u64)
                    .ok_or_else(|| "NUP TOC package table size overflow.".to_string())?,
            )
            .and_then(|v| v.checked_add((dir_count as u64).checked_mul(DIR_RECORD_SIZE as u64)?))
            .and_then(|v| v.checked_add((file_count as u64).checked_mul(FILE_RECORD_SIZE as u64)?))
            .ok_or_else(|| "NUP TOC table size overflow.".to_string())?;

        if pool_offset_u64 < needed
            || pool_offset_u64 > toc.len() as u64
            || (pool_offset_u64 - needed) % 4 != 0
        {
            return Err(format!(
                "Invalid NUP string pool_offset: 0x{pool_offset_u64:X}"
            ));
        }
        if pool_size_u64 > (toc.len() as u64) - pool_offset_u64 {
            return Err(format!("Invalid NUP string pool_size: 0x{pool_size_u64:X}"));
        }

        let pool_offset = pool_offset_u64 as usize;
        let pool_size = pool_size_u64 as usize;
        let string_pool = &toc[pool_offset..pool_offset + pool_size];

        let mut cursor = TOC_HEADER_SIZE;

        // Parse PackageRecords
        let mut packages = Vec::with_capacity(package_count);
        for i in 0..package_count {
            let rec = &toc[cursor..cursor + PACKAGE_RECORD_SIZE];
            cursor += PACKAGE_RECORD_SIZE;

            let title_id = read_u64_le(rec, 0x00);
            let root_dir = read_u32_le(rec, 0x08);
            let exefs_raw = read_u32_le(rec, 0x0C);
            let romfs_raw = read_u32_le(rec, 0x10);
            let version = read_u32_le(rec, 0x14);
            let kind = NupPackageKind::from_u8(rec[0x18])?;
            let pkg_flags = rec[0x19];
            let meta_offset = read_u64_le(rec, 0x20);
            let meta_size = read_u32_le(rec, 0x28);

            if (root_dir as usize) >= dir_count {
                return Err(format!(
                    "Package {i} root_dir {root_dir} out of bounds (dir_count={dir_count})."
                ));
            }
            let exefs_dir = if exefs_raw == NO_DIR_INDEX {
                None
            } else if (exefs_raw as usize) < dir_count {
                Some(exefs_raw)
            } else {
                return Err(format!(
                    "Package {i} exefs_dir {exefs_raw} out of bounds (dir_count={dir_count})."
                ));
            };
            let romfs_dir = if romfs_raw == NO_DIR_INDEX {
                None
            } else if (romfs_raw as usize) < dir_count {
                Some(romfs_raw)
            } else {
                return Err(format!(
                    "Package {i} romfs_dir {romfs_raw} out of bounds (dir_count={dir_count})."
                ));
            };
            if pkg_flags & !PKG_KNOWN_FLAGS != 0 {
                return Err(format!("Package {i} has unknown flags: 0x{pkg_flags:02X}"));
            }

            let metadata = if meta_size > 0 {
                if meta_size > MAX_META_SIZE {
                    return Err(format!(
                        "Package {i} metadata size (0x{meta_size:X}) exceeds maximum allowed size."
                    ));
                }
                if meta_offset < toc_end
                    || meta_offset > file_size
                    || (meta_size as u64) > file_size - meta_offset
                {
                    return Err(format!(
                        "Package {i} metadata range out of bounds (offset=0x{meta_offset:X}, size=0x{meta_size:X})."
                    ));
                }
                let mut meta_buf = vec![0u8; meta_size as usize];
                file.seek(SeekFrom::Start(meta_offset))
                    .map_err(|e| format!("Failed to seek to package {i} metadata: {e}"))?;
                file.read_exact(&mut meta_buf)
                    .map_err(|e| format!("Failed to read package {i} metadata: {e}"))?;
                parse_tlv_metadata(&meta_buf)
            } else {
                NupPackageMetadata::default()
            };

            packages.push(NupPackageInfo {
                title_id,
                root_dir,
                exefs_dir,
                romfs_dir,
                version,
                kind,
                flags: pkg_flags,
                meta_offset,
                meta_size,
                metadata,
            });
        }

        // Parse DirRecords
        let mut dirs = Vec::with_capacity(dir_count);
        for i in 0..dir_count {
            let rec = &toc[cursor..cursor + DIR_RECORD_SIZE];
            cursor += DIR_RECORD_SIZE;

            let name_offset = read_u32_le(rec, 0x00) as usize;
            let name_length = read_u32_le(rec, 0x04) as usize;
            let first_child = read_u32_le(rec, 0x08);
            let child_count = read_u32_le(rec, 0x0C);

            let name = read_pool_string(string_pool, name_offset, name_length)
                .map_err(|e| format!("Dir {i}: {e}"))?;
            dirs.push(DirNode {
                name,
                first_child,
                child_count,
            });
        }

        // Parse FileRecords
        let mut files = Vec::with_capacity(file_count);
        for i in 0..file_count {
            let rec = &toc[cursor..cursor + FILE_RECORD_SIZE];
            cursor += FILE_RECORD_SIZE;

            let name_offset = read_u32_le(rec, 0x00) as usize;
            let name_length = read_u32_le(rec, 0x04) as usize;
            let size = read_u64_le(rec, 0x08);
            let extent_offset = read_u64_le(rec, 0x10);
            let extent_size = read_u64_le(rec, 0x18);
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(&rec[0x20..0x40]);
            let codec = NupCodec::from_u8(rec[0x40])?;
            let codec_flags = rec[0x41];

            if codec_flags != 0 {
                return Err(format!(
                    "File {i} has unsupported codec_flags: 0x{codec_flags:02X}"
                ));
            }
            if size == 0 {
                if extent_offset != 0 || extent_size != 0 {
                    return Err(format!(
                        "Empty file {i} must have zero extent_offset and extent_size."
                    ));
                }
            } else {
                if extent_offset < blob_offset
                    || extent_offset % 16 != 0
                    || extent_offset > file_size
                {
                    return Err(format!(
                        "File {i} has invalid extent_offset: 0x{extent_offset:X}"
                    ));
                }
                if extent_size == 0 || extent_size > file_size - extent_offset {
                    return Err(format!(
                        "File {i} has invalid extent_size: 0x{extent_size:X}"
                    ));
                }
                if codec == NupCodec::Raw && extent_size != size {
                    return Err(format!(
                        "Raw file {i} extent_size ({extent_size}) != size ({size})."
                    ));
                }
            }

            let name = read_pool_string(string_pool, name_offset, name_length)
                .map_err(|e| format!("File {i}: {e}"))?;
            checked_name(&name).map_err(|e| format!("File {i} invalid name: {e}"))?;

            files.push(FileNode {
                name,
                size,
                extent_offset,
                extent_size,
                sha256,
                codec,
            });
        }

        // Parse Children array
        let child_entries = (pool_offset - cursor) / 4;
        let mut children = Vec::with_capacity(child_entries);
        let total_nodes = (dir_count as u64) + (file_count as u64);
        for _ in 0..child_entries {
            let child = read_u32_le(&toc, cursor);
            cursor += 4;
            if (child as u64) >= total_nodes {
                return Err(format!(
                    "Child index {child} out of bounds (total nodes={total_nodes})."
                ));
            }
            children.push(child);
        }

        // Validate DirRecord child ranges
        for (i, dir) in dirs.iter().enumerate() {
            let end = (dir.first_child as u64)
                .checked_add(dir.child_count as u64)
                .ok_or_else(|| format!("Dir {i} child range overflow."))?;
            if end > children.len() as u64 {
                return Err(format!(
                    "Dir {i} child range [{}..{end}) exceeds children array length {}.",
                    dir.first_child,
                    children.len()
                ));
            }
        }

        let container = Self {
            file_size,
            uuid,
            packages,
            dirs,
            files,
            children,
        };

        // Validate directory trees (cycles, DAGs, depth <= 128, safe & unique component names)
        for pkg in &container.packages {
            let mut active_path = HashSet::new();
            let mut visited = HashSet::new();
            container.validate_dir_tree(pkg.root_dir, 0, true, &mut active_path, &mut visited)?;
        }

        Ok(container)
    }

    pub fn packages(&self) -> &[NupPackageInfo] {
        &self.packages
    }

    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    pub fn uuid(&self) -> &[u8; 16] {
        &self.uuid
    }

    fn validate_dir_tree(
        &self,
        dir_idx: u32,
        depth: usize,
        is_root: bool,
        active_path: &mut HashSet<u32>,
        visited: &mut HashSet<u32>,
    ) -> Result<(), String> {
        if depth > MAX_DIR_DEPTH {
            return Err(format!(
                "NUP directory tree exceeds maximum depth of {MAX_DIR_DEPTH}."
            ));
        }
        if !active_path.insert(dir_idx) {
            return Err(format!(
                "NUP directory cycle detected at directory index {dir_idx}."
            ));
        }
        if !visited.insert(dir_idx) {
            return Err(format!(
                "NUP directory index {dir_idx} is referenced multiple times."
            ));
        }

        let dir = &self.dirs[dir_idx as usize];
        if !is_root {
            checked_name(&dir.name)
                .map_err(|e| format!("Directory {dir_idx} invalid name: {e}"))?;
        }

        let start = dir.first_child as usize;
        let end = start + dir.child_count as usize;
        let dir_count = self.dirs.len() as u32;
        let mut seen_names = HashSet::with_capacity(end - start);

        for &child in &self.children[start..end] {
            if child < dir_count {
                let child_name = self.dirs[child as usize].name.as_str();
                if !seen_names.insert(child_name) {
                    return Err(format!(
                        "Duplicate entry {child_name:?} in directory {dir_idx}."
                    ));
                }
                self.validate_dir_tree(child, depth + 1, false, active_path, visited)?;
            } else {
                let file_idx = (child - dir_count) as usize;
                let file_name = self.files[file_idx].name.as_str();
                checked_name(file_name)
                    .map_err(|e| format!("File {file_idx} invalid name: {e}"))?;
                if !seen_names.insert(file_name) {
                    return Err(format!(
                        "Duplicate entry {file_name:?} in directory {dir_idx}."
                    ));
                }
            }
        }

        active_path.remove(&dir_idx);
        Ok(())
    }

    fn count_tree_stats(&self, dir_idx: u32) -> (usize, u64, u64) {
        let dir = &self.dirs[dir_idx as usize];
        let start = dir.first_child as usize;
        let end = start + dir.child_count as usize;
        let dir_count = self.dirs.len() as u32;

        let mut count = 0usize;
        let mut bytes = 0u64;
        let mut extent_bytes = 0u64;
        for &child in &self.children[start..end] {
            if child < dir_count {
                let (c, b, e) = self.count_tree_stats(child);
                count += c;
                bytes = bytes.saturating_add(b);
                extent_bytes = extent_bytes.saturating_add(e);
            } else {
                let file_idx = (child - dir_count) as usize;
                count += 1;
                bytes = bytes.saturating_add(self.files[file_idx].size);
                extent_bytes = extent_bytes.saturating_add(self.files[file_idx].extent_size);
            }
        }
        (count, bytes, extent_bytes)
    }

    /// Compute destination directory for each package following Eglantine's layout.
    pub fn package_destinations(&self, out_dir: &Path) -> Vec<PathBuf> {
        let bare = self.packages.len() == 1 && self.packages[0].kind == NupPackageKind::Base;
        if bare {
            return vec![out_dir.to_path_buf()];
        }

        let base_ids: BTreeSet<u64> = self
            .packages
            .iter()
            .filter(|p| p.kind == NupPackageKind::Base)
            .map(|p| p.title_id)
            .collect();

        let mut program_ids = base_ids.clone();
        for pkg in &self.packages {
            if pkg.kind == NupPackageKind::Update
                && (pkg.standalone_update() || !base_ids.contains(&pkg.title_id))
            {
                program_ids.insert(pkg.title_id);
            }
        }

        let multi_program = program_ids.len() > 1;
        let launch_program = self
            .packages
            .iter()
            .find(|p| p.launch_program())
            .map(|p| p.title_id)
            .or_else(|| program_ids.iter().next().copied());

        let program_dir = |title_id: u64| -> PathBuf {
            if multi_program && Some(title_id) != launch_program {
                out_dir.join("programs").join(format!("{title_id:016X}"))
            } else {
                out_dir.to_path_buf()
            }
        };

        self.packages
            .iter()
            .map(|pkg| match pkg.kind {
                NupPackageKind::Base => {
                    if multi_program && Some(pkg.title_id) != launch_program {
                        program_dir(pkg.title_id)
                    } else {
                        out_dir.join("base")
                    }
                }
                NupPackageKind::Update => program_dir(pkg.title_id)
                    .join("updates")
                    .join(pkg.version.to_string()),
                NupPackageKind::Addon => out_dir
                    .join("dlc")
                    .join(format!("{:016X}", pkg.title_id))
                    .join(pkg.version.to_string()),
            })
            .collect()
    }
}

/// Validate a single path component from the NUP string pool.
pub fn checked_name(name: &str) -> Result<&str, String> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(format!("unsafe path component: {name:?}"));
    }
    if name.chars().any(|c| matches!(c, '/' | '\\' | ':' | '\0')) {
        return Err(format!(
            "path component contains forbidden character: {name:?}"
        ));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(name),
        _ => Err(format!("invalid path component: {name:?}")),
    }
}

/// Extract a single `.nup` archive into `out_dir`.
///
/// `out_dir` must not exist or must be an empty directory.
/// On error or cancellation, any partially created files are cleaned up.
pub fn extract_nup<L, P>(
    archive: &Path,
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

    let result =
        extract_nup_into_prepared_dir(archive, out_dir, verify_hashes, cancelled, log, progress)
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

/// Extract one or more `.nup` archives into `out_dir`.
///
/// - If a single `.nup` is provided, extracts directly into `out_dir`.
/// - If multiple `.nup` files are provided, extracts each into `out_dir/<nup_stem>/`.
pub fn extract_nups<L, P>(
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
        return Err("Choose at least one NUP file.".to_string());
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
        return extract_nup(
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
        for (idx, archive) in archives.iter().enumerate() {
            if cancelled.load(Ordering::SeqCst) {
                return Err("Extraction cancelled.".to_string());
            }
            let base_stem = archive
                .file_stem()
                .and_then(|s| s.to_str())
                .map(sanitize_dir_stem)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("nup-{}", idx + 1));

            let mut stem = base_stem.clone();
            let mut suffix = 2usize;
            while !used_stems.insert(stem.to_ascii_lowercase()) {
                stem = format!("{base_stem}-{suffix}");
                suffix += 1;
            }

            let target = out_dir.join(&stem);
            fs::create_dir_all(&target)
                .map_err(|e| format!("Failed to create folder {}: {e}", target.display()))?;
            log(format!(
                "[{}/{}] Extracting {}",
                idx + 1,
                archives.len(),
                archive
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| archive.display().to_string())
            ));
            let (files_done, bytes_done) = extract_nup_into_prepared_dir(
                archive,
                &target,
                verify_hashes,
                cancelled,
                log,
                progress,
            )?;
            grand_files = grand_files.saturating_add(files_done);
            grand_bytes = grand_bytes.saturating_add(bytes_done);
            log(format!(
                "[{}/{}] Extracted {files_done} files ({}) to {}.",
                idx + 1,
                archives.len(),
                format_size(bytes_done),
                target.display()
            ));
        }
        progress(ProgressEvent::determinate(
            "Complete",
            grand_files,
            grand_files,
            String::new(),
            0,
        ));
        log(format!(
            "Done. Extracted {grand_files} files ({}) across {} archives to {}.",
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

pub(crate) fn prepare_empty_output_dir(out_dir: &Path) -> Result<bool, String> {
    if out_dir.exists() {
        if !out_dir.is_dir() {
            return Err("Choose a new or empty output folder to avoid mixing dumps.".to_string());
        }
        let mut entries =
            fs::read_dir(out_dir).map_err(|e| format!("Failed to inspect output folder: {e}"))?;
        if entries.next().is_some() {
            return Err("Choose a new or empty output folder to avoid mixing dumps.".to_string());
        }
        Ok(true)
    } else {
        fs::create_dir_all(out_dir).map_err(|e| format!("Failed to create output folder: {e}"))?;
        Ok(false)
    }
}

pub(crate) fn cleanup_output_dir(out_dir: &Path, existed_before: bool) {
    if !existed_before {
        let _ = fs::remove_dir_all(out_dir);
    } else if let Ok(entries) = fs::read_dir(out_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

fn sanitize_dir_stem(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '\0' => '_',
            _ => c,
        })
        .collect::<String>()
        .trim_matches('.')
        .trim()
        .to_string()
}

fn extract_nup_into_prepared_dir<L, P>(
    archive: &Path,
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
    let archive_name = archive
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| archive.display().to_string());

    progress(ProgressEvent::indeterminate("Reading metadata…"));
    let container = NupContainer::open(archive)?;

    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    let mut total_extent_bytes = 0u64;
    for pkg in &container.packages {
        let (c, b, e) = container.count_tree_stats(pkg.root_dir);
        total_files += c;
        total_bytes = total_bytes.saturating_add(b);
        total_extent_bytes = total_extent_bytes.saturating_add(e);
    }

    log(format!(
        "[NUP] {archive_name} ({}, UUID {})",
        format_size(container.file_size),
        format_uuid(&container.uuid)
    ));
    log(format!(
        "[NUP] TOC SHA-256 verified · {} {}, {} dirs, {} files ({} compressed -> {} uncompressed)",
        container.packages.len(),
        if container.packages.len() == 1 {
            "package"
        } else {
            "packages"
        },
        container.dirs.len(),
        total_files,
        format_size(total_extent_bytes),
        format_size(total_bytes)
    ));

    let destinations = container.package_destinations(out_dir);
    let pkg_count = container.packages.len();
    for (idx, (pkg, dest)) in container
        .packages
        .iter()
        .zip(destinations.iter())
        .enumerate()
    {
        let (p_files, p_bytes, _) = container.count_tree_stats(pkg.root_dir);
        let mut meta_parts = Vec::new();
        if let Some(ref title) = pkg.metadata.title_name {
            meta_parts.push(title.clone());
        }
        if let Some(ref dv) = pkg.metadata.display_version {
            if dv.starts_with('v') || dv.starts_with('V') {
                meta_parts.push(dv.clone());
            } else {
                meta_parts.push(format!("v{dv}"));
            }
        }
        if let Some(ref pub_name) = pkg.metadata.publisher {
            meta_parts.push(pub_name.clone());
        }
        let meta_suffix = if meta_parts.is_empty() {
            String::new()
        } else {
            format!(" · {}", meta_parts.join(" · "))
        };
        let mut flag_parts = Vec::new();
        if pkg.launch_program() {
            flag_parts.push("launch");
        }
        if pkg.standalone_update() {
            flag_parts.push("standalone_update");
        }
        let flag_suffix = if flag_parts.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flag_parts.join(", "))
        };
        log(format!(
            "  [Package {}/{pkg_count}] {} {:016X} v{}{meta_suffix}{flag_suffix} — {p_files} files ({}) -> {}",
            idx + 1,
            pkg.kind.label(),
            pkg.title_id,
            pkg.version,
            format_size(p_bytes),
            dest.display()
        ));
    }

    let mut reader =
        File::open(archive).map_err(|e| format!("Failed to open {}: {e}", archive.display()))?;
    let mut buf = vec![0u8; IO_CHUNK_SIZE];
    let mut completed_files = 0usize;
    let mut last_progress = Instant::now() - Duration::from_secs(1);

    for (pkg, dest) in container.packages.iter().zip(destinations.iter()) {
        if cancelled.load(Ordering::SeqCst) {
            return Err("Extraction cancelled.".to_string());
        }
        let title_suffix = pkg
            .metadata
            .title_name
            .as_deref()
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        log(format!(
            "Extracting {} {:016X} v{}{title_suffix} -> {}",
            pkg.kind.label(),
            pkg.title_id,
            pkg.version,
            dest.display()
        ));

        fs::create_dir_all(dest)
            .map_err(|e| format!("Failed to create {}: {e}", dest.display()))?;

        let stage = match pkg.kind {
            NupPackageKind::Addon => "Extracting DLC…",
            NupPackageKind::Update => "Extracting update…",
            NupPackageKind::Base => "Extracting files…",
        };
        let mut partition_state = PartitionLogState::default();
        extract_dir_recursive(
            &container,
            &mut reader,
            pkg.root_dir,
            dest,
            "",
            0,
            pkg.kind,
            stage,
            verify_hashes,
            cancelled,
            &mut buf,
            &mut completed_files,
            total_files,
            &mut last_progress,
            &mut partition_state,
            log,
            progress,
        )?;
    }

    Ok((completed_files, total_bytes))
}

#[derive(Default)]
struct PartitionLogState {
    name: String,
    total_files: usize,
    total_bytes: u64,
    done_files: usize,
    done_bytes: u64,
    next_percent_milestone: usize,
    verbose_files: bool,
}

#[allow(clippy::too_many_arguments)]
fn extract_dir_recursive<L, P>(
    container: &NupContainer,
    reader: &mut File,
    dir_idx: u32,
    dest_dir: &Path,
    rel_prefix: &str,
    depth: usize,
    pkg_kind: NupPackageKind,
    stage: &str,
    verify_hashes: bool,
    cancelled: &AtomicBool,
    buf: &mut [u8],
    completed_files: &mut usize,
    total_files: usize,
    last_progress: &mut Instant,
    part: &mut PartitionLogState,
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

    let dir = &container.dirs[dir_idx as usize];
    let start = dir.first_child as usize;
    let end = start + dir.child_count as usize;
    let dir_count = container.dirs.len() as u32;

    for &child in &container.children[start..end] {
        if cancelled.load(Ordering::SeqCst) {
            return Err("Extraction cancelled.".to_string());
        }
        if child < dir_count {
            let sub = &container.dirs[child as usize];
            let safe = checked_name(&sub.name)?;
            let sub_rel = if rel_prefix.is_empty() {
                safe.to_string()
            } else {
                format!("{rel_prefix}/{safe}")
            };
            let sub_path = dest_dir.join(safe);
            fs::create_dir_all(&sub_path)
                .map_err(|e| format!("Failed to create directory {}: {e}", sub_path.display()))?;

            if depth == 0 {
                let sub_stage = if pkg_kind == NupPackageKind::Addon {
                    "Extracting DLC…"
                } else if safe == "exefs" {
                    "Extracting ExeFS…"
                } else if safe == "romfs" {
                    "Extracting RomFS…"
                } else {
                    stage
                };
                let (sub_files, sub_bytes, _) = container.count_tree_stats(child);
                log(format!(
                    "  [{sub_rel}] {sub_files} files ({})",
                    format_size(sub_bytes)
                ));
                let mut sub_part = PartitionLogState {
                    name: sub_rel.clone(),
                    total_files: sub_files,
                    total_bytes: sub_bytes,
                    done_files: 0,
                    done_bytes: 0,
                    next_percent_milestone: 10,
                    verbose_files: sub_files <= 32,
                };
                extract_dir_recursive(
                    container,
                    reader,
                    child,
                    &sub_path,
                    &sub_rel,
                    depth + 1,
                    pkg_kind,
                    sub_stage,
                    verify_hashes,
                    cancelled,
                    buf,
                    completed_files,
                    total_files,
                    last_progress,
                    &mut sub_part,
                    log,
                    progress,
                )?;
                if !sub_part.verbose_files && sub_part.total_files > 0 {
                    let hash_desc = if verify_hashes { ", sha256 ok" } else { "" };
                    log(format!(
                        "  [{}] done · {} files ({}{hash_desc})",
                        sub_part.name,
                        sub_part.done_files,
                        format_size(sub_part.done_bytes),
                    ));
                }
            } else {
                extract_dir_recursive(
                    container,
                    reader,
                    child,
                    &sub_path,
                    &sub_rel,
                    depth + 1,
                    pkg_kind,
                    stage,
                    verify_hashes,
                    cancelled,
                    buf,
                    completed_files,
                    total_files,
                    last_progress,
                    part,
                    log,
                    progress,
                )?;
            }
        } else {
            let file_node = &container.files[(child - dir_count) as usize];
            let safe = checked_name(&file_node.name)?;
            let rel_path = if rel_prefix.is_empty() {
                safe.to_string()
            } else {
                format!("{rel_prefix}/{safe}")
            };
            let out_path = dest_dir.join(safe);
            if total_files <= 100
                || *completed_files == 0
                || last_progress.elapsed() >= Duration::from_millis(50)
            {
                *last_progress = Instant::now();
                progress(ProgressEvent::determinate(
                    stage,
                    *completed_files,
                    total_files,
                    &rel_path,
                    0,
                ));
            }
            extract_file(
                reader,
                file_node,
                &out_path,
                verify_hashes,
                cancelled,
                buf,
                |written| {
                    if last_progress.elapsed() >= Duration::from_millis(50) {
                        *last_progress = Instant::now();
                        progress(ProgressEvent::determinate(
                            stage,
                            *completed_files,
                            total_files,
                            &rel_path,
                            written,
                        ));
                    }
                },
            )?;
            *completed_files += 1;
            part.done_files += 1;
            part.done_bytes = part.done_bytes.saturating_add(file_node.size);

            if depth == 0 || part.verbose_files {
                let codec_desc = if file_node.size == 0 {
                    "empty, 0 B".to_string()
                } else {
                    match file_node.codec {
                        NupCodec::Raw => format!("raw, {}", format_size(file_node.size)),
                        NupCodec::Zstd => format!(
                            "zstd {} -> {}",
                            format_size(file_node.extent_size),
                            format_size(file_node.size)
                        ),
                    }
                };
                let hash_desc = if verify_hashes { ", sha256 ok" } else { "" };
                log(format!("    {rel_path} ({codec_desc}{hash_desc})"));
            } else if let Some(pct) = (part.done_files * 100).checked_div(part.total_files)
                && pct >= part.next_percent_milestone
                && part.next_percent_milestone < 100
            {
                log(format!(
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

fn extract_file<F: FnMut(u64)>(
    reader: &mut File,
    node: &FileNode,
    out_path: &Path,
    verify_hashes: bool,
    cancelled: &AtomicBool,
    buf: &mut [u8],
    mut on_bytes: F,
) -> Result<(), String> {
    if node.size == 0 {
        let f = File::create(out_path)
            .map_err(|e| format!("Failed to create {}: {e}", out_path.display()))?;
        drop(f);
        if verify_hashes {
            let empty_hash: [u8; 32] = Sha256::digest([]).into();
            if empty_hash != node.sha256 {
                return Err(format!("SHA-256 mismatch for empty file {}", node.name));
            }
        }
        return Ok(());
    }

    reader
        .seek(SeekFrom::Start(node.extent_offset))
        .map_err(|e| format!("Failed to seek to extent for {}: {e}", node.name))?;

    let out_file = File::create(out_path)
        .map_err(|e| format!("Failed to create {}: {e}", out_path.display()))?;
    let mut writer = BufWriter::with_capacity(IO_CHUNK_SIZE, out_file);
    let mut hasher = verify_hashes.then(Sha256::new);

    let written = match node.codec {
        NupCodec::Raw => {
            let mut remaining = node.extent_size;
            let mut total_written = 0u64;
            while remaining > 0 {
                if cancelled.load(Ordering::SeqCst) {
                    return Err("Extraction cancelled.".to_string());
                }
                let to_read = (remaining as usize).min(buf.len());
                reader
                    .read_exact(&mut buf[..to_read])
                    .map_err(|e| format!("Failed to read {}: {e}", node.name))?;
                writer
                    .write_all(&buf[..to_read])
                    .map_err(|e| format!("Failed to write {}: {e}", out_path.display()))?;
                if let Some(ref mut h) = hasher {
                    h.update(&buf[..to_read]);
                }
                remaining -= to_read as u64;
                total_written += to_read as u64;
                on_bytes(total_written);
            }
            total_written
        }
        NupCodec::Zstd => {
            let limited = reader.take(node.extent_size);
            let mut decoder = zstd::stream::read::Decoder::new(limited)
                .map_err(|e| format!("Failed to initialize Zstd decoder for {}: {e}", node.name))?;
            let mut total_written = 0u64;
            loop {
                if cancelled.load(Ordering::SeqCst) {
                    return Err("Extraction cancelled.".to_string());
                }
                let n = decoder
                    .read(buf)
                    .map_err(|e| format!("Zstd decompression failed for {}: {e}", node.name))?;
                if n == 0 {
                    break;
                }
                total_written = total_written
                    .checked_add(n as u64)
                    .ok_or_else(|| format!("Decompressed size overflow for {}", node.name))?;
                if total_written > node.size {
                    return Err(format!(
                        "Zstd stream for {} exceeded declared size ({} bytes).",
                        node.name, node.size
                    ));
                }
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| format!("Failed to write {}: {e}", out_path.display()))?;
                if let Some(ref mut h) = hasher {
                    h.update(&buf[..n]);
                }
                on_bytes(total_written);
            }
            total_written
        }
    };

    writer
        .flush()
        .map_err(|e| format!("Failed to flush {}: {e}", out_path.display()))?;

    if written != node.size {
        return Err(format!(
            "Size mismatch for {}: expected {} bytes, got {written} bytes.",
            node.name, node.size
        ));
    }

    if let Some(h) = hasher {
        let actual: [u8; 32] = h.finalize().into();
        if actual != node.sha256 {
            return Err(format!(
                "SHA-256 mismatch for {} (corrupted file content).",
                node.name
            ));
        }
    }

    Ok(())
}

fn parse_tlv_metadata(data: &[u8]) -> NupPackageMetadata {
    let mut meta = NupPackageMetadata::default();
    let mut offset = 0usize;
    while offset + 8 <= data.len() {
        let tlv_type = read_u16_le(data, offset);
        let tlv_size = read_u32_le(data, offset + 4) as usize;
        offset += 8;
        if tlv_size > data.len() - offset {
            break;
        }
        let payload = &data[offset..offset + tlv_size];
        offset += tlv_size;

        let parse_utf8 = |bytes: &[u8]| -> Option<String> {
            let trimmed = bytes.strip_suffix(b"\0").unwrap_or(bytes);
            let s = std::str::from_utf8(trimmed).ok()?.trim();
            (!s.is_empty()).then(|| s.to_string())
        };

        match tlv_type {
            TLV_DISPLAY_VERSION => meta.display_version = parse_utf8(payload),
            TLV_TITLE_NAME => meta.title_name = parse_utf8(payload),
            TLV_PUBLISHER => meta.publisher = parse_utf8(payload),
            _ => {}
        }
    }
    meta
}

fn read_pool_string(pool: &[u8], offset: usize, len: usize) -> Result<String, String> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| "string pool offset overflow".to_string())?;
    if end > pool.len() {
        return Err(format!(
            "string range [{}..{end}) exceeds string pool size {}",
            offset,
            pool.len()
        ));
    }
    std::str::from_utf8(&pool[offset..end])
        .map(|s| s.to_string())
        .map_err(|e| format!("invalid UTF-8 string in TOC: {e}"))
}

pub(crate) fn format_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_uuid(uuid: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (i, b) in uuid.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn read_u16_le(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(buf[offset..offset + 2].try_into().unwrap())
}

fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn read_u64_le(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(buf[offset..offset + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    struct TestDirSpec {
        name: String,
        children: Vec<TestNodeSpec>,
    }

    enum TestNodeSpec {
        Dir(TestDirSpec),
        File {
            name: String,
            data: Vec<u8>,
            zstd: bool,
        },
    }

    struct TestPkgSpec {
        title_id: u64,
        version: u32,
        kind: u8,
        flags: u8,
        title_name: Option<String>,
        display_version: Option<String>,
        root: TestDirSpec,
    }

    fn build_nup_bytes(packages: &[TestPkgSpec]) -> Vec<u8> {
        let mut string_pool = Vec::<u8>::new();
        let mut add_str = |s: &str| -> (u32, u32) {
            let off = string_pool.len() as u32;
            string_pool.extend_from_slice(s.as_bytes());
            (off, s.len() as u32)
        };

        struct BuiltDir {
            name_off: u32,
            name_len: u32,
            children_indices: Vec<u32>,
        }
        struct BuiltFile {
            name_off: u32,
            name_len: u32,
            size: u64,
            sha256: [u8; 32],
            codec: u8,
            encoded: Vec<u8>,
        }

        let mut dirs: Vec<BuiltDir> = Vec::new();
        let mut files: Vec<BuiltFile> = Vec::new();

        // Two-pass or index placeholder: we'll first assign dir indices, then file indices.
        enum PendingChild {
            Dir(usize),
            File(usize),
        }
        let mut dir_pending: Vec<Vec<PendingChild>> = Vec::new();

        fn collect_dir(
            spec: &TestDirSpec,
            add_str: &mut dyn FnMut(&str) -> (u32, u32),
            dirs: &mut Vec<BuiltDir>,
            dir_pending: &mut Vec<Vec<PendingChild>>,
            files: &mut Vec<BuiltFile>,
        ) -> usize {
            let my_idx = dirs.len();
            let (name_off, name_len) = add_str(&spec.name);
            dirs.push(BuiltDir {
                name_off,
                name_len,
                children_indices: Vec::new(),
            });
            dir_pending.push(Vec::new());

            let mut my_children = Vec::new();
            for child in &spec.children {
                match child {
                    TestNodeSpec::Dir(d) => {
                        let sub_idx = collect_dir(d, add_str, dirs, dir_pending, files);
                        my_children.push(PendingChild::Dir(sub_idx));
                    }
                    TestNodeSpec::File { name, data, zstd } => {
                        let file_idx = files.len();
                        let (foff, flen) = add_str(name);
                        let sha256: [u8; 32] = Sha256::digest(data).into();
                        let (codec, encoded) = if data.is_empty() {
                            (0u8, Vec::new())
                        } else if *zstd {
                            (1u8, zstd::stream::encode_all(data.as_slice(), 1).unwrap())
                        } else {
                            (0u8, data.clone())
                        };
                        files.push(BuiltFile {
                            name_off: foff,
                            name_len: flen,
                            size: data.len() as u64,
                            sha256,
                            codec,
                            encoded,
                        });
                        my_children.push(PendingChild::File(file_idx));
                    }
                }
            }
            dir_pending[my_idx] = my_children;
            my_idx
        }

        let mut pkg_roots = Vec::with_capacity(packages.len());
        for pkg in packages {
            let root_idx = collect_dir(
                &pkg.root,
                &mut add_str,
                &mut dirs,
                &mut dir_pending,
                &mut files,
            );
            pkg_roots.push(root_idx as u32);
        }

        let dir_count = dirs.len();
        let mut children_arr = Vec::<u32>::new();
        for (i, pending) in dir_pending.into_iter().enumerate() {
            let first = children_arr.len() as u32;
            for item in pending {
                match item {
                    PendingChild::Dir(d) => children_arr.push(d as u32),
                    PendingChild::File(f) => children_arr.push((dir_count + f) as u32),
                }
            }
            dirs[i].children_indices = vec![first, (children_arr.len() as u32) - first];
        }

        // Compute TOC size and blob_offset (16-byte aligned)
        let toc_offset = SUPERBLOCK_MIN_SIZE as u64;
        let needed = TOC_HEADER_SIZE
            + packages.len() * PACKAGE_RECORD_SIZE
            + dirs.len() * DIR_RECORD_SIZE
            + files.len() * FILE_RECORD_SIZE;
        let pool_offset = needed + children_arr.len() * 4;
        let toc_size = pool_offset + string_pool.len();
        let blob_offset = (toc_offset as usize + toc_size).div_ceil(16) * 16;

        // Build blob region: first package metadata TLVs, then file extents (each 16-byte aligned)
        let mut blob = Vec::<u8>::new();
        let mut pkg_metas: Vec<(u64, u32)> = Vec::with_capacity(packages.len());
        for pkg in packages {
            let mut tlv = Vec::new();
            if let Some(ref title) = pkg.title_name {
                tlv.extend_from_slice(&TLV_TITLE_NAME.to_le_bytes());
                tlv.extend_from_slice(&0u16.to_le_bytes());
                tlv.extend_from_slice(&(title.len() as u32).to_le_bytes());
                tlv.extend_from_slice(title.as_bytes());
            }
            if let Some(ref dv) = pkg.display_version {
                tlv.extend_from_slice(&TLV_DISPLAY_VERSION.to_le_bytes());
                tlv.extend_from_slice(&0u16.to_le_bytes());
                tlv.extend_from_slice(&(dv.len() as u32).to_le_bytes());
                tlv.extend_from_slice(dv.as_bytes());
            }
            if tlv.is_empty() {
                pkg_metas.push((0, 0));
            } else {
                while blob.len() % 16 != 0 {
                    blob.push(0);
                }
                let off = (blob_offset + blob.len()) as u64;
                let sz = tlv.len() as u32;
                blob.extend_from_slice(&tlv);
                pkg_metas.push((off, sz));
            }
        }

        let mut file_extents: Vec<(u64, u64)> = Vec::with_capacity(files.len());
        for f in &files {
            if f.size == 0 {
                file_extents.push((0, 0));
            } else {
                while blob.len() % 16 != 0 {
                    blob.push(0);
                }
                let off = (blob_offset + blob.len()) as u64;
                let sz = f.encoded.len() as u64;
                blob.extend_from_slice(&f.encoded);
                file_extents.push((off, sz));
            }
        }

        // Build TOC bytes
        let mut toc = Vec::with_capacity(toc_size);
        toc.extend_from_slice(&TOC_MAGIC.to_le_bytes());
        toc.extend_from_slice(&(packages.len() as u32).to_le_bytes());
        toc.extend_from_slice(&(dirs.len() as u64).to_le_bytes());
        toc.extend_from_slice(&(files.len() as u64).to_le_bytes());
        toc.extend_from_slice(&(pool_offset as u64).to_le_bytes());
        toc.extend_from_slice(&(string_pool.len() as u64).to_le_bytes());
        toc.extend_from_slice(&0u64.to_le_bytes()); // reserved

        for (i, pkg) in packages.iter().enumerate() {
            let (meta_off, meta_sz) = pkg_metas[i];
            toc.extend_from_slice(&pkg.title_id.to_le_bytes());
            toc.extend_from_slice(&pkg_roots[i].to_le_bytes());
            toc.extend_from_slice(&NO_DIR_INDEX.to_le_bytes());
            toc.extend_from_slice(&NO_DIR_INDEX.to_le_bytes());
            toc.extend_from_slice(&pkg.version.to_le_bytes());
            toc.push(pkg.kind);
            toc.push(pkg.flags);
            toc.extend_from_slice(&0u16.to_le_bytes());
            toc.extend_from_slice(&0u32.to_le_bytes());
            toc.extend_from_slice(&meta_off.to_le_bytes());
            toc.extend_from_slice(&meta_sz.to_le_bytes());
            toc.extend_from_slice(&[0u8; 20]);
        }

        for d in &dirs {
            toc.extend_from_slice(&d.name_off.to_le_bytes());
            toc.extend_from_slice(&d.name_len.to_le_bytes());
            toc.extend_from_slice(&d.children_indices[0].to_le_bytes());
            toc.extend_from_slice(&d.children_indices[1].to_le_bytes());
            toc.extend_from_slice(&0u64.to_le_bytes());
        }

        for (i, f) in files.iter().enumerate() {
            let (ext_off, ext_sz) = file_extents[i];
            toc.extend_from_slice(&f.name_off.to_le_bytes());
            toc.extend_from_slice(&f.name_len.to_le_bytes());
            toc.extend_from_slice(&f.size.to_le_bytes());
            toc.extend_from_slice(&ext_off.to_le_bytes());
            toc.extend_from_slice(&ext_sz.to_le_bytes());
            toc.extend_from_slice(&f.sha256);
            toc.push(f.codec);
            toc.push(0); // codec_flags
            toc.extend_from_slice(&0u16.to_le_bytes());
            toc.extend_from_slice(&[0u8; 12]);
        }

        for c in &children_arr {
            toc.extend_from_slice(&c.to_le_bytes());
        }
        toc.extend_from_slice(&string_pool);
        assert_eq!(toc.len(), toc_size);

        let toc_sha256: [u8; 32] = Sha256::digest(&toc).into();
        let file_size = (blob_offset + blob.len()) as u64;

        let mut out = Vec::with_capacity(file_size as usize);
        out.extend_from_slice(SUPERBLOCK_MAGIC);
        out.extend_from_slice(&(SUPERBLOCK_MIN_SIZE as u16).to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&toc_offset.to_le_bytes());
        out.extend_from_slice(&(toc_size as u64).to_le_bytes());
        out.extend_from_slice(&toc_sha256);
        out.extend_from_slice(&(blob_offset as u64).to_le_bytes());
        out.extend_from_slice(&file_size.to_le_bytes());
        out.extend_from_slice(&(packages.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // flags
        out.extend_from_slice(&[0x11; 16]); // uuid
        out.extend_from_slice(&[0u8; 32]); // reserved
        assert_eq!(out.len(), SUPERBLOCK_MIN_SIZE);

        out.extend_from_slice(&toc);
        while out.len() < blob_offset {
            out.push(0);
        }
        out.extend_from_slice(&blob);
        assert_eq!(out.len() as u64, file_size);
        out
    }

    fn write_nup(dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.path().join(name);
        fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn test_single_base_bare_extraction() {
        let tmp = TempDir::new().unwrap();
        let nup_bytes = build_nup_bytes(&[TestPkgSpec {
            title_id: 0x0100_1234_5678_0000,
            version: 0,
            kind: 0,
            flags: 0,
            title_name: Some("Test Game".to_string()),
            display_version: Some("1.0.0".to_string()),
            root: TestDirSpec {
                name: String::new(),
                children: vec![
                    TestNodeSpec::Dir(TestDirSpec {
                        name: "exefs".to_string(),
                        children: vec![
                            TestNodeSpec::File {
                                name: "main".to_string(),
                                data: b"ELF-BINARY-CONTENT".to_vec(),
                                zstd: false,
                            },
                            TestNodeSpec::File {
                                name: "empty.bin".to_string(),
                                data: Vec::new(),
                                zstd: false,
                            },
                        ],
                    }),
                    TestNodeSpec::Dir(TestDirSpec {
                        name: "romfs".to_string(),
                        children: vec![TestNodeSpec::Dir(TestDirSpec {
                            name: "data".to_string(),
                            children: vec![TestNodeSpec::File {
                                name: "level1.bin".to_string(),
                                data: vec![0xAB; 64 * 1024],
                                zstd: true,
                            }],
                        })],
                    }),
                ],
            },
        }]);

        let archive = write_nup(&tmp, "game.nup", &nup_bytes);
        assert!(NupContainer::is_nup_file(&archive));

        let container = NupContainer::open(&archive).unwrap();
        assert_eq!(container.packages().len(), 1);
        assert_eq!(
            container.packages()[0].metadata.title_name.as_deref(),
            Some("Test Game")
        );
        assert_eq!(
            container.packages()[0].metadata.display_version.as_deref(),
            Some("1.0.0")
        );

        let out_dir = tmp.path().join("out");
        let cancelled = AtomicBool::new(false);
        let mut logs = Vec::new();
        let mut events = Vec::new();

        extract_nup(
            &archive,
            &out_dir,
            true,
            &cancelled,
            &mut |l| logs.push(l),
            &mut |e| events.push(e),
        )
        .unwrap();

        assert_eq!(
            fs::read(out_dir.join("exefs/main")).unwrap(),
            b"ELF-BINARY-CONTENT"
        );
        assert_eq!(fs::read(out_dir.join("exefs/empty.bin")).unwrap(), b"");
        assert_eq!(
            fs::read(out_dir.join("romfs/data/level1.bin")).unwrap(),
            vec![0xAB; 64 * 1024]
        );
        assert!(
            events
                .iter()
                .any(|e| e.stage == "Complete" && e.total == Some(3))
        );
    }

    #[test]
    fn test_multi_package_and_multi_program_layout() {
        let tmp = TempDir::new().unwrap();
        let nup_bytes = build_nup_bytes(&[
            TestPkgSpec {
                title_id: 0x0100_0000_0001_0000,
                version: 0,
                kind: 0, // Base (launch)
                flags: PKG_FLAG_LAUNCH_PROGRAM,
                title_name: None,
                display_version: None,
                root: TestDirSpec {
                    name: String::new(),
                    children: vec![TestNodeSpec::File {
                        name: "base.txt".to_string(),
                        data: b"base1".to_vec(),
                        zstd: false,
                    }],
                },
            },
            TestPkgSpec {
                title_id: 0x0100_0000_0002_0000,
                version: 0,
                kind: 0, // Second program Base
                flags: 0,
                title_name: None,
                display_version: None,
                root: TestDirSpec {
                    name: String::new(),
                    children: vec![TestNodeSpec::File {
                        name: "prog2.txt".to_string(),
                        data: b"base2".to_vec(),
                        zstd: true,
                    }],
                },
            },
            TestPkgSpec {
                title_id: 0x0100_0000_0001_0000,
                version: 65536,
                kind: 1, // Update for launch program
                flags: 0,
                title_name: None,
                display_version: None,
                root: TestDirSpec {
                    name: String::new(),
                    children: vec![TestNodeSpec::File {
                        name: "upd.txt".to_string(),
                        data: b"upd1".to_vec(),
                        zstd: true,
                    }],
                },
            },
            TestPkgSpec {
                title_id: 0x0100_0000_0002_0000,
                version: 131072,
                kind: 1, // Update for second program
                flags: 0,
                title_name: None,
                display_version: None,
                root: TestDirSpec {
                    name: String::new(),
                    children: vec![TestNodeSpec::File {
                        name: "upd2.txt".to_string(),
                        data: b"upd2".to_vec(),
                        zstd: false,
                    }],
                },
            },
            TestPkgSpec {
                title_id: 0x0100_0000_0001_0001,
                version: 0,
                kind: 2, // Addon (DLC)
                flags: 0,
                title_name: None,
                display_version: None,
                root: TestDirSpec {
                    name: String::new(),
                    children: vec![TestNodeSpec::File {
                        name: "dlc.txt".to_string(),
                        data: b"dlc1".to_vec(),
                        zstd: false,
                    }],
                },
            },
        ]);

        let archive = write_nup(&tmp, "multi.nup", &nup_bytes);
        let out_dir = tmp.path().join("out");
        let cancelled = AtomicBool::new(false);

        extract_nup(
            &archive,
            &out_dir,
            true,
            &cancelled,
            &mut |_| {},
            &mut |_| {},
        )
        .unwrap();

        assert_eq!(fs::read(out_dir.join("base/base.txt")).unwrap(), b"base1");
        assert_eq!(
            fs::read(out_dir.join("programs/0100000000020000/prog2.txt")).unwrap(),
            b"base2"
        );
        assert_eq!(
            fs::read(out_dir.join("updates/65536/upd.txt")).unwrap(),
            b"upd1"
        );
        assert_eq!(
            fs::read(out_dir.join("programs/0100000000020000/updates/131072/upd2.txt")).unwrap(),
            b"upd2"
        );
        assert_eq!(
            fs::read(out_dir.join("dlc/0100000000010001/0/dlc.txt")).unwrap(),
            b"dlc1"
        );
    }

    #[test]
    fn test_corruption_detection() {
        let tmp = TempDir::new().unwrap();
        let valid = build_nup_bytes(&[TestPkgSpec {
            title_id: 0x0100_0000_0001_0000,
            version: 0,
            kind: 0,
            flags: 0,
            title_name: None,
            display_version: None,
            root: TestDirSpec {
                name: String::new(),
                children: vec![TestNodeSpec::File {
                    name: "hello.bin".to_string(),
                    data: b"hello world payload".to_vec(),
                    zstd: false,
                }],
            },
        }]);

        // 1. Bad magic
        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        let p = write_nup(&tmp, "bad_magic.nup", &bad_magic);
        assert!(!NupContainer::is_nup_file(&p));
        assert!(NupContainer::open(&p).is_err());

        // 2. Wrong file_size
        let mut bad_size = valid.clone();
        bad_size.push(0);
        let p = write_nup(&tmp, "bad_size.nup", &bad_size);
        assert!(NupContainer::open(&p).unwrap_err().contains("file_size"));

        // 3. Unaligned blob_offset
        let mut bad_align = valid.clone();
        let cur_blob = read_u64_le(&bad_align, 0x38);
        bad_align[0x38..0x40].copy_from_slice(&(cur_blob + 1).to_le_bytes());
        let p = write_nup(&tmp, "bad_align.nup", &bad_align);
        assert!(NupContainer::open(&p).unwrap_err().contains("blob_offset"));

        // 4. Tampered TOC (SHA-256 mismatch)
        let mut bad_toc = valid.clone();
        bad_toc[SUPERBLOCK_MIN_SIZE + 0x28] ^= 0xFF;
        let p = write_nup(&tmp, "bad_toc.nup", &bad_toc);
        assert!(NupContainer::open(&p).unwrap_err().contains("SHA-256"));

        // 5. Tampered file payload (per-file SHA-256 mismatch)
        let mut bad_payload = valid.clone();
        let last = bad_payload.len() - 1;
        bad_payload[last] ^= 0xFF;
        let p = write_nup(&tmp, "bad_payload.nup", &bad_payload);
        let out = tmp.path().join("out_bad_payload");
        let cancelled = AtomicBool::new(false);
        let err = extract_nup(&p, &out, true, &cancelled, &mut |_| {}, &mut |_| {}).unwrap_err();
        assert!(err.contains("SHA-256"));
        // Partial output should be cleaned up
        assert!(!out.exists());
    }

    #[test]
    fn test_zstd_size_mismatch_rejected() {
        let tmp = TempDir::new().unwrap();
        let mut bytes = build_nup_bytes(&[TestPkgSpec {
            title_id: 0x0100_0000_0001_0000,
            version: 0,
            kind: 0,
            flags: 0,
            title_name: None,
            display_version: None,
            root: TestDirSpec {
                name: String::new(),
                children: vec![TestNodeSpec::File {
                    name: "data.bin".to_string(),
                    data: vec![0x42; 4096],
                    zstd: true,
                }],
            },
        }]);

        // Corrupt the declared uncompressed size in FileRecord (and recompute TOC SHA-256)
        let toc_offset = read_u64_le(&bytes, 0x08) as usize;
        let toc_size = read_u64_le(&bytes, 0x10) as usize;
        let file_rec_off = toc_offset + TOC_HEADER_SIZE + PACKAGE_RECORD_SIZE + DIR_RECORD_SIZE;
        // Declared size smaller than actual decompressed stream
        bytes[file_rec_off + 0x08..file_rec_off + 0x10].copy_from_slice(&1024u64.to_le_bytes());
        let new_hash: [u8; 32] = Sha256::digest(&bytes[toc_offset..toc_offset + toc_size]).into();
        bytes[0x18..0x38].copy_from_slice(&new_hash);

        let p = write_nup(&tmp, "oversized_zstd.nup", &bytes);
        let out = tmp.path().join("out_zstd");
        let cancelled = AtomicBool::new(false);
        let err = extract_nup(&p, &out, false, &cancelled, &mut |_| {}, &mut |_| {}).unwrap_err();
        assert!(err.contains("exceeded declared size"));
        assert!(!out.exists());
    }

    #[test]
    fn test_path_traversal_and_unsafe_names_rejected() {
        for bad in [
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            "C:foo",
            "bad\0name",
        ] {
            assert!(
                checked_name(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
        assert!(checked_name("normal_file.bin").is_ok());

        let tmp = TempDir::new().unwrap();
        let bytes = build_nup_bytes(&[TestPkgSpec {
            title_id: 0x0100_0000_0001_0000,
            version: 0,
            kind: 0,
            flags: 0,
            title_name: None,
            display_version: None,
            root: TestDirSpec {
                name: String::new(),
                children: vec![TestNodeSpec::File {
                    name: "../evil.txt".to_string(),
                    data: b"nope".to_vec(),
                    zstd: false,
                }],
            },
        }]);
        let p = write_nup(&tmp, "traversal.nup", &bytes);
        assert!(NupContainer::open(&p).is_err());
    }

    #[test]
    fn test_dir_cycle_and_max_depth_rejected() {
        let tmp = TempDir::new().unwrap();
        // Build a 2-dir NUP where root -> sub, then mutate sub's child to point back to root (0)
        let mut bytes = build_nup_bytes(&[TestPkgSpec {
            title_id: 0x0100_0000_0001_0000,
            version: 0,
            kind: 0,
            flags: 0,
            title_name: None,
            display_version: None,
            root: TestDirSpec {
                name: String::new(),
                children: vec![TestNodeSpec::Dir(TestDirSpec {
                    name: "sub".to_string(),
                    children: vec![TestNodeSpec::File {
                        name: "x".to_string(),
                        data: b"x".to_vec(),
                        zstd: false,
                    }],
                })],
            },
        }]);

        let toc_offset = read_u64_le(&bytes, 0x08) as usize;
        let toc_size = read_u64_le(&bytes, 0x10) as usize;
        let children_off = toc_offset
            + TOC_HEADER_SIZE
            + PACKAGE_RECORD_SIZE
            + 2 * DIR_RECORD_SIZE
            + FILE_RECORD_SIZE;
        // children[0] = 1 (sub), children[1] = 2 (file "x") -> change children[1] to 0 (root)
        bytes[children_off + 4..children_off + 8].copy_from_slice(&0u32.to_le_bytes());
        let new_hash: [u8; 32] = Sha256::digest(&bytes[toc_offset..toc_offset + toc_size]).into();
        bytes[0x18..0x38].copy_from_slice(&new_hash);

        let p = write_nup(&tmp, "cycle.nup", &bytes);
        assert!(NupContainer::open(&p).unwrap_err().contains("cycle"));

        // Max depth > 128
        let mut deep = TestDirSpec {
            name: "leaf".to_string(),
            children: vec![],
        };
        for i in 0..130 {
            deep = TestDirSpec {
                name: format!("d{i}"),
                children: vec![TestNodeSpec::Dir(deep)],
            };
        }
        let deep_bytes = build_nup_bytes(&[TestPkgSpec {
            title_id: 0x0100_0000_0001_0000,
            version: 0,
            kind: 0,
            flags: 0,
            title_name: None,
            display_version: None,
            root: TestDirSpec {
                name: String::new(),
                children: vec![TestNodeSpec::Dir(deep)],
            },
        }]);
        let p_deep = write_nup(&tmp, "deep.nup", &deep_bytes);
        assert!(
            NupContainer::open(&p_deep)
                .unwrap_err()
                .contains("maximum depth")
        );
    }

    #[test]
    fn test_nonempty_output_rejected_and_preserved() {
        let tmp = TempDir::new().unwrap();
        let bytes = build_nup_bytes(&[TestPkgSpec {
            title_id: 0x0100_0000_0001_0000,
            version: 0,
            kind: 0,
            flags: 0,
            title_name: None,
            display_version: None,
            root: TestDirSpec {
                name: String::new(),
                children: vec![TestNodeSpec::File {
                    name: "a.bin".to_string(),
                    data: b"abc".to_vec(),
                    zstd: false,
                }],
            },
        }]);
        let p = write_nup(&tmp, "game.nup", &bytes);
        let out = tmp.path().join("nonempty");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("keep.txt"), b"important").unwrap();

        let cancelled = AtomicBool::new(false);
        let err = extract_nup(&p, &out, true, &cancelled, &mut |_| {}, &mut |_| {}).unwrap_err();
        assert!(err.contains("empty output folder"));
        assert_eq!(fs::read(out.join("keep.txt")).unwrap(), b"important");
    }

    #[test]
    fn test_cancellation_cleans_up_partial_output() {
        let tmp = TempDir::new().unwrap();
        let bytes = build_nup_bytes(&[TestPkgSpec {
            title_id: 0x0100_0000_0001_0000,
            version: 0,
            kind: 0,
            flags: 0,
            title_name: None,
            display_version: None,
            root: TestDirSpec {
                name: String::new(),
                children: vec![
                    TestNodeSpec::File {
                        name: "first.bin".to_string(),
                        data: vec![1u8; 4096],
                        zstd: false,
                    },
                    TestNodeSpec::File {
                        name: "second.bin".to_string(),
                        data: vec![2u8; 4096],
                        zstd: false,
                    },
                ],
            },
        }]);
        let p = write_nup(&tmp, "cancel.nup", &bytes);
        let out = tmp.path().join("out_cancel");
        let cancelled = AtomicBool::new(false);

        let mut seen = 0usize;
        let err = extract_nup(&p, &out, true, &cancelled, &mut |_| {}, &mut |ev| {
            if ev.current == "second.bin" {
                cancelled.store(true, Ordering::SeqCst);
            }
            seen += 1;
        })
        .unwrap_err();
        assert!(err.contains("cancelled"));
        assert!(seen > 0);
        assert!(!out.exists());
    }

    #[test]
    fn test_dag_and_duplicate_names_rejected() {
        let tmp = TempDir::new().unwrap();

        // 1. Duplicate sibling file names in the same directory
        let dup_bytes = build_nup_bytes(&[TestPkgSpec {
            title_id: 0x0100_0000_0001_0000,
            version: 0,
            kind: 0,
            flags: 0,
            title_name: None,
            display_version: None,
            root: TestDirSpec {
                name: String::new(),
                children: vec![
                    TestNodeSpec::File {
                        name: "same.bin".to_string(),
                        data: b"first".to_vec(),
                        zstd: false,
                    },
                    TestNodeSpec::File {
                        name: "same.bin".to_string(),
                        data: b"second".to_vec(),
                        zstd: false,
                    },
                ],
            },
        }]);
        let p_dup = write_nup(&tmp, "dup.nup", &dup_bytes);
        assert!(
            NupContainer::open(&p_dup)
                .unwrap_err()
                .contains("Duplicate")
        );

        // 2. Diamond DAG: root -> [a, b], where both a and b point to the same child dir
        let mut dag_bytes = build_nup_bytes(&[TestPkgSpec {
            title_id: 0x0100_0000_0001_0000,
            version: 0,
            kind: 0,
            flags: 0,
            title_name: None,
            display_version: None,
            root: TestDirSpec {
                name: String::new(),
                children: vec![
                    TestNodeSpec::Dir(TestDirSpec {
                        name: "a".to_string(),
                        children: vec![TestNodeSpec::Dir(TestDirSpec {
                            name: "shared".to_string(),
                            children: vec![],
                        })],
                    }),
                    TestNodeSpec::Dir(TestDirSpec {
                        name: "b".to_string(),
                        children: vec![TestNodeSpec::Dir(TestDirSpec {
                            name: "other".to_string(),
                            children: vec![],
                        })],
                    }),
                ],
            },
        }]);
        // dirs: 0=root, 1=a, 2=shared, 3=b, 4=other
        // children: [1, 3, 2, 4] -> mutate children[3] (b's child) from 4 to 2 (shared)
        let toc_offset = read_u64_le(&dag_bytes, 0x08) as usize;
        let toc_size = read_u64_le(&dag_bytes, 0x10) as usize;
        let children_off = toc_offset + TOC_HEADER_SIZE + PACKAGE_RECORD_SIZE + 5 * DIR_RECORD_SIZE;
        dag_bytes[children_off + 12..children_off + 16].copy_from_slice(&2u32.to_le_bytes());
        let new_hash: [u8; 32] =
            Sha256::digest(&dag_bytes[toc_offset..toc_offset + toc_size]).into();
        dag_bytes[0x18..0x38].copy_from_slice(&new_hash);

        let p_dag = write_nup(&tmp, "dag.nup", &dag_bytes);
        assert!(
            NupContainer::open(&p_dag)
                .unwrap_err()
                .contains("referenced multiple times")
        );
    }

    #[test]
    fn test_extract_nups_multi_archive_and_completion_event() {
        let tmp = TempDir::new().unwrap();
        let make_bytes = |name: &str, content: &[u8]| {
            build_nup_bytes(&[TestPkgSpec {
                title_id: 0x0100_0000_0001_0000,
                version: 0,
                kind: 0,
                flags: 0,
                title_name: None,
                display_version: None,
                root: TestDirSpec {
                    name: String::new(),
                    children: vec![TestNodeSpec::File {
                        name: name.to_string(),
                        data: content.to_vec(),
                        zstd: false,
                    }],
                },
            }])
        };

        let dir_a = tmp.path().join("a");
        let dir_b = tmp.path().join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let nup_a = dir_a.join("game.nup");
        let nup_b = dir_b.join("game.nup");
        fs::write(&nup_a, make_bytes("one.bin", b"alpha")).unwrap();
        fs::write(&nup_b, make_bytes("two.bin", b"beta")).unwrap();

        let out_dir = tmp.path().join("out_multi");
        let cancelled = AtomicBool::new(false);
        let mut logs = Vec::new();
        let mut events = Vec::new();

        extract_nups(
            &[nup_a, nup_b],
            &out_dir,
            true,
            &cancelled,
            &mut |l| logs.push(l),
            &mut |e| events.push(e),
        )
        .unwrap();

        assert_eq!(fs::read(out_dir.join("game/one.bin")).unwrap(), b"alpha");
        assert_eq!(fs::read(out_dir.join("game-2/two.bin")).unwrap(), b"beta");

        let complete_events: Vec<_> = events.iter().filter(|e| e.stage == "Complete").collect();
        assert_eq!(complete_events.len(), 1);
        assert_eq!(complete_events[0].completed, 2);
        assert_eq!(complete_events[0].total, Some(2));
        assert_eq!(logs.iter().filter(|l| l.starts_with("Done.")).count(), 1);
    }

    #[test]
    fn test_metadata_between_toc_and_blob_offset() {
        let tmp = TempDir::new().unwrap();
        // Start from a valid NUP with metadata, then relocate metadata between TOC and blob_offset
        // (matching real-world NUP archives where package TLVs precede the 16-byte-aligned blob region).
        let mut bytes = build_nup_bytes(&[TestPkgSpec {
            title_id: 0x0400_A3A0_1EE4_C000,
            version: 0,
            kind: 0,
            flags: 0,
            title_name: Some("Pokemon Pokopia".to_string()),
            display_version: Some("2.0.1".to_string()),
            root: TestDirSpec {
                name: String::new(),
                children: vec![TestNodeSpec::File {
                    name: "main".to_string(),
                    data: b"payload".to_vec(),
                    zstd: false,
                }],
            },
        }]);

        let toc_offset = read_u64_le(&bytes, 0x08) as usize;
        let toc_size = read_u64_le(&bytes, 0x10) as usize;
        let pkg_rec_off = toc_offset + TOC_HEADER_SIZE;
        let file_rec_off = pkg_rec_off + PACKAGE_RECORD_SIZE + DIR_RECORD_SIZE;
        let old_meta_off = read_u64_le(&bytes, pkg_rec_off + 0x20);
        let old_file_off = read_u64_le(&bytes, file_rec_off + 0x10);

        // Move blob_offset forward to the first file extent so metadata sits in [toc_end .. blob_offset).
        assert!(old_meta_off >= (toc_offset + toc_size) as u64);
        assert!(old_file_off > old_meta_off);
        bytes[0x38..0x40].copy_from_slice(&old_file_off.to_le_bytes());

        let p = write_nup(&tmp, "meta_before_blob.nup", &bytes);
        let container = NupContainer::open(&p).unwrap();
        assert_eq!(
            container.packages()[0].metadata.title_name.as_deref(),
            Some("Pokemon Pokopia")
        );
        assert_eq!(
            container.packages()[0].metadata.display_version.as_deref(),
            Some("2.0.1")
        );

        // Metadata overlapping the TOC must still be rejected.
        let mut bad_overlap = bytes.clone();
        let bad_off = (toc_offset + toc_size - 4) as u64;
        bad_overlap[pkg_rec_off + 0x20..pkg_rec_off + 0x28].copy_from_slice(&bad_off.to_le_bytes());
        let new_hash: [u8; 32] =
            Sha256::digest(&bad_overlap[toc_offset..toc_offset + toc_size]).into();
        bad_overlap[0x18..0x38].copy_from_slice(&new_hash);
        let p_bad = write_nup(&tmp, "meta_overlaps_toc.nup", &bad_overlap);
        assert!(
            NupContainer::open(&p_bad)
                .unwrap_err()
                .contains("metadata range out of bounds")
        );
    }
}
