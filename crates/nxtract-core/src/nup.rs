use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::extractor::ProgressEvent;
pub(crate) use crate::switch::io::format_size;
use crate::switch::io::{Bin, BoolErr, PartitionLog, StrErr};

const SUPERBLOCK_MIN_SIZE: usize = 0x80;
const TOC_MAGIC: u32 = 0x0143_4F54;
const NO_DIR_INDEX: u32 = u32::MAX;
const IO_CHUNK_SIZE: usize = 256 * 1024;
const FLAG_STANDALONE_UPDATE: u8 = 1;
const FLAG_LAUNCH_PROGRAM: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NupPackageKind {
    Base,
    Update,
    Addon,
}

impl NupPackageKind {
    fn from_u8(value: u8) -> Result<Self, String> {
        [Self::Base, Self::Update, Self::Addon]
            .get(value as usize)
            .copied()
            .ctx("Unsupported NUP package kind")
    }

    pub fn label(self) -> &'static str {
        ["Base", "Update", "DLC"][self as usize]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NupCodec {
    Raw,
    Zstd,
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
        (self.flags & FLAG_STANDALONE_UPDATE) != 0
    }

    pub fn launch_program(&self) -> bool {
        (self.flags & FLAG_LAUNCH_PROGRAM) != 0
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
    pub fn is_nup_file(path: &Path) -> bool {
        let mut magic = [0u8; 4];
        File::open(path)
            .is_ok_and(|mut file| file.read_exact(&mut magic).is_ok() && &magic == b"NUP\x01")
    }

    pub fn open(path: &Path) -> Result<Self, String> {
        let mut file =
            File::open(path).map_err(|err| format!("Failed to open {}: {err}", path.display()))?;
        let actual_size = file.metadata().ctx("stat")?.len();
        (actual_size >= SUPERBLOCK_MIN_SIZE as u64).or_err("Invalid NUP file (too small)")?;

        let mut superblock = [0u8; SUPERBLOCK_MIN_SIZE];
        file.read_exact(&mut superblock).ctx("read superblock")?;
        let mut reader = Bin::new(&superblock);
        reader.magic(b"NUP\x01", "Invalid NUP magic")?;
        let (header_size, header_version, toc_offset, toc_size) =
            (reader.u16()?, reader.u16()?, reader.u64()?, reader.u64()?);
        let (toc_sha256, blob_offset, file_size) =
            (reader.arr::<32>()?, reader.u64()?, reader.u64()?);
        let (sb_pkg_count, flags, uuid) = (reader.u32()?, reader.u32()?, reader.arr::<16>()?);

        (header_size as usize >= SUPERBLOCK_MIN_SIZE && header_version == 1)
            .or_err("Invalid NUP superblock header")?;
        (file_size == actual_size).or_err("NUP file_size mismatch")?;
        (blob_offset <= file_size && blob_offset.is_multiple_of(16))
            .or_err("Invalid NUP blob_offset")?;
        (toc_offset >= header_size as u64 && toc_offset <= blob_offset)
            .or_err("Invalid NUP toc_offset")?;
        ((0x30..=blob_offset - toc_offset).contains(&toc_size) && toc_size <= 256 << 20)
            .or_err("Invalid NUP toc_size")?;
        (sb_pkg_count > 0 && flags == 0).or_err("Invalid NUP superblock package_count/flags")?;

        let toc_end = toc_offset + toc_size;
        let mut toc = vec![0u8; usize::try_from(toc_size).ctx("NUP TOC too large")?];
        file.seek(SeekFrom::Start(toc_offset))
            .and_then(|_| file.read_exact(&mut toc))
            .ctx("read TOC")?;
        (Sha256::digest(&toc).as_slice() == toc_sha256)
            .or_err("NUP TOC SHA-256 verification failed")?;

        let mut toc_reader = Bin::new(&toc);
        let (toc_magic, toc_pkg_count) = (toc_reader.u32()?, toc_reader.u32()?);
        let [
            dir_count_u64,
            file_count_u64,
            pool_offset_u64,
            pool_size_u64,
            _,
        ] = toc_reader.u64s()?;
        (toc_magic == TOC_MAGIC && toc_pkg_count > 0 && toc_pkg_count == sb_pkg_count)
            .or_err("Invalid NUP TOC header")?;
        (dir_count_u64 <= (toc.len() / 0x18) as u64 && file_count_u64 <= (toc.len() / 0x50) as u64)
            .or_err("Invalid NUP counts")?;
        let (pkg_count, dir_count, file_count) = (
            toc_pkg_count as usize,
            dir_count_u64 as usize,
            file_count_u64 as usize,
        );
        let tables_end =
            0x30u64 + pkg_count as u64 * 0x40 + dir_count_u64 * 0x18 + file_count_u64 * 0x50;
        (pool_offset_u64 >= tables_end
            && pool_offset_u64 <= toc.len() as u64
            && (pool_offset_u64 - tables_end).is_multiple_of(4))
        .or_err("Invalid NUP pool_offset")?;
        (pool_size_u64 <= toc.len() as u64 - pool_offset_u64).or_err("Invalid NUP pool_size")?;
        let pool_offset = pool_offset_u64 as usize;
        let string_pool = &toc[pool_offset..pool_offset + pool_size_u64 as usize];

        let opt_dir = |raw: u32| -> Result<Option<u32>, String> {
            if raw == NO_DIR_INDEX {
                Ok(None)
            } else {
                ((raw as usize) < dir_count).or_err("NUP dir index OOB")?;
                Ok(Some(raw))
            }
        };

        let mut packages = Vec::with_capacity(pkg_count);
        for _ in 0..pkg_count {
            let mut rec = Bin::new(toc_reader.take(0x40)?);
            let title_id = rec.u64()?;
            let [root_dir, exefs_raw, romfs_raw, version] = rec.u32s()?;
            let (kind, pkg_flags) = (NupPackageKind::from_u8(rec.u8()?)?, rec.u8()?);
            rec.take(6)?;
            let (meta_offset, meta_size) = (rec.u64()?, rec.u32()?);
            ((root_dir as usize) < dir_count && (pkg_flags & !7) == 0)
                .or_err("Invalid NUP package record")?;
            let (exefs_dir, romfs_dir) = (opt_dir(exefs_raw)?, opt_dir(romfs_raw)?);
            let metadata = if meta_size > 0 {
                (meta_size <= 16 << 20
                    && meta_offset >= toc_end
                    && meta_offset <= file_size
                    && meta_size as u64 <= file_size - meta_offset)
                    .or_err("NUP metadata OOB")?;
                let mut meta_bytes = vec![0u8; meta_size as usize];
                file.seek(SeekFrom::Start(meta_offset))
                    .and_then(|_| file.read_exact(&mut meta_bytes))
                    .ctx("read meta")?;
                parse_tlv(&meta_bytes)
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

        let mut dirs = Vec::with_capacity(dir_count);
        for _ in 0..dir_count {
            let [name_offset, name_len, first_child, child_count] =
                Bin::new(toc_reader.take(0x18)?).u32s()?;
            dirs.push(DirNode {
                name: pool_str(string_pool, name_offset as usize, name_len as usize)?,
                first_child,
                child_count,
            });
        }

        let mut files = Vec::with_capacity(file_count);
        for _ in 0..file_count {
            let mut rec = Bin::new(toc_reader.take(0x50)?);
            let [name_offset, name_len] = rec.u32s()?;
            let [size, extent_offset, extent_size] = rec.u64s()?;
            let sha256 = rec.arr()?;
            let codec = match rec.u8()? {
                0 => NupCodec::Raw,
                1 => NupCodec::Zstd,
                value => return Err(format!("Unsupported NUP codec: {value}")),
            };
            (rec.u8()? == 0).or_err("Unsupported NUP codec_flags")?;
            if size == 0 {
                (extent_offset == 0 && extent_size == 0)
                    .or_err("Empty NUP file has non-zero extent")?;
            } else {
                (extent_offset >= blob_offset
                    && extent_offset.is_multiple_of(16)
                    && extent_offset <= file_size)
                    .or_err("Invalid NUP extent_offset")?;
                (extent_size > 0 && extent_size <= file_size - extent_offset)
                    .or_err("Invalid NUP extent_size")?;
                (codec != NupCodec::Raw || extent_size == size)
                    .or_err("Raw NUP extent_size != size")?;
            }
            let name = pool_str(string_pool, name_offset as usize, name_len as usize)?;
            checked_name(&name)?;
            files.push(FileNode {
                name,
                size,
                extent_offset,
                extent_size,
                sha256,
                codec,
            });
        }

        let child_count = (pool_offset - (toc.len() - toc_reader.0.len())) / 4;
        let total_nodes = dir_count as u64 + file_count as u64;
        let mut children = Vec::with_capacity(child_count);
        for _ in 0..child_count {
            let child = toc_reader.u32()?;
            ((child as u64) < total_nodes).or_err("NUP child index OOB")?;
            children.push(child);
        }
        for dir in &dirs {
            (dir.first_child as u64)
                .checked_add(dir.child_count as u64)
                .filter(|&end| end <= children.len() as u64)
                .ctx("NUP dir child range OOB")?;
        }

        let container = Self {
            file_size,
            uuid,
            packages,
            dirs,
            files,
            children,
        };
        for pkg in &container.packages {
            container.validate_tree(
                pkg.root_dir,
                0,
                true,
                &mut HashSet::new(),
                &mut HashSet::new(),
            )?;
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

    fn validate_tree(
        &self,
        dir_idx: u32,
        depth: usize,
        is_root: bool,
        active: &mut HashSet<u32>,
        visited: &mut HashSet<u32>,
    ) -> Result<(), String> {
        (depth <= 128).or_err("NUP directory tree exceeds maximum depth")?;
        active
            .insert(dir_idx)
            .or_err("NUP directory cycle detected")?;
        visited
            .insert(dir_idx)
            .or_err("NUP directory referenced multiple times")?;
        let dir = &self.dirs[dir_idx as usize];
        if !is_root {
            checked_name(&dir.name)?;
        }
        let start = dir.first_child as usize;
        let end = (dir.first_child + dir.child_count) as usize;
        let dir_count = self.dirs.len() as u32;
        let mut names = HashSet::with_capacity(end - start);
        for &child in &self.children[start..end] {
            if child < dir_count {
                names
                    .insert(self.dirs[child as usize].name.as_str())
                    .or_err("Duplicate entry in NUP directory")?;
                self.validate_tree(child, depth + 1, false, active, visited)?;
            } else {
                let name = self.files[(child - dir_count) as usize].name.as_str();
                checked_name(name)?;
                names
                    .insert(name)
                    .or_err("Duplicate entry in NUP directory")?;
            }
        }
        active.remove(&dir_idx);
        Ok(())
    }

    fn tree_stats(&self, dir_idx: u32) -> (usize, u64, u64) {
        let dir = &self.dirs[dir_idx as usize];
        let start = dir.first_child as usize;
        let end = (dir.first_child + dir.child_count) as usize;
        let dir_count = self.dirs.len() as u32;
        let (mut count, mut bytes, mut extent) = (0, 0u64, 0u64);
        for &child in &self.children[start..end] {
            if child < dir_count {
                let (sub_count, sub_bytes, sub_extent) = self.tree_stats(child);
                count += sub_count;
                bytes = bytes.saturating_add(sub_bytes);
                extent = extent.saturating_add(sub_extent);
            } else {
                let file = &self.files[(child - dir_count) as usize];
                count += 1;
                bytes = bytes.saturating_add(file.size);
                extent = extent.saturating_add(file.extent_size);
            }
        }
        (count, bytes, extent)
    }

    pub fn package_destinations(&self, out_dir: &Path) -> Vec<PathBuf> {
        if self.packages.len() == 1 && self.packages[0].kind == NupPackageKind::Base {
            return vec![out_dir.to_path_buf()];
        }
        let base_ids: BTreeSet<u64> = self
            .packages
            .iter()
            .filter(|pkg| pkg.kind == NupPackageKind::Base)
            .map(|pkg| pkg.title_id)
            .collect();
        let mut program_ids = base_ids.clone();
        for pkg in self.packages.iter().filter(|pkg| {
            pkg.kind == NupPackageKind::Update
                && (pkg.standalone_update() || !base_ids.contains(&pkg.title_id))
        }) {
            program_ids.insert(pkg.title_id);
        }
        let multi_program = program_ids.len() > 1;
        let launch_id = self
            .packages
            .iter()
            .find(|pkg| pkg.launch_program())
            .map(|pkg| pkg.title_id)
            .or_else(|| program_ids.iter().next().copied());
        let program_dir = |title_id: u64| {
            if multi_program && Some(title_id) != launch_id {
                out_dir.join("programs").join(format!("{title_id:016X}"))
            } else {
                out_dir.to_path_buf()
            }
        };
        self.packages
            .iter()
            .map(|pkg| match pkg.kind {
                NupPackageKind::Base if multi_program && Some(pkg.title_id) != launch_id => {
                    program_dir(pkg.title_id)
                }
                NupPackageKind::Base => out_dir.join("base"),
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

pub fn checked_name(name: &str) -> Result<&str, String> {
    let valid = !name.is_empty()
        && name != "."
        && name != ".."
        && !name.chars().any(|ch| matches!(ch, '/' | '\\' | ':' | '\0'));
    valid.or_err(&format!("unsafe path component: {name:?}"))?;
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(name),
        _ => Err(format!("invalid path component: {name:?}")),
    }
}

pub fn extract_nup<L: FnMut(String), P: FnMut(ProgressEvent)>(
    archive: &Path,
    out_dir: &Path,
    verify: bool,
    cancelled: &AtomicBool,
    log: &mut L,
    on_progress: &mut P,
) -> Result<(), String> {
    (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
    let existed = prepare_empty_output_dir(out_dir)?;
    let res = extract_nup_prepared(archive, out_dir, verify, cancelled, log, on_progress).map(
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

pub fn extract_nups<L: FnMut(String), P: FnMut(ProgressEvent)>(
    archives: &[PathBuf],
    out_dir: &Path,
    verify: bool,
    cancelled: &AtomicBool,
    log: &mut L,
    on_progress: &mut P,
) -> Result<(), String> {
    (!archives.is_empty()).or_err("Choose at least one NUP file.")?;
    (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
    for archive in archives {
        archive
            .is_file()
            .or_err(&format!("File not found: {}", archive.display()))?;
    }
    if archives.len() == 1 {
        return extract_nup(&archives[0], out_dir, verify, cancelled, log, on_progress);
    }
    let existed = prepare_empty_output_dir(out_dir)?;
    let mut used_stems = HashSet::new();
    let res = (|| -> Result<(), String> {
        let (mut total_files, mut total_bytes) = (0usize, 0u64);
        for (idx, archive) in archives.iter().enumerate() {
            (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
            let base = archive
                .file_stem()
                .and_then(|stem| stem.to_str())
                .map(sanitize_stem)
                .filter(|stem| !stem.is_empty())
                .unwrap_or_else(|| format!("nup-{}", idx + 1));
            let (mut stem, mut suffix) = (base.clone(), 2usize);
            while !used_stems.insert(stem.to_ascii_lowercase()) {
                stem = format!("{base}-{suffix}");
                suffix += 1;
            }
            let target_dir = out_dir.join(&stem);
            fs::create_dir_all(&target_dir).ctx("mkdir")?;
            let file_name = archive.file_name().map_or_else(
                || archive.display().to_string(),
                |s| s.to_string_lossy().into_owned(),
            );
            log(format!(
                "[{}/{}] Extracting {file_name}",
                idx + 1,
                archives.len()
            ));
            let (files, bytes) =
                extract_nup_prepared(archive, &target_dir, verify, cancelled, log, on_progress)?;
            total_files = total_files.saturating_add(files);
            total_bytes = total_bytes.saturating_add(bytes);
            log(format!(
                "[{}/{}] Extracted {files} files ({}) to {}.",
                idx + 1,
                archives.len(),
                format_size(bytes),
                target_dir.display()
            ));
        }
        on_progress(ProgressEvent::determinate(
            "Complete",
            total_files,
            total_files,
            "",
            0,
        ));
        log(format!(
            "Done. Extracted {total_files} files ({}) across {} archives to {}.",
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

pub(crate) fn prepare_empty_output_dir(out_dir: &Path) -> Result<bool, String> {
    if out_dir.exists() {
        let empty = out_dir.is_dir() && fs::read_dir(out_dir).ctx("inspect dir")?.next().is_none();
        empty.or_err("Choose a new or empty output folder to avoid mixing dumps.")?;
        Ok(true)
    } else {
        fs::create_dir_all(out_dir).ctx("create output folder")?;
        Ok(false)
    }
}

pub(crate) fn cleanup_output_dir(out_dir: &Path, existed: bool) {
    if !existed {
        let _ = fs::remove_dir_all(out_dir);
    } else if let Ok(entries) = fs::read_dir(out_dir) {
        for path in entries.flatten().map(|entry| entry.path()) {
            let _ = if path.is_dir() {
                fs::remove_dir_all(&path)
            } else {
                fs::remove_file(&path)
            };
        }
    }
}

fn sanitize_stem(raw: &str) -> String {
    raw.chars()
        .map(|ch| {
            if matches!(ch, '/' | '\\' | ':' | '\0') {
                '_'
            } else {
                ch
            }
        })
        .collect::<String>()
        .trim_matches('.')
        .trim()
        .into()
}

struct NupExtractCtx<'a, L: FnMut(String), P: FnMut(ProgressEvent)> {
    container: &'a NupContainer,
    reader: &'a mut File,
    verify: bool,
    cancelled: &'a AtomicBool,
    buf: &'a mut [u8],
    completed: usize,
    total_files: usize,
    last_emit: Instant,
    log: &'a mut L,
    on_progress: &'a mut P,
}

fn extract_nup_prepared<L: FnMut(String), P: FnMut(ProgressEvent)>(
    archive: &Path,
    out_dir: &Path,
    verify: bool,
    cancelled: &AtomicBool,
    log: &mut L,
    on_progress: &mut P,
) -> Result<(usize, u64), String> {
    let file_name = archive.file_name().map_or_else(
        || archive.display().to_string(),
        |s| s.to_string_lossy().into_owned(),
    );
    on_progress(ProgressEvent::indeterminate("Reading metadata…"));
    let container = NupContainer::open(archive)?;
    let (total_files, total_bytes, total_extent) =
        container
            .packages
            .iter()
            .fold((0usize, 0u64, 0u64), |(files, bytes, ext), pkg| {
                let (pkg_files, pkg_bytes, pkg_ext) = container.tree_stats(pkg.root_dir);
                (
                    files + pkg_files,
                    bytes.saturating_add(pkg_bytes),
                    ext.saturating_add(pkg_ext),
                )
            });
    log(format!(
        "[NUP] {file_name} ({}, UUID {})",
        format_size(container.file_size),
        format_uuid(&container.uuid)
    ));
    let pkg_word = if container.packages.len() == 1 {
        "package"
    } else {
        "packages"
    };
    log(format!(
        "[NUP] TOC SHA-256 verified · {} {pkg_word}, {} dirs, {total_files} files ({} compressed -> {} uncompressed)",
        container.packages.len(),
        container.dirs.len(),
        format_size(total_extent),
        format_size(total_bytes)
    ));

    let dests = container.package_destinations(out_dir);
    for (idx, (pkg, dest)) in container.packages.iter().zip(&dests).enumerate() {
        let (pkg_files, pkg_bytes, _) = container.tree_stats(pkg.root_dir);
        let mut meta_parts = Vec::new();
        if let Some(ref title) = pkg.metadata.title_name {
            meta_parts.push(title.clone());
        }
        if let Some(ref disp_ver) = pkg.metadata.display_version {
            meta_parts.push(if disp_ver.starts_with(['v', 'V']) {
                disp_ver.clone()
            } else {
                format!("v{disp_ver}")
            });
        }
        if let Some(ref publisher) = pkg.metadata.publisher {
            meta_parts.push(publisher.clone());
        }
        let meta_suffix = if meta_parts.is_empty() {
            String::new()
        } else {
            format!(" · {}", meta_parts.join(" · "))
        };
        let mut flags = Vec::new();
        if pkg.launch_program() {
            flags.push("launch");
        }
        if pkg.standalone_update() {
            flags.push("standalone_update");
        }
        let flag_suffix = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(", "))
        };
        log(format!(
            "  [Package {}/{}] {} {:016X} v{}{meta_suffix}{flag_suffix} — {pkg_files} files ({}) -> {}",
            idx + 1,
            container.packages.len(),
            pkg.kind.label(),
            pkg.title_id,
            pkg.version,
            format_size(pkg_bytes),
            dest.display()
        ));
    }

    let mut reader = File::open(archive).ctx("open")?;
    let mut buf = vec![0u8; IO_CHUNK_SIZE];
    let mut ctx = NupExtractCtx {
        container: &container,
        reader: &mut reader,
        verify,
        cancelled,
        buf: &mut buf,
        completed: 0,
        total_files,
        last_emit: Instant::now() - Duration::from_secs(1),
        log,
        on_progress,
    };
    for (pkg, dest) in container.packages.iter().zip(&dests) {
        (!ctx.cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
        let title_suffix = pkg
            .metadata
            .title_name
            .as_deref()
            .map_or(String::new(), |name| format!(" ({name})"));
        (ctx.log)(format!(
            "Extracting {} {:016X} v{}{title_suffix} -> {}",
            pkg.kind.label(),
            pkg.title_id,
            pkg.version,
            dest.display()
        ));
        fs::create_dir_all(dest).ctx("mkdir")?;
        let stage = match pkg.kind {
            NupPackageKind::Addon => "Extracting DLC…",
            NupPackageKind::Update => "Extracting update…",
            NupPackageKind::Base => "Extracting files…",
        };
        let mut partition_log = PartitionLog::new("", 0, 0);
        extract_dir(
            &mut ctx,
            pkg.root_dir,
            dest,
            "",
            0,
            pkg.kind,
            stage,
            &mut partition_log,
        )?;
    }
    Ok((ctx.completed, total_bytes))
}

#[allow(clippy::too_many_arguments)]
fn extract_dir<L: FnMut(String), P: FnMut(ProgressEvent)>(
    ctx: &mut NupExtractCtx<'_, L, P>,
    dir_idx: u32,
    dest: &Path,
    prefix: &str,
    depth: usize,
    kind: NupPackageKind,
    stage: &str,
    partition_log: &mut PartitionLog,
) -> Result<(), String> {
    let dir = &ctx.container.dirs[dir_idx as usize];
    let start = dir.first_child as usize;
    let end = (dir.first_child + dir.child_count) as usize;
    let dir_count = ctx.container.dirs.len() as u32;
    let hash_suffix = if ctx.verify { ", sha256 ok" } else { "" };

    for &child in &ctx.container.children[start..end] {
        (!ctx.cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
        if child < dir_count {
            let safe_name = checked_name(&ctx.container.dirs[child as usize].name)?;
            let rel_path = if prefix.is_empty() {
                safe_name.into()
            } else {
                format!("{prefix}/{safe_name}")
            };
            let sub_path = dest.join(safe_name);
            fs::create_dir_all(&sub_path).ctx("mkdir")?;
            if depth == 0 {
                let sub_stage = if kind == NupPackageKind::Addon {
                    "Extracting DLC…"
                } else if safe_name == "exefs" {
                    "Extracting ExeFS…"
                } else if safe_name == "romfs" {
                    "Extracting RomFS…"
                } else {
                    stage
                };
                let (sub_files, sub_bytes, _) = ctx.container.tree_stats(child);
                (ctx.log)(format!(
                    "  [{rel_path}] {sub_files} files ({})",
                    format_size(sub_bytes)
                ));
                let mut sub_log = PartitionLog::new(&rel_path, sub_files, sub_bytes);
                extract_dir(
                    ctx,
                    child,
                    &sub_path,
                    &rel_path,
                    1,
                    kind,
                    sub_stage,
                    &mut sub_log,
                )?;
                sub_log.finish(hash_suffix, ctx.log);
            } else {
                extract_dir(
                    ctx,
                    child,
                    &sub_path,
                    &rel_path,
                    depth + 1,
                    kind,
                    stage,
                    partition_log,
                )?;
            }
        } else {
            let file = &ctx.container.files[(child - dir_count) as usize];
            let safe_name = checked_name(&file.name)?;
            let rel_path = if prefix.is_empty() {
                safe_name.into()
            } else {
                format!("{prefix}/{safe_name}")
            };
            if ctx.total_files <= 100
                || ctx.completed == 0
                || ctx.last_emit.elapsed() >= Duration::from_millis(50)
            {
                ctx.last_emit = Instant::now();
                (ctx.on_progress)(ProgressEvent::determinate(
                    stage,
                    ctx.completed,
                    ctx.total_files,
                    &rel_path,
                    0,
                ));
            }
            let (completed, total_files, last_emit, on_progress) = (
                ctx.completed,
                ctx.total_files,
                &mut ctx.last_emit,
                &mut ctx.on_progress,
            );
            extract_file(
                ctx.reader,
                file,
                &dest.join(safe_name),
                ctx.verify,
                ctx.cancelled,
                ctx.buf,
                |written| {
                    if last_emit.elapsed() >= Duration::from_millis(50) {
                        *last_emit = Instant::now();
                        on_progress(ProgressEvent::determinate(
                            stage,
                            completed,
                            total_files,
                            &rel_path,
                            written,
                        ));
                    }
                },
            )?;
            ctx.completed += 1;
            if depth == 0 || partition_log.verbose_files {
                let desc = if file.size == 0 {
                    "empty, 0 B".into()
                } else if file.codec == NupCodec::Raw {
                    format!("raw, {}", format_size(file.size))
                } else {
                    format!(
                        "zstd {} -> {}",
                        format_size(file.extent_size),
                        format_size(file.size)
                    )
                };
                partition_log.done_files += 1;
                partition_log.done_bytes = partition_log.done_bytes.saturating_add(file.size);
                (ctx.log)(format!("    {rel_path} ({desc}{hash_suffix})"));
            } else {
                partition_log.record(&rel_path, file.size, false, hash_suffix, ctx.log);
            }
        }
    }
    Ok(())
}

fn extract_file(
    reader: &mut File,
    node: &FileNode,
    out_path: &Path,
    verify: bool,
    cancelled: &AtomicBool,
    buf: &mut [u8],
    mut on_bytes: impl FnMut(u64),
) -> Result<(), String> {
    if node.size == 0 {
        File::create(out_path).ctx("create")?;
        (!verify || Sha256::digest([]).as_slice() == node.sha256)
            .or_err("SHA-256 mismatch for empty file")?;
        return Ok(());
    }
    reader
        .seek(SeekFrom::Start(node.extent_offset))
        .ctx("seek")?;
    let mut writer = BufWriter::with_capacity(IO_CHUNK_SIZE, File::create(out_path).ctx("create")?);
    let mut hasher = verify.then(Sha256::new);
    let mut copy_from = |src: &mut dyn Read| -> Result<u64, String> {
        let mut total = 0u64;
        loop {
            (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
            let read_len = src.read(buf).ctx("read")?;
            if read_len == 0 {
                return Ok(total);
            }
            total = total.checked_add(read_len as u64).ctx("size overflow")?;
            (total <= node.size).or_err(&format!(
                "{} exceeded declared size ({})",
                node.name, node.size
            ))?;
            writer.write_all(&buf[..read_len]).ctx("write")?;
            if let Some(ref mut sha) = hasher {
                sha.update(&buf[..read_len]);
            }
            on_bytes(total);
        }
    };
    let written = match node.codec {
        NupCodec::Raw => copy_from(&mut reader.take(node.extent_size))?,
        NupCodec::Zstd => copy_from(
            &mut zstd::stream::read::Decoder::new(reader.take(node.extent_size)).ctx("zstd")?,
        )?,
    };
    writer.flush().ctx("flush")?;
    (written == node.size).or_err(&format!("Size mismatch for {}", node.name))?;
    if let Some(sha) = hasher {
        (sha.finalize().as_slice() == node.sha256)
            .or_err(&format!("SHA-256 mismatch for {}", node.name))?;
    }
    Ok(())
}

fn parse_tlv(data: &[u8]) -> NupPackageMetadata {
    let (mut meta, mut reader) = (NupPackageMetadata::default(), Bin::new(data));
    while reader.0.len() >= 8 {
        let (tag, _, size) = (
            reader.u16().unwrap(),
            reader.u16().unwrap(),
            reader.u32().unwrap() as usize,
        );
        let Ok(payload) = reader.take(size) else {
            break;
        };
        let text = std::str::from_utf8(payload.strip_suffix(b"\0").unwrap_or(payload))
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        match tag {
            4 => meta.display_version = text,
            5 => meta.title_name = text,
            6 => meta.publisher = text,
            _ => {}
        }
    }
    meta
}

fn pool_str(pool: &[u8], offset: usize, len: usize) -> Result<String, String> {
    let end = offset.checked_add(len).ctx("pool overflow")?;
    std::str::from_utf8(pool.get(offset..end).ctx("pool OOB")?)
        .map(str::to_string)
        .ctx("bad UTF-8")
}

fn format_uuid(uuid: &[u8; 16]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(36);
    for (idx, byte) in uuid.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::switch::io::le_u64;
    use tempfile::TempDir;

    enum TestNode {
        Dir(String, Vec<TestNode>),
        File(String, Vec<u8>, bool),
    }

    struct TestPkg {
        title_id: u64,
        version: u32,
        kind: u8,
        flags: u8,
        title: Option<&'static str>,
        display_version: Option<&'static str>,
        root: Vec<TestNode>,
    }

    fn dir(name: &str, children: Vec<TestNode>) -> TestNode {
        TestNode::Dir(name.into(), children)
    }
    fn file(name: &str, data: &[u8], compress: bool) -> TestNode {
        TestNode::File(name.into(), data.to_vec(), compress)
    }
    fn pkg(title_id: u64, version: u32, kind: u8, flags: u8, root: Vec<TestNode>) -> TestPkg {
        TestPkg {
            title_id,
            version,
            kind,
            flags,
            title: None,
            display_version: None,
            root,
        }
    }
    fn base_pkg(root: Vec<TestNode>) -> TestPkg {
        pkg(0x0100_0000_0001_0000, 0, 0, 0, root)
    }

    fn build_nup(pkgs: &[TestPkg]) -> Vec<u8> {
        let (mut pool, mut dirs, mut pending, mut files) = (vec![], vec![], vec![], vec![]);
        fn add_str(pool: &mut Vec<u8>, text: &str) -> (u32, u32) {
            let offset = pool.len() as u32;
            pool.extend_from_slice(text.as_bytes());
            (offset, text.len() as u32)
        }
        struct TestDirRec {
            name_off: u32,
            name_len: u32,
            first_child: u32,
            child_count: u32,
        }
        struct TestFileRec {
            name_off: u32,
            name_len: u32,
            raw_size: u64,
            sha256: [u8; 32],
            codec: u8,
            encoded: Vec<u8>,
        }
        fn walk(
            name: &str,
            nodes: &[TestNode],
            pool: &mut Vec<u8>,
            dirs: &mut Vec<TestDirRec>,
            pending: &mut Vec<Vec<(bool, usize)>>,
            files: &mut Vec<TestFileRec>,
        ) -> usize {
            let (dir_idx, (name_off, name_len)) = (dirs.len(), add_str(pool, name));
            dirs.push(TestDirRec {
                name_off,
                name_len,
                first_child: 0,
                child_count: 0,
            });
            pending.push(vec![]);
            let mut children = vec![];
            for node in nodes {
                match node {
                    TestNode::Dir(sub_name, sub_nodes) => {
                        children.push((true, walk(sub_name, sub_nodes, pool, dirs, pending, files)))
                    }
                    TestNode::File(file_name, data, compress) => {
                        let file_idx = files.len();
                        let (file_off, file_len) = add_str(pool, file_name);
                        let sha: [u8; 32] = Sha256::digest(data).into();
                        let (codec, encoded) = if data.is_empty() {
                            (0, vec![])
                        } else if *compress {
                            (1, zstd::stream::encode_all(data.as_slice(), 1).unwrap())
                        } else {
                            (0, data.clone())
                        };
                        files.push(TestFileRec {
                            name_off: file_off,
                            name_len: file_len,
                            raw_size: data.len() as u64,
                            sha256: sha,
                            codec,
                            encoded,
                        });
                        children.push((false, file_idx));
                    }
                }
            }
            pending[dir_idx] = children;
            dir_idx
        }
        let roots: Vec<u32> = pkgs
            .iter()
            .map(|p| walk("", &p.root, &mut pool, &mut dirs, &mut pending, &mut files) as u32)
            .collect();
        let dir_count = dirs.len();
        let mut child_indices = vec![];
        for (dir_idx, list) in pending.into_iter().enumerate() {
            let first = child_indices.len() as u32;
            child_indices.extend(list.into_iter().map(|(is_dir, idx)| {
                if is_dir {
                    idx as u32
                } else {
                    (dir_count + idx) as u32
                }
            }));
            dirs[dir_idx].first_child = first;
            dirs[dir_idx].child_count = child_indices.len() as u32 - first;
        }
        let pool_off = 0x30
            + pkgs.len() * 0x40
            + dir_count * 0x18
            + files.len() * 0x50
            + child_indices.len() * 4;
        let toc_size = pool_off + pool.len();
        let blob_off = (SUPERBLOCK_MIN_SIZE + toc_size).div_ceil(16) * 16;
        let (mut blob, mut pkg_metas, mut file_extents) = (vec![], vec![], vec![]);
        for p in pkgs {
            let mut tlv = vec![];
            for (tag, val) in [(5u16, p.title), (4u16, p.display_version)] {
                if let Some(text) = val {
                    for chunk in [
                        &tag.to_le_bytes()[..],
                        &[0, 0],
                        &(text.len() as u32).to_le_bytes(),
                        text.as_bytes(),
                    ] {
                        tlv.extend_from_slice(chunk);
                    }
                }
            }
            if tlv.is_empty() {
                pkg_metas.push((0u64, 0u32));
            } else {
                while !blob.len().is_multiple_of(16) {
                    blob.push(0);
                }
                pkg_metas.push(((blob_off + blob.len()) as u64, tlv.len() as u32));
                blob.extend_from_slice(&tlv);
            }
        }
        for file_rec in &files {
            if file_rec.raw_size == 0 {
                file_extents.push((0u64, 0u64));
            } else {
                while !blob.len().is_multiple_of(16) {
                    blob.push(0);
                }
                file_extents.push((
                    (blob_off + blob.len()) as u64,
                    file_rec.encoded.len() as u64,
                ));
                blob.extend_from_slice(&file_rec.encoded);
            }
        }
        let mut toc = Vec::with_capacity(toc_size);
        for chunk in [
            &TOC_MAGIC.to_le_bytes()[..],
            &(pkgs.len() as u32).to_le_bytes(),
            &(dir_count as u64).to_le_bytes(),
            &(files.len() as u64).to_le_bytes(),
            &(pool_off as u64).to_le_bytes(),
            &(pool.len() as u64).to_le_bytes(),
            &[0; 8],
        ] {
            toc.extend_from_slice(chunk);
        }
        for (idx, p) in pkgs.iter().enumerate() {
            for chunk in [
                &p.title_id.to_le_bytes()[..],
                &roots[idx].to_le_bytes(),
                &NO_DIR_INDEX.to_le_bytes(),
                &NO_DIR_INDEX.to_le_bytes(),
                &p.version.to_le_bytes(),
                &[p.kind, p.flags, 0, 0, 0, 0, 0, 0],
                &pkg_metas[idx].0.to_le_bytes(),
                &pkg_metas[idx].1.to_le_bytes(),
                &[0; 20],
            ] {
                toc.extend_from_slice(chunk);
            }
        }
        for dir_rec in &dirs {
            for chunk in [
                &dir_rec.name_off.to_le_bytes()[..],
                &dir_rec.name_len.to_le_bytes(),
                &dir_rec.first_child.to_le_bytes(),
                &dir_rec.child_count.to_le_bytes(),
                &[0; 8],
            ] {
                toc.extend_from_slice(chunk);
            }
        }
        for (idx, file_rec) in files.iter().enumerate() {
            for chunk in [
                &file_rec.name_off.to_le_bytes()[..],
                &file_rec.name_len.to_le_bytes(),
                &file_rec.raw_size.to_le_bytes(),
                &file_extents[idx].0.to_le_bytes(),
                &file_extents[idx].1.to_le_bytes(),
                &file_rec.sha256,
                &[file_rec.codec, 0, 0, 0],
                &[0; 12],
            ] {
                toc.extend_from_slice(chunk);
            }
        }
        for child in &child_indices {
            toc.extend_from_slice(&child.to_le_bytes());
        }
        toc.extend_from_slice(&pool);
        let toc_sha: [u8; 32] = Sha256::digest(&toc).into();
        let file_size = (blob_off + blob.len()) as u64;
        let mut out = Vec::with_capacity(file_size as usize);
        for chunk in [
            b"NUP\x01".as_slice(),
            &(SUPERBLOCK_MIN_SIZE as u16).to_le_bytes(),
            &1u16.to_le_bytes(),
            &(SUPERBLOCK_MIN_SIZE as u64).to_le_bytes(),
            &(toc_size as u64).to_le_bytes(),
            &toc_sha,
            &(blob_off as u64).to_le_bytes(),
            &file_size.to_le_bytes(),
            &(pkgs.len() as u32).to_le_bytes(),
            &[0; 4],
            &[0x11; 16],
            &[0; 32],
        ] {
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&toc);
        out.resize(blob_off, 0);
        out.extend_from_slice(&blob);
        out
    }

    fn write_file(dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn rehash_toc(bytes: &mut [u8]) {
        let (toc_off, toc_size) = (le_u64(bytes, 8) as usize, le_u64(bytes, 16) as usize);
        let digest: [u8; 32] = Sha256::digest(&bytes[toc_off..toc_off + toc_size]).into();
        bytes[0x18..0x38].copy_from_slice(&digest);
    }

    fn run_extract(archive: &Path, out_dir: &Path, verify: bool) -> Result<(), String> {
        extract_nup(
            archive,
            out_dir,
            verify,
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |_| {},
        )
    }

    #[test]
    fn test_single_multi_and_archive_layouts() {
        let tmp = TempDir::new().unwrap();
        let mut single_pkg = pkg(
            0x0100_1234_5678_0000,
            0,
            0,
            0,
            vec![
                dir(
                    "exefs",
                    vec![file("main", b"ELF", false), file("empty.bin", b"", false)],
                ),
                dir(
                    "romfs",
                    vec![dir(
                        "data",
                        vec![file("level1.bin", &vec![0xAB; 65536], true)],
                    )],
                ),
            ],
        );
        single_pkg.title = Some("Test Game");
        single_pkg.display_version = Some("1.0.0");
        let archive = write_file(&tmp, "game.nup", &build_nup(&[single_pkg]));
        assert!(NupContainer::is_nup_file(&archive));
        let container = NupContainer::open(&archive).unwrap();
        assert_eq!(
            container.packages()[0].metadata.title_name.as_deref(),
            Some("Test Game")
        );
        assert_eq!(
            container.packages()[0].metadata.display_version.as_deref(),
            Some("1.0.0")
        );

        let out = tmp.path().join("out");
        let mut events = vec![];
        extract_nup(
            &archive,
            &out,
            true,
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |ev| events.push(ev),
        )
        .unwrap();
        assert_eq!(fs::read(out.join("exefs/main")).unwrap(), b"ELF");
        assert_eq!(fs::read(out.join("exefs/empty.bin")).unwrap(), b"");
        assert_eq!(
            fs::read(out.join("romfs/data/level1.bin")).unwrap(),
            vec![0xAB; 65536]
        );
        assert!(
            events
                .iter()
                .any(|ev| ev.stage == "Complete" && ev.total == Some(3))
        );

        let multi_path = write_file(
            &tmp,
            "m.nup",
            &build_nup(&[
                pkg(
                    0x0100_0000_0001_0000,
                    0,
                    0,
                    FLAG_LAUNCH_PROGRAM,
                    vec![file("base.txt", b"b1", false)],
                ),
                pkg(
                    0x0100_0000_0002_0000,
                    0,
                    0,
                    0,
                    vec![file("p2.txt", b"b2", true)],
                ),
                pkg(
                    0x0100_0000_0001_0000,
                    65536,
                    1,
                    0,
                    vec![file("u1.txt", b"u1", true)],
                ),
                pkg(
                    0x0100_0000_0002_0000,
                    131072,
                    1,
                    0,
                    vec![file("u2.txt", b"u2", false)],
                ),
                pkg(
                    0x0100_0000_0001_0001,
                    0,
                    2,
                    0,
                    vec![file("d1.txt", b"d1", false)],
                ),
            ]),
        );
        let multi_out = tmp.path().join("mout");
        run_extract(&multi_path, &multi_out, true).unwrap();
        for (rel, expected) in [
            ("base/base.txt", b"b1"),
            ("programs/0100000000020000/p2.txt", b"b2"),
            ("updates/65536/u1.txt", b"u1"),
            ("programs/0100000000020000/updates/131072/u2.txt", b"u2"),
            ("dlc/0100000000010001/0/d1.txt", b"d1"),
        ] {
            assert_eq!(fs::read(multi_out.join(rel)).unwrap(), expected);
        }

        let (dir_a, dir_b) = (tmp.path().join("a"), tmp.path().join("b"));
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let (nup_a, nup_b, batch_out) = (
            dir_a.join("game.nup"),
            dir_b.join("game.nup"),
            tmp.path().join("out_multi"),
        );
        fs::write(
            &nup_a,
            build_nup(&[base_pkg(vec![file("one.bin", b"alpha", false)])]),
        )
        .unwrap();
        fs::write(
            &nup_b,
            build_nup(&[base_pkg(vec![file("two.bin", b"beta", false)])]),
        )
        .unwrap();
        let (mut logs, mut batch_events) = (vec![], vec![]);
        extract_nups(
            &[nup_a, nup_b],
            &batch_out,
            true,
            &AtomicBool::new(false),
            &mut |line| logs.push(line),
            &mut |ev| batch_events.push(ev),
        )
        .unwrap();
        assert_eq!(fs::read(batch_out.join("game/one.bin")).unwrap(), b"alpha");
        assert_eq!(fs::read(batch_out.join("game-2/two.bin")).unwrap(), b"beta");
        assert_eq!(
            batch_events
                .iter()
                .filter(|ev| ev.stage == "Complete" && ev.total == Some(2))
                .count(),
            1
        );
        assert_eq!(
            logs.iter().filter(|line| line.starts_with("Done.")).count(),
            1
        );
    }

    #[test]
    fn test_corruption_zstd_paths_cycles_and_cancel() {
        let tmp = TempDir::new().unwrap();
        let valid = build_nup(&[base_pkg(vec![file(
            "hello.bin",
            b"hello world payload",
            false,
        )])]);

        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        let bad_magic_path = write_file(&tmp, "m.nup", &bad_magic);
        assert!(
            !NupContainer::is_nup_file(&bad_magic_path)
                && NupContainer::open(&bad_magic_path).is_err()
        );

        let mut bad_size = valid.clone();
        bad_size.push(0);
        assert!(
            NupContainer::open(&write_file(&tmp, "sz.nup", &bad_size))
                .unwrap_err()
                .contains("file_size")
        );

        let mut bad_align = valid.clone();
        let unaligned_blob = le_u64(&bad_align, 0x38) + 1;
        bad_align[0x38..0x40].copy_from_slice(&unaligned_blob.to_le_bytes());
        assert!(
            NupContainer::open(&write_file(&tmp, "al.nup", &bad_align))
                .unwrap_err()
                .contains("blob_offset")
        );

        let mut bad_toc = valid.clone();
        bad_toc[SUPERBLOCK_MIN_SIZE + 0x28] ^= 0xFF;
        assert!(
            NupContainer::open(&write_file(&tmp, "toc.nup", &bad_toc))
                .unwrap_err()
                .contains("SHA-256")
        );

        let mut bad_payload = valid.clone();
        *bad_payload.last_mut().unwrap() ^= 0xFF;
        let bad_out = tmp.path().join("obad");
        assert!(
            run_extract(&write_file(&tmp, "pl.nup", &bad_payload), &bad_out, true)
                .unwrap_err()
                .contains("SHA-256")
        );
        assert!(!bad_out.exists());

        let mut zstd_bad = build_nup(&[base_pkg(vec![file("d.bin", &vec![0x42; 4096], true)])]);
        let file_off = le_u64(&zstd_bad, 8) as usize + 0x30 + 0x40 + 0x18;
        zstd_bad[file_off + 8..file_off + 16].copy_from_slice(&1024u64.to_le_bytes());
        rehash_toc(&mut zstd_bad);
        let zstd_out = tmp.path().join("oz");
        assert!(
            run_extract(&write_file(&tmp, "z.nup", &zstd_bad), &zstd_out, false)
                .unwrap_err()
                .contains("exceeded declared size")
        );
        assert!(!zstd_out.exists());

        for bad_name in [
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            "C:foo",
            "bad\0name",
        ] {
            assert!(checked_name(bad_name).is_err());
        }
        assert!(checked_name("ok.bin").is_ok());
        assert!(
            NupContainer::open(&write_file(
                &tmp,
                "tr.nup",
                &build_nup(&[base_pkg(vec![file("../evil.txt", b"x", false)])])
            ))
            .is_err()
        );

        let mut cyclic = build_nup(&[base_pkg(vec![dir("sub", vec![file("x", b"x", false)])])]);
        let children_off = le_u64(&cyclic, 8) as usize + 0x30 + 0x40 + 2 * 0x18 + 0x50;
        cyclic[children_off + 4..children_off + 8].copy_from_slice(&0u32.to_le_bytes());
        rehash_toc(&mut cyclic);
        assert!(
            NupContainer::open(&write_file(&tmp, "cyc.nup", &cyclic))
                .unwrap_err()
                .contains("cycle")
        );

        let mut deep = dir("leaf", vec![]);
        for idx in 0..130 {
            deep = dir(&format!("d{idx}"), vec![deep]);
        }
        assert!(
            NupContainer::open(&write_file(
                &tmp,
                "dp.nup",
                &build_nup(&[base_pkg(vec![deep])])
            ))
            .unwrap_err()
            .contains("maximum depth")
        );
        assert!(
            NupContainer::open(&write_file(
                &tmp,
                "dup.nup",
                &build_nup(&[base_pkg(vec![
                    file("s.bin", b"1", false),
                    file("s.bin", b"2", false)
                ])])
            ))
            .unwrap_err()
            .contains("Duplicate")
        );

        let mut dag = build_nup(&[base_pkg(vec![
            dir("a", vec![dir("sh", vec![])]),
            dir("b", vec![dir("ot", vec![])]),
        ])]);
        let dag_off = le_u64(&dag, 8) as usize + 0x30 + 0x40 + 5 * 0x18;
        dag[dag_off + 12..dag_off + 16].copy_from_slice(&2u32.to_le_bytes());
        rehash_toc(&mut dag);
        assert!(
            NupContainer::open(&write_file(&tmp, "dag.nup", &dag))
                .unwrap_err()
                .contains("referenced multiple times")
        );

        let non_empty = tmp.path().join("ne");
        fs::create_dir_all(&non_empty).unwrap();
        fs::write(non_empty.join("keep.txt"), b"ok").unwrap();
        assert!(
            run_extract(&write_file(&tmp, "g.nup", &valid), &non_empty, true)
                .unwrap_err()
                .contains("empty output folder")
        );
        assert_eq!(fs::read(non_empty.join("keep.txt")).unwrap(), b"ok");

        let two_files = build_nup(&[base_pkg(vec![
            file("a.bin", &vec![1; 4096], false),
            file("b.bin", &vec![2; 4096], false),
        ])]);
        let (cancel_out, cancel_flag) = (tmp.path().join("oc"), AtomicBool::new(false));
        assert!(
            extract_nup(
                &write_file(&tmp, "c.nup", &two_files),
                &cancel_out,
                true,
                &cancel_flag,
                &mut |_| {},
                &mut |ev| {
                    if ev.current == "b.bin" {
                        cancel_flag.store(true, Ordering::SeqCst);
                    }
                }
            )
            .unwrap_err()
            .contains("cancelled")
        );
        assert!(!cancel_out.exists());

        let mut meta_pkg = pkg(
            0x0400_A3A0_1EE4_C000,
            0,
            0,
            0,
            vec![file("main", b"p", false)],
        );
        meta_pkg.title = Some("Pokopia");
        meta_pkg.display_version = Some("2.0.1");
        let mut meta_bytes = build_nup(&[meta_pkg]);
        let (toc_off, toc_size) = (
            le_u64(&meta_bytes, 8) as usize,
            le_u64(&meta_bytes, 16) as usize,
        );
        let first_extent = le_u64(&meta_bytes, toc_off + 0x30 + 0x40 + 0x18 + 0x10);
        meta_bytes[0x38..0x40].copy_from_slice(&first_extent.to_le_bytes());
        assert_eq!(
            NupContainer::open(&write_file(&tmp, "mb.nup", &meta_bytes))
                .unwrap()
                .packages()[0]
                .metadata
                .title_name
                .as_deref(),
            Some("Pokopia")
        );

        let overlapping_off = (toc_off + toc_size - 4) as u64;
        meta_bytes[toc_off + 0x30 + 0x20..toc_off + 0x30 + 0x28]
            .copy_from_slice(&overlapping_off.to_le_bytes());
        rehash_toc(&mut meta_bytes);
        assert!(NupContainer::open(&write_file(&tmp, "mb_bad.nup", &meta_bytes)).is_err());
    }
}
