use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::extractor::ProgressEvent;
use crate::switch::io::{SubReader, checked_name, read_exact_at, stream_len};

const ROMFS_HEADER_SIZE: u64 = 0x50;
const ROMFS_NO_ENTRY: u32 = 0xFFFF_FFFF;
const DIR_ENTRY_HEADER_SIZE: usize = 0x18;
const FILE_ENTRY_HEADER_SIZE: usize = 0x20;
const MAX_DIR_DEPTH: usize = 128;
const MAX_TABLE_SIZE: u64 = 256 * 1024 * 1024;
const IO_BUF_SIZE: usize = 256 * 1024;

/// Switch `0x50`-byte RomFS header (all fields `u64` LE).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RomFsHeader {
    pub header_size: u64,
    pub dir_hash_table_ofs: u64,
    pub dir_hash_table_size: u64,
    pub dir_table_ofs: u64,
    pub dir_table_size: u64,
    pub file_hash_table_ofs: u64,
    pub file_hash_table_size: u64,
    pub file_table_ofs: u64,
    pub file_table_size: u64,
    pub file_partition_ofs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RomFsFileEntry {
    pub rel_path: PathBuf,
    pub data_offset: u64,
    pub data_size: u64,
}

/// Streaming Switch RomFS reader with iterative DFS traversal and security guards.
pub struct RomFs<R> {
    reader: R,
    header: RomFsHeader,
    dirs: Vec<PathBuf>,
    files: Vec<RomFsFileEntry>,
    total_bytes: u64,
}

impl<R: Read + Seek> RomFs<R> {
    /// Parse the `0x50`-byte RomFS header and validate the entire directory/file tree.
    pub fn open(mut reader: R) -> Result<Self, String> {
        let total_len =
            stream_len(&mut reader).map_err(|e| format!("Failed to determine RomFS size: {e}"))?;
        if total_len < ROMFS_HEADER_SIZE {
            return Err(format!("RomFS too small ({total_len} bytes)"));
        }

        let mut hdr_raw = [0u8; ROMFS_HEADER_SIZE as usize];
        read_exact_at(&mut reader, 0, &mut hdr_raw)
            .map_err(|e| format!("Failed to read RomFS header: {e}"))?;

        let u64_at = |off: usize| u64::from_le_bytes(hdr_raw[off..off + 8].try_into().unwrap());
        let header = RomFsHeader {
            header_size: u64_at(0x00),
            dir_hash_table_ofs: u64_at(0x08),
            dir_hash_table_size: u64_at(0x10),
            dir_table_ofs: u64_at(0x18),
            dir_table_size: u64_at(0x20),
            file_hash_table_ofs: u64_at(0x28),
            file_hash_table_size: u64_at(0x30),
            file_table_ofs: u64_at(0x38),
            file_table_size: u64_at(0x40),
            file_partition_ofs: u64_at(0x48),
        };

        if header.header_size != ROMFS_HEADER_SIZE {
            return Err(format!(
                "Invalid Switch RomFS header_size: 0x{:X} (expected 0x{ROMFS_HEADER_SIZE:X})",
                header.header_size
            ));
        }

        let check_range = |ofs: u64, size: u64, name: &str| -> Result<(), String> {
            let end = ofs
                .checked_add(size)
                .ok_or_else(|| format!("RomFS {name} range overflow"))?;
            if end > total_len {
                return Err(format!(
                    "RomFS {name} (0x{ofs:X}..0x{end:X}) exceeds stream length 0x{total_len:X}"
                ));
            }
            Ok(())
        };

        check_range(
            header.dir_hash_table_ofs,
            header.dir_hash_table_size,
            "dir_hash_table",
        )?;
        check_range(header.dir_table_ofs, header.dir_table_size, "dir_table")?;
        check_range(
            header.file_hash_table_ofs,
            header.file_hash_table_size,
            "file_hash_table",
        )?;
        check_range(header.file_table_ofs, header.file_table_size, "file_table")?;
        if header.file_partition_ofs > total_len {
            return Err(format!(
                "RomFS file_partition_ofs (0x{:X}) exceeds stream length 0x{total_len:X}",
                header.file_partition_ofs
            ));
        }

        if header.dir_table_size > MAX_TABLE_SIZE {
            return Err(format!(
                "RomFS dir_table too large ({} bytes)",
                header.dir_table_size
            ));
        }
        if header.file_table_size > MAX_TABLE_SIZE {
            return Err(format!(
                "RomFS file_table too large ({} bytes)",
                header.file_table_size
            ));
        }

        let mut dir_table = vec![0u8; header.dir_table_size as usize];
        if !dir_table.is_empty() {
            read_exact_at(&mut reader, header.dir_table_ofs, &mut dir_table)
                .map_err(|e| format!("Failed to read RomFS dir_table: {e}"))?;
        }
        let mut file_table = vec![0u8; header.file_table_size as usize];
        if !file_table.is_empty() {
            read_exact_at(&mut reader, header.file_table_ofs, &mut file_table)
                .map_err(|e| format!("Failed to read RomFS file_table: {e}"))?;
        }

        let (dirs, files, total_bytes) = traverse_romfs(
            &dir_table,
            &file_table,
            header.file_partition_ofs,
            total_len,
        )?;

        Ok(Self {
            reader,
            header,
            dirs,
            files,
            total_bytes,
        })
    }

    pub fn header(&self) -> &RomFsHeader {
        &self.header
    }

    pub fn dirs(&self) -> &[PathBuf] {
        &self.dirs
    }

    pub fn files(&self) -> &[RomFsFileEntry] {
        &self.files
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn open_file(&mut self, index: usize) -> Result<SubReader<&mut R>, String> {
        let entry = self
            .files
            .get(index)
            .ok_or_else(|| format!("RomFS file index {index} out of bounds"))?;
        SubReader::new(&mut self.reader, entry.data_offset, entry.data_size)
            .map_err(|e| format!("Failed to open RomFS file {:?}: {e}", entry.rel_path))
    }

    /// Extract the entire RomFS tree into `out_dir` with streaming I/O, progress, and cancellation.
    pub fn extract_all<P>(
        &mut self,
        out_dir: &Path,
        stage_label: &str,
        cancelled: &AtomicBool,
        progress: &mut P,
    ) -> Result<(usize, u64), String>
    where
        P: FnMut(ProgressEvent),
    {
        self.extract_all_with_callback(
            out_dir,
            stage_label,
            cancelled,
            progress,
            &mut |_, _, _, _| {},
        )
    }

    /// Extract the entire RomFS tree into `out_dir`, invoking `on_file` after each
    /// file completes with `(rel_path, file_size, completed_files, completed_bytes)`.
    pub fn extract_all_with_callback<P, F>(
        &mut self,
        out_dir: &Path,
        stage_label: &str,
        cancelled: &AtomicBool,
        progress: &mut P,
        on_file: &mut F,
    ) -> Result<(usize, u64), String>
    where
        P: FnMut(ProgressEvent),
        F: FnMut(&str, u64, usize, u64),
    {
        fs::create_dir_all(out_dir)
            .map_err(|e| format!("Failed to create {}: {e}", out_dir.display()))?;

        for rel_dir in &self.dirs {
            if cancelled.load(Ordering::SeqCst) {
                return Err("Extraction cancelled.".to_string());
            }
            let dir_path = out_dir.join(rel_dir);
            fs::create_dir_all(&dir_path)
                .map_err(|e| format!("Failed to create directory {}: {e}", dir_path.display()))?;
        }

        let total_files = self.files.len();
        let mut completed_bytes = 0u64;
        let mut buf = vec![0u8; IO_BUF_SIZE];
        let mut last_emit = Instant::now();

        progress(ProgressEvent {
            stage: stage_label.to_string(),
            completed: 0,
            total: Some(total_files),
            current: String::new(),
            current_bytes: 0,
            byte_progress: None,
        });

        for file_idx in 0..total_files {
            if cancelled.load(Ordering::SeqCst) {
                return Err("Extraction cancelled.".to_string());
            }
            let entry = &self.files[file_idx];
            let current_name = entry.rel_path.to_string_lossy().into_owned();
            let dest = out_dir.join(&entry.rel_path);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("Failed to create parent dir for {}: {e}", dest.display())
                })?;
            }

            let out_file = File::create(&dest)
                .map_err(|e| format!("Failed to create {}: {e}", dest.display()))?;
            let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, out_file);
            let mut file_copied = 0u64;

            if entry.data_size > 0 {
                self.reader
                    .seek(SeekFrom::Start(entry.data_offset))
                    .map_err(|e| {
                        format!(
                            "Failed to seek to RomFS file {} at 0x{:X}: {e}",
                            entry.rel_path.display(),
                            entry.data_offset
                        )
                    })?;
                let mut remaining = entry.data_size;
                while remaining > 0 {
                    if cancelled.load(Ordering::SeqCst) {
                        return Err("Extraction cancelled.".to_string());
                    }
                    let to_read = (buf.len() as u64).min(remaining) as usize;
                    self.reader.read_exact(&mut buf[..to_read]).map_err(|e| {
                        format!(
                            "Failed to read RomFS file {}: {e}",
                            entry.rel_path.display()
                        )
                    })?;
                    writer
                        .write_all(&buf[..to_read])
                        .map_err(|e| format!("Failed to write {}: {e}", dest.display()))?;
                    remaining -= to_read as u64;
                    file_copied += to_read as u64;
                    completed_bytes += to_read as u64;

                    if last_emit.elapsed() >= Duration::from_millis(50) {
                        progress(ProgressEvent {
                            stage: stage_label.to_string(),
                            completed: file_idx,
                            total: Some(total_files),
                            current: current_name.clone(),
                            current_bytes: file_copied,
                            byte_progress: None,
                        });
                        last_emit = Instant::now();
                    }
                }
            }

            writer
                .flush()
                .map_err(|e| format!("Failed to flush {}: {e}", dest.display()))?;
            on_file(&current_name, entry.data_size, file_idx + 1, completed_bytes);
        }

        progress(ProgressEvent {
            stage: stage_label.to_string(),
            completed: total_files,
            total: Some(total_files),
            current: String::new(),
            current_bytes: completed_bytes,
            byte_progress: None,
        });

        Ok((total_files, completed_bytes))
    }

    pub fn into_inner(self) -> R {
        self.reader
    }
}

/// Extract a pre-parsed RomFS tree in parallel using scoped worker threads.
///
/// Each worker thread invokes `open_reader()` once to obtain an independent `Read + Seek`
/// stream (its own OS file handle), eliminating lock contention and seek conflicts.
#[allow(clippy::too_many_arguments)]
pub fn extract_romfs_entries_parallel<R, F, P>(
    dirs: &[PathBuf],
    files: &[RomFsFileEntry],
    out_dir: &Path,
    stage_label: &str,
    open_reader: F,
    cancelled: &AtomicBool,
    progress: &mut P,
) -> Result<(usize, u64), String>
where
    R: Read + Seek,
    F: Fn() -> Result<R, String> + Sync,
    P: FnMut(ProgressEvent),
{
    extract_romfs_entries_parallel_with_callback(
        dirs,
        files,
        out_dir,
        stage_label,
        open_reader,
        cancelled,
        progress,
        &mut |_, _, _, _| {},
    )
}

/// Parallel RomFS extraction that also invokes `on_file` on the calling thread after
/// each file completes with `(rel_path, file_size, completed_files, completed_bytes)`.
#[allow(clippy::too_many_arguments)]
pub fn extract_romfs_entries_parallel_with_callback<R, F, P, C>(
    dirs: &[PathBuf],
    files: &[RomFsFileEntry],
    out_dir: &Path,
    stage_label: &str,
    open_reader: F,
    cancelled: &AtomicBool,
    progress: &mut P,
    on_file: &mut C,
) -> Result<(usize, u64), String>
where
    R: Read + Seek,
    F: Fn() -> Result<R, String> + Sync,
    P: FnMut(ProgressEvent),
    C: FnMut(&str, u64, usize, u64),
{
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("Failed to create {}: {e}", out_dir.display()))?;

    for rel_dir in dirs {
        if cancelled.load(Ordering::SeqCst) {
            return Err("Extraction cancelled.".to_string());
        }
        let dir_path = out_dir.join(rel_dir);
        fs::create_dir_all(&dir_path)
            .map_err(|e| format!("Failed to create directory {}: {e}", dir_path.display()))?;
    }

    let total_files = files.len();
    progress(ProgressEvent {
        stage: stage_label.to_string(),
        completed: 0,
        total: Some(total_files),
        current: String::new(),
        current_bytes: 0,
        byte_progress: None,
    });

    if total_files == 0 {
        return Ok((0, 0));
    }

    // Leave CPU/I/O headroom for the OS and GUI thread (1–4 concurrent workers).
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .saturating_sub(2)
        .clamp(1, 4)
        .min(total_files);

    let open_reader = &open_reader;
    let next_idx = AtomicUsize::new(0);
    let completed_files = AtomicUsize::new(0);
    let completed_bytes = AtomicU64::new(0);
    let aborted = AtomicBool::new(false);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    enum WorkerMsg {
        Progress(ProgressEvent),
        FileDone {
            rel_path: String,
            file_size: u64,
            done_files: usize,
            done_bytes: u64,
        },
    }

    let (tx, rx) = mpsc::channel::<WorkerMsg>();

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let tx = tx.clone();
            let next_idx = &next_idx;
            let completed_files = &completed_files;
            let completed_bytes = &completed_bytes;
            let aborted = &aborted;
            let first_err = &first_err;
            scope.spawn(move || {
                let mut reader = match open_reader() {
                    Ok(r) => r,
                    Err(e) => {
                        aborted.store(true, Ordering::SeqCst);
                        let mut guard = first_err.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(e);
                        }
                        return;
                    }
                };
                let mut buf = vec![0u8; IO_BUF_SIZE];
                let mut last_emit = Instant::now();

                loop {
                    if cancelled.load(Ordering::SeqCst) || aborted.load(Ordering::SeqCst) {
                        if cancelled.load(Ordering::SeqCst) {
                            let mut guard = first_err.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some("Extraction cancelled.".to_string());
                            }
                        }
                        return;
                    }

                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= total_files {
                        return;
                    }

                    let entry = &files[idx];
                    let dest = out_dir.join(&entry.rel_path);
                    let res: Result<(), String> = (|| {
                        if let Some(parent) = dest.parent()
                            && !parent.exists()
                        {
                            fs::create_dir_all(parent).map_err(|e| {
                                format!("Failed to create parent dir for {}: {e}", dest.display())
                            })?;
                        }
                        let out_file = File::create(&dest)
                            .map_err(|e| format!("Failed to create {}: {e}", dest.display()))?;
                        let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, out_file);
                        let mut file_copied = 0u64;

                        if entry.data_size > 0 {
                            reader
                                .seek(SeekFrom::Start(entry.data_offset))
                                .map_err(|e| {
                                    format!(
                                        "Failed to seek to RomFS file {} at 0x{:X}: {e}",
                                        entry.rel_path.display(),
                                        entry.data_offset
                                    )
                                })?;
                            let mut remaining = entry.data_size;
                            while remaining > 0 {
                                if cancelled.load(Ordering::SeqCst)
                                    || aborted.load(Ordering::SeqCst)
                                {
                                    return Err("Extraction cancelled.".to_string());
                                }
                                let to_read = (buf.len() as u64).min(remaining) as usize;
                                reader.read_exact(&mut buf[..to_read]).map_err(|e| {
                                    format!(
                                        "Failed to read RomFS file {}: {e}",
                                        entry.rel_path.display()
                                    )
                                })?;
                                writer.write_all(&buf[..to_read]).map_err(|e| {
                                    format!("Failed to write {}: {e}", dest.display())
                                })?;
                                remaining -= to_read as u64;
                                file_copied += to_read as u64;
                                completed_bytes.fetch_add(to_read as u64, Ordering::Relaxed);

                                if last_emit.elapsed() >= Duration::from_millis(80) {
                                    let done = completed_files.load(Ordering::Relaxed);
                                    let _ = tx.send(WorkerMsg::Progress(ProgressEvent {
                                        stage: stage_label.to_string(),
                                        completed: done,
                                        total: Some(total_files),
                                        current: entry.rel_path.to_string_lossy().into_owned(),
                                        current_bytes: file_copied,
                                        byte_progress: None,
                                    }));
                                    last_emit = Instant::now();
                                }
                            }
                        }

                        writer
                            .flush()
                            .map_err(|e| format!("Failed to flush {}: {e}", dest.display()))?;
                        let done = completed_files.fetch_add(1, Ordering::Relaxed) + 1;
                        let bytes = completed_bytes.load(Ordering::Relaxed);
                        let _ = tx.send(WorkerMsg::FileDone {
                            rel_path: entry.rel_path.to_string_lossy().into_owned(),
                            file_size: entry.data_size,
                            done_files: done,
                            done_bytes: bytes,
                        });
                        Ok(())
                    })();

                    if let Err(e) = res {
                        aborted.store(true, Ordering::SeqCst);
                        let mut guard = first_err.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(e);
                        }
                        return;
                    }
                }
            });
        }
        drop(tx);
        for msg in rx {
            match msg {
                WorkerMsg::Progress(ev) => progress(ev),
                WorkerMsg::FileDone {
                    rel_path,
                    file_size,
                    done_files,
                    done_bytes,
                } => on_file(&rel_path, file_size, done_files, done_bytes),
            }
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }

    let total_copied = completed_bytes.load(Ordering::Relaxed);
    progress(ProgressEvent {
        stage: stage_label.to_string(),
        completed: total_files,
        total: Some(total_files),
        current: String::new(),
        current_bytes: total_copied,
        byte_progress: None,
    });

    Ok((total_files, total_copied))
}

struct DirEntryRaw<'a> {
    sibling: u32,
    child: u32,
    file: u32,
    name: &'a str,
}

struct FileEntryRaw<'a> {
    sibling: u32,
    data_offset: u64,
    data_size: u64,
    name: &'a str,
}

fn parse_dir_entry(dir_table: &[u8], offset: u32) -> Result<DirEntryRaw<'_>, String> {
    let off = offset as usize;
    let hdr_end = off
        .checked_add(DIR_ENTRY_HEADER_SIZE)
        .ok_or_else(|| "RomFS dir entry offset overflow".to_string())?;
    if hdr_end > dir_table.len() {
        return Err(format!(
            "RomFS dir entry at 0x{offset:X} out of bounds (table size 0x{:X})",
            dir_table.len()
        ));
    }
    let sibling = u32::from_le_bytes(dir_table[off + 0x04..off + 0x08].try_into().unwrap());
    let child = u32::from_le_bytes(dir_table[off + 0x08..off + 0x0C].try_into().unwrap());
    let file = u32::from_le_bytes(dir_table[off + 0x0C..off + 0x10].try_into().unwrap());
    let name_len =
        u32::from_le_bytes(dir_table[off + 0x14..off + 0x18].try_into().unwrap()) as usize;
    let name_end = hdr_end
        .checked_add(name_len)
        .ok_or_else(|| "RomFS dir name_len overflow".to_string())?;
    if name_end > dir_table.len() {
        return Err(format!(
            "RomFS dir entry name at 0x{offset:X} (len {name_len}) exceeds dir_table"
        ));
    }
    let name = std::str::from_utf8(&dir_table[hdr_end..name_end])
        .map_err(|e| format!("RomFS dir name at 0x{offset:X} is not valid UTF-8: {e}"))?;
    Ok(DirEntryRaw {
        sibling,
        child,
        file,
        name,
    })
}

fn parse_file_entry(file_table: &[u8], offset: u32) -> Result<FileEntryRaw<'_>, String> {
    let off = offset as usize;
    let hdr_end = off
        .checked_add(FILE_ENTRY_HEADER_SIZE)
        .ok_or_else(|| "RomFS file entry offset overflow".to_string())?;
    if hdr_end > file_table.len() {
        return Err(format!(
            "RomFS file entry at 0x{offset:X} out of bounds (table size 0x{:X})",
            file_table.len()
        ));
    }
    let sibling = u32::from_le_bytes(file_table[off + 0x04..off + 0x08].try_into().unwrap());
    let data_offset = u64::from_le_bytes(file_table[off + 0x08..off + 0x10].try_into().unwrap());
    let data_size = u64::from_le_bytes(file_table[off + 0x10..off + 0x18].try_into().unwrap());
    let name_len =
        u32::from_le_bytes(file_table[off + 0x1C..off + 0x20].try_into().unwrap()) as usize;
    let name_end = hdr_end
        .checked_add(name_len)
        .ok_or_else(|| "RomFS file name_len overflow".to_string())?;
    if name_end > file_table.len() {
        return Err(format!(
            "RomFS file entry name at 0x{offset:X} (len {name_len}) exceeds file_table"
        ));
    }
    let name = std::str::from_utf8(&file_table[hdr_end..name_end])
        .map_err(|e| format!("RomFS file name at 0x{offset:X} is not valid UTF-8: {e}"))?;
    Ok(FileEntryRaw {
        sibling,
        data_offset,
        data_size,
        name,
    })
}

/// Iterative DFS over Switch RomFS directory and file linked lists.
fn traverse_romfs(
    dir_table: &[u8],
    file_table: &[u8],
    file_partition_ofs: u64,
    total_len: u64,
) -> Result<(Vec<PathBuf>, Vec<RomFsFileEntry>, u64), String> {
    if dir_table.is_empty() {
        return Ok((Vec::new(), Vec::new(), 0));
    }

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    let mut visited_dirs: HashSet<u32> = HashSet::new();
    let mut visited_files: HashSet<u32> = HashSet::new();

    // Stack items: (dir_offset, rel_path, depth)
    let mut stack: Vec<(u32, PathBuf, usize)> = vec![(0, PathBuf::new(), 0)];
    visited_dirs.insert(0);

    while let Some((dir_off, rel_path, depth)) = stack.pop() {
        if depth > MAX_DIR_DEPTH {
            return Err(format!(
                "RomFS directory nesting exceeds maximum depth {MAX_DIR_DEPTH}"
            ));
        }

        let dir_entry = parse_dir_entry(dir_table, dir_off)?;
        if dir_off != 0 {
            dirs.push(rel_path.clone());
        }

        // Track sibling names inside this directory to prevent collisions.
        let mut names_in_dir: HashSet<&str> = HashSet::new();

        // Walk file linked list inside this directory.
        let mut cur_file = dir_entry.file;
        while cur_file != ROMFS_NO_ENTRY {
            if !visited_files.insert(cur_file) {
                return Err(format!(
                    "RomFS file linked-list cycle detected at offset 0x{cur_file:X}"
                ));
            }
            let f = parse_file_entry(file_table, cur_file)?;
            let safe_name =
                checked_name(f.name).map_err(|e| format!("RomFS file has unsafe name: {e}"))?;
            if !names_in_dir.insert(safe_name) {
                return Err(format!(
                    "RomFS duplicate entry name {safe_name:?} in directory {}",
                    rel_path.display()
                ));
            }
            let abs_ofs = file_partition_ofs
                .checked_add(f.data_offset)
                .ok_or_else(|| format!("RomFS file {safe_name:?} offset overflow"))?;
            let abs_end = abs_ofs
                .checked_add(f.data_size)
                .ok_or_else(|| format!("RomFS file {safe_name:?} size overflow"))?;
            if abs_end > total_len {
                return Err(format!(
                    "RomFS file {safe_name:?} (0x{abs_ofs:X}..0x{abs_end:X}) exceeds stream length 0x{total_len:X}"
                ));
            }
            total_bytes = total_bytes
                .checked_add(f.data_size)
                .ok_or_else(|| "RomFS total extracted size overflow".to_string())?;
            files.push(RomFsFileEntry {
                rel_path: rel_path.join(safe_name),
                data_offset: abs_ofs,
                data_size: f.data_size,
            });
            cur_file = f.sibling;
        }

        // Collect child directories in linked-list order, then push in reverse for deterministic DFS.
        let mut child_dirs = Vec::new();
        let mut cur_child = dir_entry.child;
        while cur_child != ROMFS_NO_ENTRY {
            if !visited_dirs.insert(cur_child) {
                return Err(format!(
                    "RomFS directory cycle detected at offset 0x{cur_child:X}"
                ));
            }
            let child = parse_dir_entry(dir_table, cur_child)?;
            let safe_name = checked_name(child.name)
                .map_err(|e| format!("RomFS directory has unsafe name: {e}"))?;
            if !names_in_dir.insert(safe_name) {
                return Err(format!(
                    "RomFS duplicate entry name {safe_name:?} in directory {}",
                    rel_path.display()
                ));
            }
            child_dirs.push((cur_child, rel_path.join(safe_name), depth + 1));
            cur_child = child.sibling;
        }
        for item in child_dirs.into_iter().rev() {
            stack.push(item);
        }
    }

    Ok((dirs, files, total_bytes))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn align4(n: usize) -> usize {
        (n + 3) & !3
    }

    fn append_dir(
        buf: &mut Vec<u8>,
        parent: u32,
        sibling: u32,
        child: u32,
        file: u32,
        name: &str,
    ) -> u32 {
        let off = buf.len() as u32;
        buf.extend_from_slice(&parent.to_le_bytes());
        buf.extend_from_slice(&sibling.to_le_bytes());
        buf.extend_from_slice(&child.to_le_bytes());
        buf.extend_from_slice(&file.to_le_bytes());
        buf.extend_from_slice(&ROMFS_NO_ENTRY.to_le_bytes()); // hash
        buf.extend_from_slice(&(name.len() as u32).to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.resize(off as usize + DIR_ENTRY_HEADER_SIZE + align4(name.len()), 0);
        off
    }

    fn append_file(
        buf: &mut Vec<u8>,
        parent: u32,
        sibling: u32,
        data_ofs: u64,
        data_size: u64,
        name: &str,
    ) -> u32 {
        let off = buf.len() as u32;
        buf.extend_from_slice(&parent.to_le_bytes());
        buf.extend_from_slice(&sibling.to_le_bytes());
        buf.extend_from_slice(&data_ofs.to_le_bytes());
        buf.extend_from_slice(&data_size.to_le_bytes());
        buf.extend_from_slice(&ROMFS_NO_ENTRY.to_le_bytes()); // hash
        buf.extend_from_slice(&(name.len() as u32).to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.resize(
            off as usize + FILE_ENTRY_HEADER_SIZE + align4(name.len()),
            0,
        );
        off
    }

    fn build_romfs(dir_table: &[u8], file_table: &[u8], file_data: &[u8]) -> Vec<u8> {
        let dir_table_ofs = ROMFS_HEADER_SIZE;
        let file_table_ofs = dir_table_ofs + dir_table.len() as u64;
        let file_part_ofs = file_table_ofs + file_table.len() as u64;

        let mut out = Vec::new();
        out.extend_from_slice(&ROMFS_HEADER_SIZE.to_le_bytes());
        out.extend_from_slice(&ROMFS_HEADER_SIZE.to_le_bytes()); // dir_hash_ofs
        out.extend_from_slice(&0u64.to_le_bytes()); // dir_hash_size
        out.extend_from_slice(&dir_table_ofs.to_le_bytes());
        out.extend_from_slice(&(dir_table.len() as u64).to_le_bytes());
        out.extend_from_slice(&file_table_ofs.to_le_bytes()); // file_hash_ofs
        out.extend_from_slice(&0u64.to_le_bytes()); // file_hash_size
        out.extend_from_slice(&file_table_ofs.to_le_bytes());
        out.extend_from_slice(&(file_table.len() as u64).to_le_bytes());
        out.extend_from_slice(&file_part_ofs.to_le_bytes());
        out.extend_from_slice(dir_table);
        out.extend_from_slice(file_table);
        out.extend_from_slice(file_data);
        out
    }

    #[test]
    fn test_romfs_extract_tree_including_empty_dir() {
        let mut dir_table = Vec::new();
        let mut file_table = Vec::new();
        let mut file_data = Vec::new();

        // Reserve root dir (0x18 bytes), then "sub" dir, then "empty" dir.
        let root_off = append_dir(
            &mut dir_table,
            0,
            ROMFS_NO_ENTRY,
            ROMFS_NO_ENTRY,
            ROMFS_NO_ENTRY,
            "",
        );
        let sub_off = append_dir(
            &mut dir_table,
            root_off,
            ROMFS_NO_ENTRY,
            ROMFS_NO_ENTRY,
            ROMFS_NO_ENTRY,
            "sub",
        );
        let empty_off = append_dir(
            &mut dir_table,
            root_off,
            ROMFS_NO_ENTRY,
            ROMFS_NO_ENTRY,
            ROMFS_NO_ENTRY,
            "empty",
        );

        // Link root -> child=sub, sub -> sibling=empty
        dir_table[0x08..0x0C].copy_from_slice(&sub_off.to_le_bytes());
        dir_table[sub_off as usize + 0x04..sub_off as usize + 0x08]
            .copy_from_slice(&empty_off.to_le_bytes());

        // Files: root/hello.txt ("hi!"), sub/data.bin ("0123456789")
        let f1_ofs = file_data.len() as u64;
        file_data.extend_from_slice(b"hi!");
        let f1 = append_file(
            &mut file_table,
            root_off,
            ROMFS_NO_ENTRY,
            f1_ofs,
            3,
            "hello.txt",
        );
        dir_table[0x0C..0x10].copy_from_slice(&f1.to_le_bytes());

        let f2_ofs = file_data.len() as u64;
        file_data.extend_from_slice(b"0123456789");
        let f2 = append_file(
            &mut file_table,
            sub_off,
            ROMFS_NO_ENTRY,
            f2_ofs,
            10,
            "data.bin",
        );
        dir_table[sub_off as usize + 0x0C..sub_off as usize + 0x10]
            .copy_from_slice(&f2.to_le_bytes());

        let raw = build_romfs(&dir_table, &file_table, &file_data);
        let mut romfs = RomFs::open(Cursor::new(raw)).unwrap();
        assert_eq!(romfs.files().len(), 2);
        assert_eq!(romfs.dirs().len(), 2);
        assert_eq!(romfs.total_bytes(), 13);

        let tmp = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let mut events = Vec::new();
        let (n_files, n_bytes) = romfs
            .extract_all(tmp.path(), "Extracting RomFS", &cancel, &mut |e| {
                events.push(e)
            })
            .unwrap();
        assert_eq!(n_files, 2);
        assert_eq!(n_bytes, 13);
        assert!(!events.is_empty());
        assert_eq!(fs::read(tmp.path().join("hello.txt")).unwrap(), b"hi!");
        assert_eq!(
            fs::read(tmp.path().join("sub/data.bin")).unwrap(),
            b"0123456789"
        );
        assert!(tmp.path().join("empty").is_dir());
    }

    #[test]
    fn test_romfs_rejects_dir_cycle_and_unsafe_name() {
        // Directory cycle: root -> child = root (0)
        let mut dir_table = Vec::new();
        append_dir(&mut dir_table, 0, ROMFS_NO_ENTRY, 0, ROMFS_NO_ENTRY, "");
        let raw_cycle = build_romfs(&dir_table, &[], &[]);
        let err = RomFs::open(Cursor::new(raw_cycle)).err().unwrap();
        assert!(err.contains("cycle"), "got: {err}");

        // Unsafe traversal filename "../escape"
        let mut dt2 = Vec::new();
        let mut ft2 = Vec::new();
        let f = append_file(&mut ft2, 0, ROMFS_NO_ENTRY, 0, 0, "../escape");
        append_dir(&mut dt2, 0, ROMFS_NO_ENTRY, ROMFS_NO_ENTRY, f, "");
        let raw_bad = build_romfs(&dt2, &ft2, &[]);
        let err2 = RomFs::open(Cursor::new(raw_bad)).err().unwrap();
        assert!(err2.contains("unsafe"), "got: {err2}");
    }
}
