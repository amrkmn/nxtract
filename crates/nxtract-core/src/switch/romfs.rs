use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::extractor::ProgressEvent;
use crate::switch::io::{
    BoolErr, StrErr, SubReader, checked_name, le_u32, le_u64, read_exact_at, stream_len,
};

const HEADER_SIZE: u64 = 0x50;
const NO_ENTRY: u32 = u32::MAX;
const IO_BUF_SIZE: usize = 256 * 1024;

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

pub struct RomFs<R> {
    reader: R,
    header: RomFsHeader,
    dirs: Vec<PathBuf>,
    files: Vec<RomFsFileEntry>,
    total_bytes: u64,
}

fn copy_romfs_file<R: Read + Seek>(
    reader: &mut R,
    entry: &RomFsFileEntry,
    out_dir: &Path,
    buf: &mut [u8],
    is_cancelled: &impl Fn() -> bool,
    mut on_chunk: impl FnMut(u64, u64),
) -> Result<(), String> {
    let dest = out_dir.join(&entry.rel_path);
    if let Some(parent) = dest.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent).ctx("mkdir parent")?;
    }
    let mut writer = BufWriter::with_capacity(IO_BUF_SIZE, File::create(&dest).ctx("create")?);
    let mut copied = 0u64;
    if entry.data_size > 0 {
        reader
            .seek(SeekFrom::Start(entry.data_offset))
            .ctx("seek RomFS")?;
        let mut remaining = entry.data_size;
        while remaining > 0 {
            (!is_cancelled()).or_err("Extraction cancelled.")?;
            let take = (buf.len() as u64).min(remaining) as usize;
            reader.read_exact(&mut buf[..take]).ctx("read RomFS")?;
            writer.write_all(&buf[..take]).ctx("write RomFS")?;
            remaining -= take as u64;
            copied += take as u64;
            on_chunk(take as u64, copied);
        }
    }
    writer.flush().ctx("flush RomFS")
}

fn create_dirs(out_dir: &Path, dirs: &[PathBuf], cancelled: &AtomicBool) -> Result<(), String> {
    fs::create_dir_all(out_dir).ctx("mkdir out")?;
    for dir in dirs {
        (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
        fs::create_dir_all(out_dir.join(dir)).ctx("mkdir sub")?;
    }
    Ok(())
}

impl<R: Read + Seek> RomFs<R> {
    pub fn open(mut reader: R) -> Result<Self, String> {
        let total_len = stream_len(&mut reader).ctx("RomFS len")?;
        (total_len >= HEADER_SIZE).or_err("RomFS too small")?;
        let mut raw = [0u8; HEADER_SIZE as usize];
        read_exact_at(&mut reader, 0, &mut raw).ctx("read RomFS hdr")?;
        let header = RomFsHeader {
            header_size: le_u64(&raw, 0x00),
            dir_hash_table_ofs: le_u64(&raw, 0x08),
            dir_hash_table_size: le_u64(&raw, 0x10),
            dir_table_ofs: le_u64(&raw, 0x18),
            dir_table_size: le_u64(&raw, 0x20),
            file_hash_table_ofs: le_u64(&raw, 0x28),
            file_hash_table_size: le_u64(&raw, 0x30),
            file_table_ofs: le_u64(&raw, 0x38),
            file_table_size: le_u64(&raw, 0x40),
            file_partition_ofs: le_u64(&raw, 0x48),
        };
        (header.header_size == HEADER_SIZE && header.file_partition_ofs <= total_len)
            .or_err("Invalid RomFS header")?;
        for (offset, size) in [
            (header.dir_hash_table_ofs, header.dir_hash_table_size),
            (header.dir_table_ofs, header.dir_table_size),
            (header.file_hash_table_ofs, header.file_hash_table_size),
            (header.file_table_ofs, header.file_table_size),
        ] {
            offset
                .checked_add(size)
                .is_some_and(|end| end <= total_len)
                .or_err("RomFS table OOB")?;
        }
        (header.dir_table_size <= 256 << 20 && header.file_table_size <= 256 << 20)
            .or_err("RomFS table too large")?;
        let mut dir_table = vec![0u8; header.dir_table_size as usize];
        if !dir_table.is_empty() {
            read_exact_at(&mut reader, header.dir_table_ofs, &mut dir_table)
                .ctx("read dir_table")?;
        }
        let mut file_table = vec![0u8; header.file_table_size as usize];
        if !file_table.is_empty() {
            read_exact_at(&mut reader, header.file_table_ofs, &mut file_table)
                .ctx("read file_table")?;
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
    pub fn into_inner(self) -> R {
        self.reader
    }

    pub fn open_file(&mut self, index: usize) -> Result<SubReader<&mut R>, String> {
        let entry = self.files.get(index).ctx("RomFS index OOB")?;
        SubReader::new(&mut self.reader, entry.data_offset, entry.data_size).ctx("open RomFS file")
    }

    pub fn extract_all<P: FnMut(ProgressEvent)>(
        &mut self,
        out_dir: &Path,
        stage: &str,
        cancelled: &AtomicBool,
        on_progress: &mut P,
    ) -> Result<(usize, u64), String> {
        self.extract_all_with_callback(out_dir, stage, cancelled, on_progress, &mut |_, _, _, _| {})
    }

    pub fn extract_all_with_callback<P: FnMut(ProgressEvent), F: FnMut(&str, u64, usize, u64)>(
        &mut self,
        out_dir: &Path,
        stage: &str,
        cancelled: &AtomicBool,
        on_progress: &mut P,
        on_file: &mut F,
    ) -> Result<(usize, u64), String> {
        create_dirs(out_dir, &self.dirs, cancelled)?;
        let file_count = self.files.len();
        let (mut done_bytes, mut buf, mut last_emit) =
            (0u64, vec![0u8; IO_BUF_SIZE], Instant::now());
        on_progress(ProgressEvent::determinate(stage, 0, file_count, "", 0));
        for idx in 0..file_count {
            (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
            let entry = &self.files[idx];
            let rel_name = entry.rel_path.to_string_lossy().into_owned();
            copy_romfs_file(
                &mut self.reader,
                entry,
                out_dir,
                &mut buf,
                &|| cancelled.load(Ordering::SeqCst),
                |chunk, copied| {
                    done_bytes += chunk;
                    if last_emit.elapsed() >= Duration::from_millis(50) {
                        on_progress(ProgressEvent::determinate(
                            stage, idx, file_count, &rel_name, copied,
                        ));
                        last_emit = Instant::now();
                    }
                },
            )?;
            on_file(&rel_name, entry.data_size, idx + 1, done_bytes);
        }
        on_progress(ProgressEvent::determinate(
            stage, file_count, file_count, "", done_bytes,
        ));
        Ok((file_count, done_bytes))
    }
}

#[allow(clippy::too_many_arguments)]
pub fn extract_romfs_entries_parallel<
    R: Read + Seek,
    F: Fn() -> Result<R, String> + Sync,
    P: FnMut(ProgressEvent),
>(
    dirs: &[PathBuf],
    files: &[RomFsFileEntry],
    out_dir: &Path,
    stage: &str,
    open_reader: F,
    cancelled: &AtomicBool,
    on_progress: &mut P,
) -> Result<(usize, u64), String> {
    extract_romfs_entries_parallel_with_callback(
        dirs,
        files,
        out_dir,
        stage,
        open_reader,
        cancelled,
        on_progress,
        &mut |_, _, _, _| {},
    )
}

#[allow(clippy::too_many_arguments)]
pub fn extract_romfs_entries_parallel_with_callback<
    R: Read + Seek,
    F: Fn() -> Result<R, String> + Sync,
    P: FnMut(ProgressEvent),
    C: FnMut(&str, u64, usize, u64),
>(
    dirs: &[PathBuf],
    files: &[RomFsFileEntry],
    out_dir: &Path,
    stage: &str,
    open_reader: F,
    cancelled: &AtomicBool,
    on_progress: &mut P,
    on_file: &mut C,
) -> Result<(usize, u64), String> {
    create_dirs(out_dir, dirs, cancelled)?;
    let file_count = files.len();
    on_progress(ProgressEvent::determinate(stage, 0, file_count, "", 0));
    if file_count == 0 {
        return Ok((0, 0));
    }

    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .saturating_sub(2)
        .clamp(1, 4)
        .min(file_count);
    let next_idx = AtomicUsize::new(0);
    let done_files = AtomicUsize::new(0);
    let done_bytes = AtomicU64::new(0);
    let aborted = AtomicBool::new(false);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    enum Msg {
        Progress(ProgressEvent),
        Done(String, u64, usize, u64),
    }
    let (tx, rx) = mpsc::channel::<Msg>();
    let record_err = |err: String| {
        aborted.store(true, Ordering::SeqCst);
        first_err.lock().unwrap().get_or_insert(err);
    };

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let tx = tx.clone();
            let (open_reader, next_idx, done_files, done_bytes, aborted, record_err) = (
                &open_reader,
                &next_idx,
                &done_files,
                &done_bytes,
                &aborted,
                &record_err,
            );
            scope.spawn(move || {
                let mut reader = match open_reader() {
                    Ok(reader) => reader,
                    Err(err) => {
                        record_err(err);
                        return;
                    }
                };
                let (mut buf, mut last_emit) = (vec![0u8; IO_BUF_SIZE], Instant::now());
                loop {
                    if cancelled.load(Ordering::SeqCst) {
                        record_err("Extraction cancelled.".into());
                        return;
                    }
                    if aborted.load(Ordering::SeqCst) {
                        return;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(entry) = files.get(idx) else { return };
                    let rel_name = entry.rel_path.to_string_lossy().into_owned();
                    let is_stopped =
                        || cancelled.load(Ordering::SeqCst) || aborted.load(Ordering::SeqCst);
                    let res = copy_romfs_file(
                        &mut reader,
                        entry,
                        out_dir,
                        &mut buf,
                        &is_stopped,
                        |chunk, copied| {
                            done_bytes.fetch_add(chunk, Ordering::Relaxed);
                            if last_emit.elapsed() >= Duration::from_millis(80) {
                                let _ = tx.send(Msg::Progress(ProgressEvent::determinate(
                                    stage,
                                    done_files.load(Ordering::Relaxed),
                                    file_count,
                                    &rel_name,
                                    copied,
                                )));
                                last_emit = Instant::now();
                            }
                        },
                    );
                    if let Err(err) = res {
                        record_err(err);
                        return;
                    }
                    let completed = done_files.fetch_add(1, Ordering::Relaxed) + 1;
                    let _ = tx.send(Msg::Done(
                        rel_name,
                        entry.data_size,
                        completed,
                        done_bytes.load(Ordering::Relaxed),
                    ));
                }
            });
        }
        drop(tx);
        for msg in rx {
            match msg {
                Msg::Progress(event) => on_progress(event),
                Msg::Done(rel_path, size, completed, total) => {
                    on_file(&rel_path, size, completed, total)
                }
            }
        }
    });
    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }
    let total_bytes = done_bytes.load(Ordering::Relaxed);
    on_progress(ProgressEvent::determinate(
        stage,
        file_count,
        file_count,
        "",
        total_bytes,
    ));
    Ok((file_count, total_bytes))
}

fn parse_entry(
    table: &[u8],
    offset: u32,
    header_size: usize,
    name_len_ofs: usize,
) -> Result<(&[u8], &str), String> {
    let start = offset as usize;
    let header_end = start.checked_add(header_size).ctx("RomFS entry overflow")?;
    (header_end <= table.len()).or_err("RomFS entry OOB")?;
    let name_end = header_end
        .checked_add(le_u32(table, start + name_len_ofs) as usize)
        .ctx("RomFS name overflow")?;
    (name_end <= table.len()).or_err("RomFS name OOB")?;
    Ok((
        &table[start..header_end],
        std::str::from_utf8(&table[header_end..name_end]).ctx("RomFS UTF-8")?,
    ))
}

fn traverse_romfs(
    dir_table: &[u8],
    file_table: &[u8],
    file_partition_ofs: u64,
    total_len: u64,
) -> Result<(Vec<PathBuf>, Vec<RomFsFileEntry>, u64), String> {
    if dir_table.is_empty() {
        return Ok((vec![], vec![], 0));
    }
    let (mut dirs, mut files, mut total_bytes) = (Vec::new(), Vec::new(), 0u64);
    let (mut visited_dirs, mut visited_files) = (HashSet::from([0u32]), HashSet::new());
    let mut stack = vec![(0u32, PathBuf::new(), 0usize)];

    while let Some((dir_ofs, rel_path, depth)) = stack.pop() {
        (depth <= 128).or_err("RomFS exceeds max depth")?;
        let (dir_hdr, _) = parse_entry(dir_table, dir_ofs, 0x18, 0x14)?;
        if dir_ofs != 0 {
            dirs.push(rel_path.clone());
        }
        let mut seen_names = HashSet::new();

        let mut file_ofs = le_u32(dir_hdr, 0x0C);
        while file_ofs != NO_ENTRY {
            visited_files.insert(file_ofs).or_err("RomFS file cycle")?;
            let (file_hdr, name) = parse_entry(file_table, file_ofs, 0x20, 0x1C)?;
            let safe_name = checked_name(name)?;
            seen_names
                .insert(safe_name)
                .or_err("RomFS duplicate entry")?;
            let (data_ofs, data_size) = (le_u64(file_hdr, 0x08), le_u64(file_hdr, 0x10));
            let abs_ofs = file_partition_ofs
                .checked_add(data_ofs)
                .ctx("RomFS file ofs overflow")?;
            let end_ofs = abs_ofs
                .checked_add(data_size)
                .ctx("RomFS file sz overflow")?;
            (end_ofs <= total_len).or_err("RomFS file exceeds stream")?;
            total_bytes = total_bytes
                .checked_add(data_size)
                .ctx("RomFS total overflow")?;
            files.push(RomFsFileEntry {
                rel_path: rel_path.join(safe_name),
                data_offset: abs_ofs,
                data_size,
            });
            file_ofs = le_u32(file_hdr, 4);
        }
        let (mut children, mut child_ofs) = (Vec::new(), le_u32(dir_hdr, 8));
        while child_ofs != NO_ENTRY {
            visited_dirs
                .insert(child_ofs)
                .or_err("RomFS directory cycle")?;
            let (child_hdr, name) = parse_entry(dir_table, child_ofs, 0x18, 0x14)?;
            let safe_name = checked_name(name)?;
            seen_names
                .insert(safe_name)
                .or_err("RomFS duplicate entry")?;
            children.push((child_ofs, rel_path.join(safe_name), depth + 1));
            child_ofs = le_u32(child_hdr, 4);
        }
        stack.extend(children.into_iter().rev());
    }
    Ok((dirs, files, total_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn align4(len: usize) -> usize {
        (len + 3) & !3
    }

    fn add_dir(
        buf: &mut Vec<u8>,
        parent: u32,
        sibling: u32,
        child: u32,
        file: u32,
        name: &str,
    ) -> u32 {
        let offset = buf.len() as u32;
        for word in [parent, sibling, child, file, NO_ENTRY, name.len() as u32] {
            buf.extend_from_slice(&word.to_le_bytes());
        }
        buf.extend_from_slice(name.as_bytes());
        buf.resize(offset as usize + 0x18 + align4(name.len()), 0);
        offset
    }

    fn add_file(
        buf: &mut Vec<u8>,
        parent: u32,
        sibling: u32,
        ofs: u64,
        size: u64,
        name: &str,
    ) -> u32 {
        let offset = buf.len() as u32;
        for chunk in [
            &parent.to_le_bytes()[..],
            &sibling.to_le_bytes(),
            &ofs.to_le_bytes(),
            &size.to_le_bytes(),
            &NO_ENTRY.to_le_bytes(),
            &(name.len() as u32).to_le_bytes(),
        ] {
            buf.extend_from_slice(chunk);
        }
        buf.extend_from_slice(name.as_bytes());
        buf.resize(offset as usize + 0x20 + align4(name.len()), 0);
        offset
    }

    fn build_romfs(dir_table: &[u8], file_table: &[u8], file_data: &[u8]) -> Vec<u8> {
        let (dir_ofs, file_ofs) = (HEADER_SIZE, HEADER_SIZE + dir_table.len() as u64);
        let mut out = Vec::new();
        for word in [
            HEADER_SIZE,
            HEADER_SIZE,
            0,
            dir_ofs,
            dir_table.len() as u64,
            file_ofs,
            0,
            file_ofs,
            file_table.len() as u64,
            file_ofs + file_table.len() as u64,
        ] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(dir_table);
        out.extend_from_slice(file_table);
        out.extend_from_slice(file_data);
        out
    }

    #[test]
    fn test_romfs_extract_and_security() {
        let (mut dir_table, mut file_table, mut file_data) = (Vec::new(), Vec::new(), Vec::new());
        let root = add_dir(&mut dir_table, 0, NO_ENTRY, NO_ENTRY, NO_ENTRY, "");
        let sub = add_dir(&mut dir_table, root, NO_ENTRY, NO_ENTRY, NO_ENTRY, "sub");
        let empty = add_dir(&mut dir_table, root, NO_ENTRY, NO_ENTRY, NO_ENTRY, "empty");
        dir_table[8..12].copy_from_slice(&sub.to_le_bytes());
        dir_table[sub as usize + 4..sub as usize + 8].copy_from_slice(&empty.to_le_bytes());
        file_data.extend_from_slice(b"hi!");
        let file1 = add_file(&mut file_table, root, NO_ENTRY, 0, 3, "hello.txt");
        dir_table[12..16].copy_from_slice(&file1.to_le_bytes());
        file_data.extend_from_slice(b"0123456789");
        let file2 = add_file(&mut file_table, sub, NO_ENTRY, 3, 10, "data.bin");
        dir_table[sub as usize + 12..sub as usize + 16].copy_from_slice(&file2.to_le_bytes());

        let mut romfs = RomFs::open(Cursor::new(build_romfs(
            &dir_table,
            &file_table,
            &file_data,
        )))
        .unwrap();
        assert_eq!(
            (romfs.files().len(), romfs.dirs().len(), romfs.total_bytes()),
            (2, 2, 13)
        );
        let tmp = tempfile::tempdir().unwrap();
        let mut events = Vec::new();
        assert_eq!(
            romfs
                .extract_all(tmp.path(), "RomFS", &AtomicBool::new(false), &mut |ev| {
                    events.push(ev)
                })
                .unwrap(),
            (2, 13)
        );
        assert!(!events.is_empty() && tmp.path().join("empty").is_dir());
        assert_eq!(fs::read(tmp.path().join("hello.txt")).unwrap(), b"hi!");
        assert_eq!(
            fs::read(tmp.path().join("sub/data.bin")).unwrap(),
            b"0123456789"
        );

        let mut cyclic = Vec::new();
        add_dir(&mut cyclic, 0, NO_ENTRY, 0, NO_ENTRY, "");
        assert!(
            RomFs::open(Cursor::new(build_romfs(&cyclic, &[], &[])))
                .err()
                .unwrap()
                .contains("cycle")
        );

        let (mut bad_dirs, mut bad_files) = (Vec::new(), Vec::new());
        let bad_file = add_file(&mut bad_files, 0, NO_ENTRY, 0, 0, "../escape");
        add_dir(&mut bad_dirs, 0, NO_ENTRY, NO_ENTRY, bad_file, "");
        assert!(
            RomFs::open(Cursor::new(build_romfs(&bad_dirs, &bad_files, &[])))
                .err()
                .unwrap()
                .contains("unsafe")
        );
    }
}
