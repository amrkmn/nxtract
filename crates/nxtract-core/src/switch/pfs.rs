use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::switch::crypto::verify_sha256_reader;
use crate::switch::io::{SubReader, checked_name, read_u32_le, read_u64_le, stream_len};

const PFS0_MAGIC: &[u8; 4] = b"PFS0";
const HFS0_MAGIC: &[u8; 4] = b"HFS0";
const HEADER_SIZE: u64 = 0x10;
const PFS0_ENTRY_SIZE: u64 = 0x18;
const HFS0_ENTRY_SIZE: u64 = 0x40;
const MAX_ENTRY_COUNT: u32 = 1_000_000;
const MAX_STR_TABLE_SIZE: u32 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pfs0Entry {
    pub name: String,
    pub data_offset: u64,
    pub size: u64,
    pub abs_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hfs0Entry {
    pub name: String,
    pub data_offset: u64,
    pub size: u64,
    pub abs_offset: u64,
    pub hashed_size: u32,
    pub sha256: [u8; 32],
}

fn read_cstr(str_table: &[u8], offset: u32, label: &str) -> Result<String, String> {
    let start = usize::try_from(offset)
        .map_err(|_| format!("{label} string offset overflows usize: {offset}"))?;
    if start >= str_table.len() {
        return Err(format!(
            "{label} string offset 0x{offset:X} out of bounds (table size 0x{:X})",
            str_table.len()
        ));
    }
    let rel_end = str_table[start..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| {
            format!("{label} string at offset 0x{offset:X} is missing NUL terminator")
        })?;
    let name = std::str::from_utf8(&str_table[start..start + rel_end])
        .map_err(|e| format!("{label} entry name is not valid UTF-8: {e}"))?;
    checked_name(name).map_err(|e| format!("{label} entry has unsafe name: {e}"))?;
    Ok(name.to_string())
}

fn check_no_overlapping_extents(extents: &mut [(u64, u64)], label: &str) -> Result<(), String> {
    extents.sort_unstable_by_key(|&(start, end)| (start, end));
    let mut prev_end = 0u64;
    for &(start, end) in extents.iter() {
        if start == end {
            continue;
        }
        if start < prev_end {
            return Err(format!(
                "{label} contains overlapping data extents (0x{start:X} < 0x{prev_end:X})"
            ));
        }
        prev_end = end;
    }
    Ok(())
}

/// Streaming reader for Nintendo Switch `PFS0` containers (`.nsp`, `.nsz`, `ExeFS`, `.pfs0`).
#[derive(Debug)]
pub struct Pfs0<R> {
    reader: R,
    entries: Vec<Pfs0Entry>,
    data_start: u64,
}

impl<R: Read + Seek> Pfs0<R> {
    pub fn open(mut reader: R) -> Result<Self, String> {
        let total_len =
            stream_len(&mut reader).map_err(|e| format!("Failed to determine PFS0 length: {e}"))?;
        if total_len < HEADER_SIZE {
            return Err(format!("PFS0 too small ({total_len} bytes)"));
        }

        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("Failed to seek PFS0 header: {e}"))?;
        let mut magic = [0u8; 4];
        reader
            .read_exact(&mut magic)
            .map_err(|e| format!("Failed to read PFS0 magic: {e}"))?;
        if &magic != PFS0_MAGIC {
            return Err(format!(
                "Invalid PFS0 magic: expected PFS0, got {:?}",
                String::from_utf8_lossy(&magic)
            ));
        }

        let file_count =
            read_u32_le(&mut reader).map_err(|e| format!("Failed to read PFS0 file_count: {e}"))?;
        let str_table_size = read_u32_le(&mut reader)
            .map_err(|e| format!("Failed to read PFS0 str_table_size: {e}"))?;
        let _reserved =
            read_u32_le(&mut reader).map_err(|e| format!("Failed to read PFS0 reserved: {e}"))?;

        if file_count > MAX_ENTRY_COUNT {
            return Err(format!("Unreasonable PFS0 file_count: {file_count}"));
        }
        if str_table_size > MAX_STR_TABLE_SIZE {
            return Err(format!(
                "Unreasonable PFS0 str_table_size: {str_table_size}"
            ));
        }

        let entry_table_bytes = u64::from(file_count)
            .checked_mul(PFS0_ENTRY_SIZE)
            .ok_or_else(|| "PFS0 entry table size overflow".to_string())?;
        let str_table_offset = HEADER_SIZE
            .checked_add(entry_table_bytes)
            .ok_or_else(|| "PFS0 string table offset overflow".to_string())?;
        let data_start = str_table_offset
            .checked_add(u64::from(str_table_size))
            .ok_or_else(|| "PFS0 data start overflow".to_string())?;
        if data_start > total_len {
            return Err(format!(
                "PFS0 header/tables (0x{data_start:X}) exceed stream length (0x{total_len:X})"
            ));
        }

        let mut raw_entries = Vec::with_capacity((file_count as usize).min(4096));
        for _ in 0..file_count {
            let data_offset = read_u64_le(&mut reader)
                .map_err(|e| format!("Truncated PFS0 entry offset: {e}"))?;
            let size =
                read_u64_le(&mut reader).map_err(|e| format!("Truncated PFS0 entry size: {e}"))?;
            let str_offset = read_u32_le(&mut reader)
                .map_err(|e| format!("Truncated PFS0 entry str_offset: {e}"))?;
            let _reserved = read_u32_le(&mut reader)
                .map_err(|e| format!("Truncated PFS0 entry reserved: {e}"))?;
            raw_entries.push((data_offset, size, str_offset));
        }

        let mut str_table = vec![0u8; str_table_size as usize];
        reader
            .read_exact(&mut str_table)
            .map_err(|e| format!("Truncated PFS0 string table: {e}"))?;

        let mut entries = Vec::with_capacity(raw_entries.len());
        let mut seen_names = HashSet::with_capacity(raw_entries.len());
        let mut extents = Vec::with_capacity(raw_entries.len());

        for (data_offset, size, str_offset) in raw_entries {
            let name = read_cstr(&str_table, str_offset, "PFS0")?;
            if !seen_names.insert(name.clone()) {
                return Err(format!("PFS0 contains duplicate entry name: {name:?}"));
            }
            let abs_offset = data_start
                .checked_add(data_offset)
                .ok_or_else(|| format!("PFS0 entry {name:?} offset overflow"))?;
            let abs_end = abs_offset
                .checked_add(size)
                .ok_or_else(|| format!("PFS0 entry {name:?} size overflow"))?;
            if abs_end > total_len {
                return Err(format!(
                    "PFS0 entry {name:?} (0x{abs_offset:X}..0x{abs_end:X}) exceeds stream length 0x{total_len:X}"
                ));
            }
            extents.push((abs_offset, abs_end));
            entries.push(Pfs0Entry {
                name,
                data_offset,
                size,
                abs_offset,
            });
        }

        check_no_overlapping_extents(&mut extents, "PFS0")?;

        Ok(Self {
            reader,
            entries,
            data_start,
        })
    }

    pub fn data_start(&self) -> u64 {
        self.data_start
    }

    pub fn entries(&self) -> &[Pfs0Entry] {
        &self.entries
    }

    pub fn find_entry(&self, name: &str) -> Option<(usize, &Pfs0Entry)> {
        self.entries
            .iter()
            .enumerate()
            .find(|(_, e)| e.name == name)
    }

    pub fn open_index(&mut self, index: usize) -> Result<SubReader<&mut R>, String> {
        let entry = self
            .entries
            .get(index)
            .ok_or_else(|| format!("PFS0 entry index {index} out of bounds"))?;
        SubReader::new(&mut self.reader, entry.abs_offset, entry.size)
            .map_err(|e| format!("Failed to open PFS0 entry {:?}: {e}", entry.name))
    }

    pub fn open_entry(&mut self, name: &str) -> Result<SubReader<&mut R>, String> {
        let (idx, _) = self
            .find_entry(name)
            .ok_or_else(|| format!("PFS0 entry not found: {name:?}"))?;
        self.open_index(idx)
    }

    pub fn into_index(self, index: usize) -> Result<SubReader<R>, String> {
        let entry = self
            .entries
            .get(index)
            .ok_or_else(|| format!("PFS0 entry index {index} out of bounds"))?;
        SubReader::new(self.reader, entry.abs_offset, entry.size)
            .map_err(|e| format!("Failed to open PFS0 entry {:?}: {e}", entry.name))
    }

    pub fn into_entry(self, name: &str) -> Result<SubReader<R>, String> {
        let (idx, _) = self
            .find_entry(name)
            .ok_or_else(|| format!("PFS0 entry not found: {name:?}"))?;
        self.into_index(idx)
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Stream all files in this `Pfs0` container into `out_dir` (e.g. ExeFS extraction).
    pub fn extract_all(
        &mut self,
        out_dir: &Path,
        cancelled: &AtomicBool,
    ) -> Result<(usize, u64), String> {
        self.extract_all_with_callback(out_dir, cancelled, &mut |_, _, _, _| {})
    }

    /// Stream all files in this `Pfs0` container into `out_dir`, invoking `on_file`
    /// after each file completes with `(name, file_size, completed_files, completed_bytes)`.
    pub fn extract_all_with_callback<F>(
        &mut self,
        out_dir: &Path,
        cancelled: &AtomicBool,
        on_file: &mut F,
    ) -> Result<(usize, u64), String>
    where
        F: FnMut(&str, u64, usize, u64),
    {
        fs::create_dir_all(out_dir)
            .map_err(|e| format!("Failed to create {}: {e}", out_dir.display()))?;
        let mut total_bytes = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        let count = self.entries.len();
        for i in 0..count {
            if cancelled.load(Ordering::SeqCst) {
                return Err("Extraction cancelled.".to_string());
            }
            let entry = self.entries[i].clone();
            let dest = out_dir.join(&entry.name);
            let out_file = File::create(&dest)
                .map_err(|e| format!("Failed to create {}: {e}", dest.display()))?;
            let mut writer = BufWriter::with_capacity(256 * 1024, out_file);
            if entry.size > 0 {
                let mut sub = self.open_index(i)?;
                let mut remaining = entry.size;
                while remaining > 0 {
                    if cancelled.load(Ordering::SeqCst) {
                        return Err("Extraction cancelled.".to_string());
                    }
                    let to_read = (buf.len() as u64).min(remaining) as usize;
                    sub.read_exact(&mut buf[..to_read])
                        .map_err(|e| format!("Failed to read PFS0 entry {:?}: {e}", entry.name))?;
                    writer
                        .write_all(&buf[..to_read])
                        .map_err(|e| format!("Failed to write {}: {e}", dest.display()))?;
                    remaining -= to_read as u64;
                    total_bytes += to_read as u64;
                }
            }
            writer
                .flush()
                .map_err(|e| format!("Failed to flush {}: {e}", dest.display()))?;
            on_file(&entry.name, entry.size, i + 1, total_bytes);
        }
        Ok((count, total_bytes))
    }
}

/// Streaming reader for Nintendo Switch `HFS0` containers (`XCI` root and partitions).
#[derive(Debug)]
pub struct Hfs0<R> {
    reader: R,
    entries: Vec<Hfs0Entry>,
    data_start: u64,
}

impl<R: Read + Seek> Hfs0<R> {
    pub fn open(mut reader: R) -> Result<Self, String> {
        let total_len =
            stream_len(&mut reader).map_err(|e| format!("Failed to determine HFS0 length: {e}"))?;
        if total_len < HEADER_SIZE {
            return Err(format!("HFS0 too small ({total_len} bytes)"));
        }

        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("Failed to seek HFS0 header: {e}"))?;
        let mut magic = [0u8; 4];
        reader
            .read_exact(&mut magic)
            .map_err(|e| format!("Failed to read HFS0 magic: {e}"))?;
        if &magic != HFS0_MAGIC {
            return Err(format!(
                "Invalid HFS0 magic: expected HFS0, got {:?}",
                String::from_utf8_lossy(&magic)
            ));
        }

        let file_count =
            read_u32_le(&mut reader).map_err(|e| format!("Failed to read HFS0 file_count: {e}"))?;
        let str_table_size = read_u32_le(&mut reader)
            .map_err(|e| format!("Failed to read HFS0 str_table_size: {e}"))?;
        let _reserved =
            read_u32_le(&mut reader).map_err(|e| format!("Failed to read HFS0 reserved: {e}"))?;

        if file_count > MAX_ENTRY_COUNT {
            return Err(format!("Unreasonable HFS0 file_count: {file_count}"));
        }
        if str_table_size > MAX_STR_TABLE_SIZE {
            return Err(format!(
                "Unreasonable HFS0 str_table_size: {str_table_size}"
            ));
        }

        let entry_table_bytes = u64::from(file_count)
            .checked_mul(HFS0_ENTRY_SIZE)
            .ok_or_else(|| "HFS0 entry table size overflow".to_string())?;
        let str_table_offset = HEADER_SIZE
            .checked_add(entry_table_bytes)
            .ok_or_else(|| "HFS0 string table offset overflow".to_string())?;
        let data_start = str_table_offset
            .checked_add(u64::from(str_table_size))
            .ok_or_else(|| "HFS0 data start overflow".to_string())?;
        if data_start > total_len {
            return Err(format!(
                "HFS0 header/tables (0x{data_start:X}) exceed stream length (0x{total_len:X})"
            ));
        }

        let mut raw_entries = Vec::with_capacity((file_count as usize).min(4096));
        for _ in 0..file_count {
            let data_offset = read_u64_le(&mut reader)
                .map_err(|e| format!("Truncated HFS0 entry offset: {e}"))?;
            let size =
                read_u64_le(&mut reader).map_err(|e| format!("Truncated HFS0 entry size: {e}"))?;
            let str_offset = read_u32_le(&mut reader)
                .map_err(|e| format!("Truncated HFS0 entry str_offset: {e}"))?;
            let hashed_size = read_u32_le(&mut reader)
                .map_err(|e| format!("Truncated HFS0 entry hashed_size: {e}"))?;
            let _reserved = read_u64_le(&mut reader)
                .map_err(|e| format!("Truncated HFS0 entry reserved: {e}"))?;
            let mut sha256 = [0u8; 32];
            reader
                .read_exact(&mut sha256)
                .map_err(|e| format!("Truncated HFS0 entry sha256: {e}"))?;
            raw_entries.push((data_offset, size, str_offset, hashed_size, sha256));
        }

        let mut str_table = vec![0u8; str_table_size as usize];
        reader
            .read_exact(&mut str_table)
            .map_err(|e| format!("Truncated HFS0 string table: {e}"))?;

        let mut entries = Vec::with_capacity(raw_entries.len());
        let mut seen_names = HashSet::with_capacity(raw_entries.len());
        let mut extents = Vec::with_capacity(raw_entries.len());

        for (data_offset, size, str_offset, hashed_size, sha256) in raw_entries {
            let name = read_cstr(&str_table, str_offset, "HFS0")?;
            if !seen_names.insert(name.clone()) {
                return Err(format!("HFS0 contains duplicate entry name: {name:?}"));
            }
            if u64::from(hashed_size) > size {
                return Err(format!(
                    "HFS0 entry {name:?} hashed_size (0x{hashed_size:X}) exceeds size (0x{size:X})"
                ));
            }
            let abs_offset = data_start
                .checked_add(data_offset)
                .ok_or_else(|| format!("HFS0 entry {name:?} offset overflow"))?;
            let abs_end = abs_offset
                .checked_add(size)
                .ok_or_else(|| format!("HFS0 entry {name:?} size overflow"))?;
            if abs_end > total_len {
                return Err(format!(
                    "HFS0 entry {name:?} (0x{abs_offset:X}..0x{abs_end:X}) exceeds stream length 0x{total_len:X}"
                ));
            }
            extents.push((abs_offset, abs_end));
            entries.push(Hfs0Entry {
                name,
                data_offset,
                size,
                abs_offset,
                hashed_size,
                sha256,
            });
        }

        check_no_overlapping_extents(&mut extents, "HFS0")?;

        Ok(Self {
            reader,
            entries,
            data_start,
        })
    }

    pub fn data_start(&self) -> u64 {
        self.data_start
    }

    pub fn entries(&self) -> &[Hfs0Entry] {
        &self.entries
    }

    pub fn find_entry(&self, name: &str) -> Option<(usize, &Hfs0Entry)> {
        self.entries
            .iter()
            .enumerate()
            .find(|(_, e)| e.name == name)
    }

    pub fn open_index(&mut self, index: usize) -> Result<SubReader<&mut R>, String> {
        let entry = self
            .entries
            .get(index)
            .ok_or_else(|| format!("HFS0 entry index {index} out of bounds"))?;
        SubReader::new(&mut self.reader, entry.abs_offset, entry.size)
            .map_err(|e| format!("Failed to open HFS0 entry {:?}: {e}", entry.name))
    }

    pub fn open_entry(&mut self, name: &str) -> Result<SubReader<&mut R>, String> {
        let (idx, _) = self
            .find_entry(name)
            .ok_or_else(|| format!("HFS0 entry not found: {name:?}"))?;
        self.open_index(idx)
    }

    pub fn into_index(self, index: usize) -> Result<SubReader<R>, String> {
        let entry = self
            .entries
            .get(index)
            .ok_or_else(|| format!("HFS0 entry index {index} out of bounds"))?;
        SubReader::new(self.reader, entry.abs_offset, entry.size)
            .map_err(|e| format!("Failed to open HFS0 entry {:?}: {e}", entry.name))
    }

    pub fn into_entry(self, name: &str) -> Result<SubReader<R>, String> {
        let (idx, _) = self
            .find_entry(name)
            .ok_or_else(|| format!("HFS0 entry not found: {name:?}"))?;
        self.into_index(idx)
    }

    /// Verify the SHA-256 digest of the first `hashed_size` bytes of entry `index`.
    pub fn verify_entry(&mut self, index: usize) -> Result<bool, String> {
        let entry = self
            .entries
            .get(index)
            .ok_or_else(|| format!("HFS0 entry index {index} out of bounds"))?
            .clone();
        let mut sub = SubReader::new(&mut self.reader, entry.abs_offset, entry.size)
            .map_err(|e| format!("Failed to open HFS0 entry {:?}: {e}", entry.name))?;
        verify_sha256_reader(&mut sub, u64::from(entry.hashed_size), &entry.sha256)
            .map_err(|e| format!("Failed to hash HFS0 entry {:?}: {e}", entry.name))
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Stream all files in this `Pfs0` container into `out_dir` (e.g. ExeFS extraction).
    pub fn extract_all(
        &mut self,
        out_dir: &Path,
        cancelled: &AtomicBool,
    ) -> Result<(usize, u64), String> {
        self.extract_all_with_callback(out_dir, cancelled, &mut |_, _, _, _| {})
    }

    /// Stream all files in this `Pfs0` container into `out_dir`, invoking `on_file`
    /// after each file completes with `(name, file_size, completed_files, completed_bytes)`.
    pub fn extract_all_with_callback<F>(
        &mut self,
        out_dir: &Path,
        cancelled: &AtomicBool,
        on_file: &mut F,
    ) -> Result<(usize, u64), String>
    where
        F: FnMut(&str, u64, usize, u64),
    {
        fs::create_dir_all(out_dir)
            .map_err(|e| format!("Failed to create {}: {e}", out_dir.display()))?;
        let mut total_bytes = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        let count = self.entries.len();
        for i in 0..count {
            if cancelled.load(Ordering::SeqCst) {
                return Err("Extraction cancelled.".to_string());
            }
            let entry = self.entries[i].clone();
            let dest = out_dir.join(&entry.name);
            let out_file = File::create(&dest)
                .map_err(|e| format!("Failed to create {}: {e}", dest.display()))?;
            let mut writer = BufWriter::with_capacity(256 * 1024, out_file);
            if entry.size > 0 {
                let mut sub = self.open_index(i)?;
                let mut remaining = entry.size;
                while remaining > 0 {
                    if cancelled.load(Ordering::SeqCst) {
                        return Err("Extraction cancelled.".to_string());
                    }
                    let to_read = (buf.len() as u64).min(remaining) as usize;
                    sub.read_exact(&mut buf[..to_read])
                        .map_err(|e| format!("Failed to read PFS0 entry {:?}: {e}", entry.name))?;
                    writer
                        .write_all(&buf[..to_read])
                        .map_err(|e| format!("Failed to write {}: {e}", dest.display()))?;
                    remaining -= to_read as u64;
                    total_bytes += to_read as u64;
                }
            }
            writer
                .flush()
                .map_err(|e| format!("Failed to flush {}: {e}", dest.display()))?;
            on_file(&entry.name, entry.size, i + 1, total_bytes);
        }
        Ok((count, total_bytes))
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use crate::switch::crypto::sha256_bytes;

    pub fn build_pfs0(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut str_table = Vec::new();
        let mut str_offsets = Vec::with_capacity(files.len());
        for (name, _) in files {
            str_offsets.push(str_table.len() as u32);
            str_table.extend_from_slice(name.as_bytes());
            str_table.push(0);
        }
        // Align string table to 16 bytes for realism.
        while !str_table.len().is_multiple_of(16) {
            str_table.push(0);
        }

        let mut out = Vec::new();
        out.extend_from_slice(b"PFS0");
        out.extend_from_slice(&(files.len() as u32).to_le_bytes());
        out.extend_from_slice(&(str_table.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());

        let mut data_offset = 0u64;
        for (idx, (_, data)) in files.iter().enumerate() {
            out.extend_from_slice(&data_offset.to_le_bytes());
            out.extend_from_slice(&(data.len() as u64).to_le_bytes());
            out.extend_from_slice(&str_offsets[idx].to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            data_offset += data.len() as u64;
        }
        out.extend_from_slice(&str_table);
        for (_, data) in files {
            out.extend_from_slice(data);
        }
        out
    }

    pub fn build_hfs0(files: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
        let mut str_table = Vec::new();
        let mut str_offsets = Vec::with_capacity(files.len());
        for (name, _, _) in files {
            str_offsets.push(str_table.len() as u32);
            str_table.extend_from_slice(name.as_bytes());
            str_table.push(0);
        }
        while !str_table.len().is_multiple_of(0x20) {
            str_table.push(0);
        }

        let mut out = Vec::new();
        out.extend_from_slice(b"HFS0");
        out.extend_from_slice(&(files.len() as u32).to_le_bytes());
        out.extend_from_slice(&(str_table.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());

        let mut data_offset = 0u64;
        for (idx, (_, data, hashed_len_opt)) in files.iter().enumerate() {
            let hashed_size = hashed_len_opt.unwrap_or(data.len() as u32);
            let digest = sha256_bytes(&data[..hashed_size as usize]);
            out.extend_from_slice(&data_offset.to_le_bytes());
            out.extend_from_slice(&(data.len() as u64).to_le_bytes());
            out.extend_from_slice(&str_offsets[idx].to_le_bytes());
            out.extend_from_slice(&hashed_size.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&digest);
            data_offset += data.len() as u64;
        }
        out.extend_from_slice(&str_table);
        for (_, data, _) in files {
            out.extend_from_slice(data);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read};

    use super::test_helpers::{build_hfs0, build_pfs0};
    use super::*;

    #[test]
    fn test_pfs0_roundtrip_and_subreader() {
        let raw = build_pfs0(&[("a.tik", b"ticket-bytes"), ("b.nca", b"nca-payload-1234")]);
        let mut pfs = Pfs0::open(Cursor::new(raw)).unwrap();
        assert_eq!(pfs.entries().len(), 2);
        assert_eq!(pfs.entries()[0].name, "a.tik");
        assert_eq!(pfs.entries()[1].name, "b.nca");

        let mut buf = Vec::new();
        pfs.open_entry("b.nca")
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, b"nca-payload-1234");
    }

    #[test]
    fn test_pfs0_rejects_unsafe_name_and_overlap() {
        let bad_name = build_pfs0(&[("../evil.bin", b"nope")]);
        assert!(Pfs0::open(Cursor::new(bad_name)).is_err());

        // Construct overlapping extents by patching second entry's offset to 0.
        let mut overlap = build_pfs0(&[("a.bin", b"123456"), ("b.bin", b"abcdef")]);
        // Second entry starts at 0x10 + 0x18 = 0x28; offset field is 8 bytes.
        overlap[0x28..0x30].copy_from_slice(&2u64.to_le_bytes());
        assert!(Pfs0::open(Cursor::new(overlap)).is_err());
    }

    #[test]
    fn test_hfs0_roundtrip_and_hash_verification() {
        let raw = build_hfs0(&[
            ("first.nca", b"hello world 1234567890", Some(11)),
            ("second.nca", b"second payload", None),
        ]);
        let mut hfs = Hfs0::open(Cursor::new(raw.clone())).unwrap();
        assert_eq!(hfs.entries().len(), 2);
        assert!(hfs.verify_entry(0).unwrap());
        assert!(hfs.verify_entry(1).unwrap());

        let mut data = Vec::new();
        hfs.open_entry("first.nca")
            .unwrap()
            .read_to_end(&mut data)
            .unwrap();
        assert_eq!(data, b"hello world 1234567890");

        // Flip a byte inside the hashed prefix of first.nca -> verify_entry returns false.
        let first_abs = hfs.entries()[0].abs_offset as usize;
        let mut corrupt = raw;
        corrupt[first_abs] ^= 0xFF;
        let mut hfs_bad = Hfs0::open(Cursor::new(corrupt)).unwrap();
        assert!(!hfs_bad.verify_entry(0).unwrap());
        assert!(hfs_bad.verify_entry(1).unwrap());
    }
}
