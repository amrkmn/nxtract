use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::switch::crypto::verify_sha256_reader;
use crate::switch::io::{
    BoolErr, StrErr, SubReader, checked_name, read_u32_le, read_u64_le, stream_len,
};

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

fn read_name(string_table: &[u8], offset: u32) -> Result<String, String> {
    let start = usize::try_from(offset).ctx("string offset overflow")?;
    (start < string_table.len()).or_err("string offset OOB")?;
    let end = string_table[start..]
        .iter()
        .position(|&byte| byte == 0)
        .ctx("missing NUL")?;
    let name = std::str::from_utf8(&string_table[start..start + end]).ctx("invalid UTF-8")?;
    checked_name(name)?;
    Ok(name.to_string())
}

fn parse_fs<R: Read + Seek, E>(
    reader: &mut R,
    magic: &[u8; 4],
    entry_size: u64,
    mut parse_entry: impl FnMut(
        &mut std::io::Cursor<Vec<u8>>,
        u64,
        &[u8],
        u64,
    ) -> Result<(E, String, u64, u64), String>,
) -> Result<(u64, Vec<E>), String> {
    let total_len = stream_len(reader).ctx("stream len")?;
    (total_len >= 0x10).or_err("container too small")?;
    reader.seek(SeekFrom::Start(0)).ctx("seek header")?;
    let mut raw_magic = [0u8; 4];
    reader.read_exact(&mut raw_magic).ctx("read magic")?;
    (&raw_magic == magic).or_err("invalid container magic")?;
    let entry_count = read_u32_le(reader).ctx("entry count")?;
    let str_table_size = read_u32_le(reader).ctx("string table size")?;
    let _reserved = read_u32_le(reader).ctx("reserved")?;
    (entry_count <= 1_000_000 && str_table_size <= 64 << 20)
        .or_err("unreasonable container header")?;
    let table_bytes = u64::from(entry_count)
        .checked_mul(entry_size)
        .ctx("table overflow")?;
    let str_offset = 0x10u64.checked_add(table_bytes).ctx("str ofs overflow")?;
    let data_start = str_offset
        .checked_add(u64::from(str_table_size))
        .ctx("data_start overflow")?;
    (data_start <= total_len).or_err("container header exceeds stream")?;

    let mut raw_table = vec![0u8; table_bytes as usize];
    reader.read_exact(&mut raw_table).ctx("read entry table")?;
    let mut string_table = vec![0u8; str_table_size as usize];
    reader
        .read_exact(&mut string_table)
        .ctx("read string table")?;

    let mut entries = Vec::with_capacity(entry_count as usize);
    let mut seen_names = HashSet::with_capacity(entry_count as usize);
    let mut extents = Vec::with_capacity(entry_count as usize);
    let mut cursor = std::io::Cursor::new(raw_table);
    for _ in 0..entry_count {
        let (entry, name, abs_offset, end_offset) =
            parse_entry(&mut cursor, data_start, &string_table, total_len)?;
        seen_names.insert(name).or_err("duplicate entry name")?;
        extents.push((abs_offset, end_offset));
        entries.push(entry);
    }
    extents.sort_unstable();
    let mut prev_end = 0u64;
    for (start, end) in extents {
        if start != end {
            (start >= prev_end).or_err("overlapping data extents")?;
            prev_end = end;
        }
    }
    Ok((data_start, entries))
}

fn extract_entries<R: Read + Seek, F: FnMut(&str, u64, usize, u64)>(
    reader: &mut R,
    items: &[(String, u64, u64)],
    out_dir: &Path,
    cancelled: &AtomicBool,
    on_file: &mut F,
) -> Result<(usize, u64), String> {
    fs::create_dir_all(out_dir).ctx("mkdir")?;
    let (mut total_bytes, mut buf) = (0u64, vec![0u8; 256 * 1024]);
    for (idx, (name, abs_offset, size)) in items.iter().enumerate() {
        (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
        let mut writer =
            BufWriter::with_capacity(256 * 1024, File::create(out_dir.join(name)).ctx("create")?);
        if *size > 0 {
            let mut sub = SubReader::new(&mut *reader, *abs_offset, *size).ctx("open entry")?;
            let mut remaining = *size;
            while remaining > 0 {
                (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
                let take = (buf.len() as u64).min(remaining) as usize;
                sub.read_exact(&mut buf[..take]).ctx("read entry")?;
                writer.write_all(&buf[..take]).ctx("write entry")?;
                remaining -= take as u64;
                total_bytes += take as u64;
            }
        }
        writer.flush().ctx("flush")?;
        on_file(name, *size, idx + 1, total_bytes);
    }
    Ok((items.len(), total_bytes))
}

macro_rules! impl_partition_fs {
    ($fs_type:ident, $entry_type:ident, $label:literal) => {
        #[derive(Debug)]
        pub struct $fs_type<R> {
            reader: R,
            entries: Vec<$entry_type>,
            data_start: u64,
        }
        impl<R: Read + Seek> $fs_type<R> {
            pub fn data_start(&self) -> u64 {
                self.data_start
            }
            pub fn entries(&self) -> &[$entry_type] {
                &self.entries
            }
            pub fn find_entry(&self, name: &str) -> Option<(usize, &$entry_type)> {
                self.entries
                    .iter()
                    .enumerate()
                    .find(|(_, entry)| entry.name == name)
            }
            pub fn open_index(&mut self, index: usize) -> Result<SubReader<&mut R>, String> {
                let entry = self.entries.get(index).ctx(concat!($label, " index OOB"))?;
                SubReader::new(&mut self.reader, entry.abs_offset, entry.size)
                    .ctx(concat!("open ", $label, " entry"))
            }
            pub fn open_entry(&mut self, name: &str) -> Result<SubReader<&mut R>, String> {
                let (idx, _) = self
                    .find_entry(name)
                    .ctx(concat!($label, " entry not found"))?;
                self.open_index(idx)
            }
            pub fn into_index(self, index: usize) -> Result<SubReader<R>, String> {
                let entry = self.entries.get(index).ctx(concat!($label, " index OOB"))?;
                SubReader::new(self.reader, entry.abs_offset, entry.size)
                    .ctx(concat!("open ", $label, " entry"))
            }
            pub fn into_entry(self, name: &str) -> Result<SubReader<R>, String> {
                let (idx, _) = self
                    .find_entry(name)
                    .ctx(concat!($label, " entry not found"))?;
                self.into_index(idx)
            }
            pub fn into_inner(self) -> R {
                self.reader
            }
            pub fn extract_all(
                &mut self,
                out_dir: &Path,
                cancelled: &AtomicBool,
            ) -> Result<(usize, u64), String> {
                self.extract_all_with_callback(out_dir, cancelled, &mut |_, _, _, _| {})
            }
            pub fn extract_all_with_callback<F: FnMut(&str, u64, usize, u64)>(
                &mut self,
                out_dir: &Path,
                cancelled: &AtomicBool,
                on_file: &mut F,
            ) -> Result<(usize, u64), String> {
                let items: Vec<_> = self
                    .entries
                    .iter()
                    .map(|entry| (entry.name.clone(), entry.abs_offset, entry.size))
                    .collect();
                extract_entries(&mut self.reader, &items, out_dir, cancelled, on_file)
            }
        }
    };
}

impl_partition_fs!(Pfs0, Pfs0Entry, "PFS0");
impl_partition_fs!(Hfs0, Hfs0Entry, "HFS0");

impl<R: Read + Seek> Pfs0<R> {
    pub fn open(mut reader: R) -> Result<Self, String> {
        let (data_start, entries) = parse_fs(
            &mut reader,
            b"PFS0",
            0x18,
            |cursor, data_start, str_tbl, total_len| {
                let data_offset = read_u64_le(cursor).ctx("data_offset")?;
                let size = read_u64_le(cursor).ctx("size")?;
                let name_offset = read_u32_le(cursor).ctx("name_offset")?;
                let _reserved = read_u32_le(cursor).ctx("reserved")?;
                let name = read_name(str_tbl, name_offset)?;
                let abs_offset = data_start.checked_add(data_offset).ctx("offset overflow")?;
                let end_offset = abs_offset.checked_add(size).ctx("size overflow")?;
                (end_offset <= total_len).or_err("PFS0 entry exceeds stream")?;
                Ok((
                    Pfs0Entry {
                        name: name.clone(),
                        data_offset,
                        size,
                        abs_offset,
                    },
                    name,
                    abs_offset,
                    end_offset,
                ))
            },
        )?;
        Ok(Self {
            reader,
            entries,
            data_start,
        })
    }
}

impl<R: Read + Seek> Hfs0<R> {
    pub fn open(mut reader: R) -> Result<Self, String> {
        let (data_start, entries) = parse_fs(
            &mut reader,
            b"HFS0",
            0x40,
            |cursor, data_start, str_tbl, total_len| {
                let data_offset = read_u64_le(cursor).ctx("data_offset")?;
                let size = read_u64_le(cursor).ctx("size")?;
                let name_offset = read_u32_le(cursor).ctx("name_offset")?;
                let hashed_size = read_u32_le(cursor).ctx("hashed_size")?;
                let _reserved = read_u64_le(cursor).ctx("reserved")?;
                let mut sha256 = [0u8; 32];
                cursor.read_exact(&mut sha256).ctx("sha256")?;
                let name = read_name(str_tbl, name_offset)?;
                (u64::from(hashed_size) <= size).or_err("HFS0 hashed_size > size")?;
                let abs_offset = data_start.checked_add(data_offset).ctx("offset overflow")?;
                let end_offset = abs_offset.checked_add(size).ctx("size overflow")?;
                (end_offset <= total_len).or_err("HFS0 entry exceeds stream")?;
                Ok((
                    Hfs0Entry {
                        name: name.clone(),
                        data_offset,
                        size,
                        abs_offset,
                        hashed_size,
                        sha256,
                    },
                    name,
                    abs_offset,
                    end_offset,
                ))
            },
        )?;
        Ok(Self {
            reader,
            entries,
            data_start,
        })
    }

    pub fn verify_entry(&mut self, index: usize) -> Result<bool, String> {
        let entry = self.entries.get(index).ctx("HFS0 index OOB")?.clone();
        let mut sub =
            SubReader::new(&mut self.reader, entry.abs_offset, entry.size).ctx("open HFS0")?;
        verify_sha256_reader(&mut sub, u64::from(entry.hashed_size), &entry.sha256).ctx("hash HFS0")
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use crate::switch::crypto::sha256_bytes;

    fn build_string_table(names: &[&str], align: usize) -> (Vec<u8>, Vec<u32>) {
        let (mut table, mut offsets) = (Vec::new(), Vec::with_capacity(names.len()));
        for name in names {
            offsets.push(table.len() as u32);
            table.extend_from_slice(name.as_bytes());
            table.push(0);
        }
        while !table.len().is_multiple_of(align) {
            table.push(0);
        }
        (table, offsets)
    }

    pub fn build_pfs0(files: &[(&str, &[u8])]) -> Vec<u8> {
        let names: Vec<_> = files.iter().map(|(name, _)| *name).collect();
        let (str_tbl, offsets) = build_string_table(&names, 16);
        let mut out = [
            b"PFS0".as_slice(),
            &(files.len() as u32).to_le_bytes(),
            &(str_tbl.len() as u32).to_le_bytes(),
            &[0; 4],
        ]
        .concat();
        let mut data_off = 0u64;
        for (idx, (_, data)) in files.iter().enumerate() {
            for chunk in [
                &data_off.to_le_bytes()[..],
                &(data.len() as u64).to_le_bytes(),
                &offsets[idx].to_le_bytes(),
                &[0; 4],
            ] {
                out.extend_from_slice(chunk);
            }
            data_off += data.len() as u64;
        }
        out.extend_from_slice(&str_tbl);
        for (_, data) in files {
            out.extend_from_slice(data);
        }
        out
    }

    pub fn build_hfs0(files: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
        let names: Vec<_> = files.iter().map(|(name, _, _)| *name).collect();
        let (str_tbl, offsets) = build_string_table(&names, 0x20);
        let mut out = [
            b"HFS0".as_slice(),
            &(files.len() as u32).to_le_bytes(),
            &(str_tbl.len() as u32).to_le_bytes(),
            &[0; 4],
        ]
        .concat();
        let mut data_off = 0u64;
        for (idx, (_, data, hash_opt)) in files.iter().enumerate() {
            let hashed_size = hash_opt.unwrap_or(data.len() as u32);
            let digest = sha256_bytes(&data[..hashed_size as usize]);
            for chunk in [
                &data_off.to_le_bytes()[..],
                &(data.len() as u64).to_le_bytes(),
                &offsets[idx].to_le_bytes(),
                &hashed_size.to_le_bytes(),
                &[0; 8],
                &digest,
            ] {
                out.extend_from_slice(chunk);
            }
            data_off += data.len() as u64;
        }
        out.extend_from_slice(&str_tbl);
        for (_, data, _) in files {
            out.extend_from_slice(data);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::{build_hfs0, build_pfs0};
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_pfs0_and_hfs0() {
        let mut pfs = Pfs0::open(Cursor::new(build_pfs0(&[
            ("a.tik", b"tik"),
            ("b.nca", b"nca-payload-1234"),
        ])))
        .unwrap();
        assert_eq!(pfs.entries().len(), 2);
        let mut buf = Vec::new();
        pfs.open_entry("b.nca")
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, b"nca-payload-1234");

        assert!(Pfs0::open(Cursor::new(build_pfs0(&[("../evil.bin", b"x")]))).is_err());
        let mut overlap = build_pfs0(&[("a.bin", b"123456"), ("b.bin", b"abcdef")]);
        overlap[0x28..0x30].copy_from_slice(&2u64.to_le_bytes());
        assert!(Pfs0::open(Cursor::new(overlap)).is_err());

        let raw = build_hfs0(&[
            ("first.nca", b"hello world 1234567890", Some(11)),
            ("second.nca", b"second", None),
        ]);
        let mut hfs = Hfs0::open(Cursor::new(raw.clone())).unwrap();
        assert!(hfs.verify_entry(0).unwrap() && hfs.verify_entry(1).unwrap());
        let mut payload = Vec::new();
        hfs.open_entry("first.nca")
            .unwrap()
            .read_to_end(&mut payload)
            .unwrap();
        assert_eq!(payload, b"hello world 1234567890");

        let mut corrupted = raw;
        corrupted[hfs.entries()[0].abs_offset as usize] ^= 0xFF;
        let mut hfs_bad = Hfs0::open(Cursor::new(corrupted)).unwrap();
        assert!(!hfs_bad.verify_entry(0).unwrap() && hfs_bad.verify_entry(1).unwrap());
    }
}
