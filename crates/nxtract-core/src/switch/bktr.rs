use std::io::{self, Read, Seek, SeekFrom};

use crate::switch::crypto::aes_ctr_ex_apply;
use crate::switch::io::{BoolErr, StrErr, le_u32, le_u64};

pub const BKTR_NODE_SIZE: usize = 0x4000;
const MAX_COMPRESSED_BLOCK: usize = 16 * 1024 * 1024;

fn parse_buckets<R, T>(
    data: &[u8],
    entry_size: usize,
    read_raw: impl Fn(&[u8]) -> Result<(u64, R), String>,
    build: impl Fn(u64, u64, R) -> T,
) -> Result<(u64, Vec<T>), String> {
    (data.len() >= BKTR_NODE_SIZE).or_err("BKTR table too small")?;
    let bucket_count = le_u32(data, 4) as usize;
    let total_size = le_u64(data, 8);
    (1..=4096)
        .contains(&bucket_count)
        .or_err("Invalid BKTR bucket count")?;
    let required = (bucket_count + 1)
        .checked_mul(BKTR_NODE_SIZE)
        .ctx("BKTR overflow")?;
    (data.len() >= required).or_err("BKTR table truncated")?;

    let (mut entries, mut prev_end) = (Vec::new(), 0u64);
    for bucket_idx in 0..bucket_count {
        let bucket = &data[(bucket_idx + 1) * BKTR_NODE_SIZE..(bucket_idx + 2) * BKTR_NODE_SIZE];
        let entry_count = le_u32(bucket, 4) as usize;
        let bucket_end = le_u64(bucket, 8);
        (0x10usize
            .checked_add(entry_count * entry_size)
            .is_some_and(|n| n <= BKTR_NODE_SIZE))
        .or_err("BKTR bucket overflow")?;
        let mut raw_entries = Vec::with_capacity(entry_count);
        for idx in 0..entry_count {
            let start = 0x10 + idx * entry_size;
            raw_entries.push(read_raw(&bucket[start..start + entry_size])?);
        }
        let ends: Vec<u64> = raw_entries
            .iter()
            .skip(1)
            .map(|entry| entry.0)
            .chain([bucket_end])
            .collect();
        for ((start, value), end) in raw_entries.into_iter().zip(ends) {
            (end >= start).or_err("BKTR decreasing offsets")?;
            if end == start {
                continue;
            }
            (start >= prev_end).or_err("BKTR entries unsorted")?;
            prev_end = end;
            entries.push(build(start, end, value));
        }
    }
    Ok((total_size, entries))
}

fn binary_search_entry<T>(
    entries: &[T],
    offset: u64,
    bounds: impl Fn(&T) -> (u64, u64),
) -> Option<(usize, &T)> {
    let idx = entries.partition_point(|entry| bounds(entry).0 <= offset);
    if idx == 0 {
        return None;
    }
    let entry = &entries[idx - 1];
    (offset < bounds(entry).1).then_some((idx - 1, entry))
}

fn seek_clamped(pos: &mut u64, total_size: u64, style: SeekFrom) -> io::Result<u64> {
    let target = match style {
        SeekFrom::Start(offset) => i128::from(offset),
        SeekFrom::End(delta) => i128::from(total_size) + i128::from(delta),
        SeekFrom::Current(delta) => i128::from(*pos) + i128::from(delta),
    };
    if target < 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
    }
    *pos = u64::try_from(target).unwrap_or(total_size).min(total_size);
    Ok(*pos)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocationEntry {
    pub virt_start: u64,
    pub virt_end: u64,
    pub phys_offset: u64,
    pub is_patch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocationTable {
    pub total_size: u64,
    pub entries: Vec<RelocationEntry>,
}

impl RelocationTable {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let (total_size, entries) = parse_buckets(
            data,
            0x14,
            |raw| Ok((le_u64(raw, 0), (le_u64(raw, 8), le_u32(raw, 16) != 0))),
            |virt_start, virt_end, (phys_offset, is_patch)| RelocationEntry {
                virt_start,
                virt_end,
                phys_offset,
                is_patch,
            },
        )?;
        Ok(Self {
            total_size,
            entries,
        })
    }

    pub fn find(&self, offset: u64) -> Option<&RelocationEntry> {
        binary_search_entry(&self.entries, offset, |e| (e.virt_start, e.virt_end)).map(|(_, e)| e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsectionEntry {
    pub start: u64,
    pub end: u64,
    pub ctr_val: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsectionTable {
    pub total_size: u64,
    pub entries: Vec<SubsectionEntry>,
}

impl SubsectionTable {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let (total_size, entries) = parse_buckets(
            data,
            0x10,
            |raw| Ok((le_u64(raw, 0), le_u32(raw, 12))),
            |start, end, ctr_val| SubsectionEntry {
                start,
                end,
                ctr_val,
            },
        )?;
        Ok(Self {
            total_size,
            entries,
        })
    }

    pub fn find(&self, offset: u64) -> Option<&SubsectionEntry> {
        binary_search_entry(&self.entries, offset, |e| (e.start, e.end)).map(|(_, e)| e)
    }
}

pub struct PatchedRomfsReader<B, P> {
    base: B,
    patch_enc: P,
    patch_ctr_key: [u8; 16],
    patch_section_ctr: [u8; 8],
    patch_section_file_offset: u64,
    relocation: RelocationTable,
    subsection: SubsectionTable,
    pos: u64,
}

impl<B: Read + Seek, P: Read + Seek> PatchedRomfsReader<B, P> {
    pub fn new(
        base: B,
        patch_enc: P,
        patch_ctr_key: [u8; 16],
        patch_section_ctr: [u8; 8],
        patch_section_file_offset: u64,
        relocation: RelocationTable,
        subsection: SubsectionTable,
    ) -> Self {
        Self {
            base,
            patch_enc,
            patch_ctr_key,
            patch_section_ctr,
            patch_section_file_offset,
            relocation,
            subsection,
            pos: 0,
        }
    }
    pub fn len(&self) -> u64 {
        self.relocation.total_size
    }
    pub fn is_empty(&self) -> bool {
        self.relocation.total_size == 0
    }
}

impl<B: Read + Seek, P: Read + Seek> Read for PatchedRomfsReader<B, P> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut total = 0;
        while total < buf.len() && self.pos < self.relocation.total_size {
            let reloc = self
                .relocation
                .find(self.pos)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "BKTR rel missing"))?;
            let avail = (reloc.virt_end - self.pos) as usize;
            let phys = reloc
                .phys_offset
                .checked_add(self.pos - reloc.virt_start)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "BKTR phys overflow"))?;
            let read_len = if !reloc.is_patch {
                let to_read = (buf.len() - total).min(avail);
                self.base.seek(SeekFrom::Start(phys))?;
                self.base.read(&mut buf[total..total + to_read])?
            } else {
                let subsec = self.subsection.find(phys).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "BKTR sub missing")
                })?;
                let to_read = (buf.len() - total)
                    .min(avail)
                    .min((subsec.end - phys) as usize);
                self.patch_enc.seek(SeekFrom::Start(phys))?;
                let got = self.patch_enc.read(&mut buf[total..total + to_read])?;
                if got > 0 {
                    let ctr_offset = self
                        .patch_section_file_offset
                        .checked_add(phys)
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "BKTR CTR overflow")
                        })?;
                    aes_ctr_ex_apply(
                        &self.patch_ctr_key,
                        self.patch_section_ctr,
                        subsec.ctr_val,
                        ctr_offset,
                        &mut buf[total..total + got],
                    );
                }
                got
            };
            if read_len == 0 {
                if total > 0 {
                    break;
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "BKTR unexpected EOF",
                ));
            }
            self.pos += read_len as u64;
            total += read_len;
        }
        Ok(total)
    }
}

impl<B: Read + Seek, P: Read + Seek> Seek for PatchedRomfsReader<B, P> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        seek_clamped(&mut self.pos, self.relocation.total_size, style)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparseEntry {
    pub virt_start: u64,
    pub virt_end: u64,
    pub phys_offset: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparseTable {
    pub total_size: u64,
    pub entries: Vec<SparseEntry>,
}

impl SparseTable {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let (total_size, entries) = parse_buckets(
            data,
            0x10,
            |raw| Ok((le_u64(raw, 0), le_u64(raw, 8))),
            |virt_start, virt_end, raw_phys| SparseEntry {
                virt_start,
                virt_end,
                phys_offset: (raw_phys != u64::MAX).then_some(raw_phys),
            },
        )?;
        Ok(Self {
            total_size,
            entries,
        })
    }

    pub fn find(&self, offset: u64) -> Option<&SparseEntry> {
        binary_search_entry(&self.entries, offset, |e| (e.virt_start, e.virt_end)).map(|(_, e)| e)
    }
}

pub struct SparseReader<R> {
    inner: R,
    table: SparseTable,
    pos: u64,
}

impl<R: Read + Seek> SparseReader<R> {
    pub fn new(inner: R, table: SparseTable) -> Self {
        Self {
            inner,
            table,
            pos: 0,
        }
    }
    pub fn len(&self) -> u64 {
        self.table.total_size
    }
    pub fn is_empty(&self) -> bool {
        self.table.total_size == 0
    }
}

impl<R: Read + Seek> Read for SparseReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut total = 0;
        while total < buf.len() && self.pos < self.table.total_size {
            let entry = self.table.find(self.pos).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Sparse entry missing")
            })?;
            let to_read = (buf.len() - total).min((entry.virt_end - self.pos) as usize);
            let read_len = match entry.phys_offset {
                None => {
                    buf[total..total + to_read].fill(0);
                    to_read
                }
                Some(phys_base) => {
                    let phys_pos = phys_base
                        .checked_add(self.pos - entry.virt_start)
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "Sparse overflow")
                        })?;
                    self.inner.seek(SeekFrom::Start(phys_pos))?;
                    self.inner.read(&mut buf[total..total + to_read])?
                }
            };
            if read_len == 0 {
                if total > 0 {
                    break;
                }
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Sparse EOF"));
            }
            self.pos += read_len as u64;
            total += read_len;
        }
        Ok(total)
    }
}

impl<R: Read + Seek> Seek for SparseReader<R> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        seek_clamped(&mut self.pos, self.table.total_size, style)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionType {
    None = 0,
    Zero = 1,
    Lz4 = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionEntry {
    pub virt_start: u64,
    pub virt_end: u64,
    pub phys_offset: u64,
    pub compression_type: CompressionType,
    pub phys_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressionTable {
    pub total_size: u64,
    pub entries: Vec<CompressionEntry>,
}

impl CompressionTable {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let (total_size, entries) = parse_buckets(
            data,
            0x18,
            |raw| {
                let comp_type = match raw[16] {
                    0 => CompressionType::None,
                    1 => CompressionType::Zero,
                    3 => CompressionType::Lz4,
                    value => return Err(format!("Unsupported NCA compression type: {value}")),
                };
                Ok((le_u64(raw, 0), (le_u64(raw, 8), comp_type, le_u32(raw, 20))))
            },
            |virt_start, virt_end, (phys_offset, compression_type, phys_size)| CompressionEntry {
                virt_start,
                virt_end,
                phys_offset,
                compression_type,
                phys_size,
            },
        )?;
        Ok(Self {
            total_size,
            entries,
        })
    }

    pub fn find(&self, offset: u64) -> Option<(usize, &CompressionEntry)> {
        binary_search_entry(&self.entries, offset, |e| (e.virt_start, e.virt_end))
    }
}

pub struct CompressedReader<R> {
    inner: R,
    table: CompressionTable,
    pos: u64,
    cached_idx: Option<usize>,
    cached_block: Vec<u8>,
}

impl<R: Read + Seek> CompressedReader<R> {
    pub fn new(inner: R, table: CompressionTable) -> Self {
        Self {
            inner,
            table,
            pos: 0,
            cached_idx: None,
            cached_block: Vec::new(),
        }
    }
    pub fn len(&self) -> u64 {
        self.table.total_size
    }
    pub fn is_empty(&self) -> bool {
        self.table.total_size == 0
    }

    fn load_lz4_block(&mut self, idx: usize, entry: &CompressionEntry) -> io::Result<()> {
        if self.cached_idx == Some(idx) {
            return Ok(());
        }
        let virt_len = usize::try_from(entry.virt_end - entry.virt_start)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "LZ4 overflow"))?;
        let phys_len = entry.phys_size as usize;
        if virt_len > MAX_COMPRESSED_BLOCK || phys_len > MAX_COMPRESSED_BLOCK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Compressed block too large",
            ));
        }
        let mut compressed = vec![0u8; phys_len];
        self.inner.seek(SeekFrom::Start(entry.phys_offset))?;
        self.inner.read_exact(&mut compressed)?;
        self.cached_block = lz4_flex::block::decompress(&compressed, virt_len)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, format!("LZ4: {err}")))?;
        self.cached_idx = Some(idx);
        Ok(())
    }
}

impl<R: Read + Seek> Read for CompressedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut total = 0;
        while total < buf.len() && self.pos < self.table.total_size {
            let (idx, entry) =
                self.table
                    .find(self.pos)
                    .map(|(i, e)| (i, *e))
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "Compression entry missing")
                    })?;
            let delta = self.pos - entry.virt_start;
            let to_read = (buf.len() - total).min((entry.virt_end - self.pos) as usize);
            let read_len = match entry.compression_type {
                CompressionType::Zero => {
                    buf[total..total + to_read].fill(0);
                    to_read
                }
                CompressionType::None => {
                    let phys_pos = entry.phys_offset.checked_add(delta).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "Comp overflow")
                    })?;
                    self.inner.seek(SeekFrom::Start(phys_pos))?;
                    self.inner.read(&mut buf[total..total + to_read])?
                }
                CompressionType::Lz4 => {
                    self.load_lz4_block(idx, &entry)?;
                    buf[total..total + to_read].copy_from_slice(
                        &self.cached_block[delta as usize..delta as usize + to_read],
                    );
                    to_read
                }
            };
            if read_len == 0 {
                if total > 0 {
                    break;
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Compressed EOF",
                ));
            }
            self.pos += read_len as u64;
            total += read_len;
        }
        Ok(total)
    }
}

impl<R: Read + Seek> Seek for CompressedReader<R> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        seek_clamped(&mut self.pos, self.table.total_size, style)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_table(total: u64, buckets: &[(u64, Vec<Vec<u8>>)]) -> Vec<u8> {
        let mut out = vec![0u8; (1 + buckets.len()) * BKTR_NODE_SIZE];
        out[4..8].copy_from_slice(&(buckets.len() as u32).to_le_bytes());
        out[8..16].copy_from_slice(&total.to_le_bytes());
        for (bucket_idx, (end_off, entries)) in buckets.iter().enumerate() {
            let base = (1 + bucket_idx) * BKTR_NODE_SIZE;
            out[base + 4..base + 8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
            out[base + 8..base + 16].copy_from_slice(&end_off.to_le_bytes());
            let mut pos = base + 0x10;
            for entry in entries {
                out[pos..pos + entry.len()].copy_from_slice(entry);
                pos += entry.len();
            }
        }
        out
    }

    #[test]
    fn test_bktr_sparse_and_compressed_readers() {
        let (key, ctr, patch_ofs) = (
            [0x77u8; 16],
            [0x11, 0x22, 0x33, 0x44, 0, 0, 0, 1],
            0x4000u64,
        );
        let base: Vec<u8> = (0..64).map(|i| 0x40 + i).collect();
        let patch_plain: Vec<u8> = (0..48).map(|i| 0xA0 + i).collect();
        let mut patch_enc = patch_plain.clone();
        aes_ctr_ex_apply(&key, ctr, 5, patch_ofs, &mut patch_enc[..22]);
        aes_ctr_ex_apply(&key, ctr, 9, patch_ofs + 22, &mut patch_enc[22..]);

        let reloc_entry = |virt: u64, phys: u64, is_patch: u32| {
            [
                &virt.to_le_bytes()[..],
                &phys.to_le_bytes(),
                &is_patch.to_le_bytes(),
            ]
            .concat()
        };
        let subsec_entry = |off: u64, ctr_val: u32| {
            [&off.to_le_bytes()[..], &[0; 4], &ctr_val.to_le_bytes()].concat()
        };
        let reloc = RelocationTable::parse(&build_table(
            80,
            &[
                (50, vec![reloc_entry(0, 10, 0), reloc_entry(13, 5, 1)]),
                (80, vec![reloc_entry(50, 0, 0), reloc_entry(65, 33, 1)]),
            ],
        ))
        .unwrap();
        let subsec = SubsectionTable::parse(&build_table(
            48,
            &[(48, vec![subsec_entry(0, 5), subsec_entry(22, 9)])],
        ))
        .unwrap();
        let expected = [
            &base[10..23],
            &patch_plain[5..42],
            &base[..15],
            &patch_plain[33..48],
        ]
        .concat();
        let mut patched = PatchedRomfsReader::new(
            Cursor::new(base),
            Cursor::new(patch_enc),
            key,
            ctr,
            patch_ofs,
            reloc,
            subsec,
        );
        let (mut all, mut mid, mut tail) = (Vec::new(), [0u8; 45], Vec::new());
        patched.read_to_end(&mut all).unwrap();
        patched.seek(SeekFrom::Start(9)).unwrap();
        patched.read_exact(&mut mid).unwrap();
        patched.seek(SeekFrom::End(-7)).unwrap();
        patched.read_to_end(&mut tail).unwrap();
        assert_eq!(
            (all.as_slice(), &mid[..], tail.as_slice()),
            (expected.as_slice(), &expected[9..54], &expected[73..80])
        );

        let sparse_entry =
            |virt: u64, phys: u64| [&virt.to_le_bytes()[..], &phys.to_le_bytes()].concat();
        let sparse_tbl = SparseTable::parse(&build_table(
            20,
            &[(
                20,
                vec![
                    sparse_entry(0, 0),
                    sparse_entry(6, u64::MAX),
                    sparse_entry(14, 6),
                ],
            )],
        ))
        .unwrap();
        let mut sparse_reader =
            SparseReader::new(Cursor::new(b"ABCDEF123456".to_vec()), sparse_tbl);
        let mut sparse_out = Vec::new();
        sparse_reader.read_to_end(&mut sparse_out).unwrap();
        assert_eq!(sparse_out, b"ABCDEF\0\0\0\0\0\0\0\x00123456");

        let (part0, part2) = (
            b"HEADER_UNCOMPRESSED!",
            b"lz4 compressed payload repeated repeated repeated repeated!",
        );
        let comp2 = lz4_flex::block::compress(part2);
        let phys = [part0.as_slice(), &comp2].concat();
        let (v1, v2) = (part0.len() as u64, part0.len() as u64 + 12);
        let vend = v2 + part2.len() as u64;
        let comp_entry = |virt: u64, phys: u64, kind: u8, size: u32| {
            [
                &virt.to_le_bytes()[..],
                &phys.to_le_bytes(),
                &[kind, 0, 0, 0],
                &size.to_le_bytes(),
            ]
            .concat()
        };
        let comp_tbl = CompressionTable::parse(&build_table(
            vend,
            &[(
                vend,
                vec![
                    comp_entry(0, 0, 0, part0.len() as u32),
                    comp_entry(v1, 0, 1, 0),
                    comp_entry(v2, part0.len() as u64, 3, comp2.len() as u32),
                ],
            )],
        ))
        .unwrap();
        let mut comp_reader = CompressedReader::new(Cursor::new(phys), comp_tbl);
        let mut comp_out = Vec::new();
        comp_reader.read_to_end(&mut comp_out).unwrap();
        assert_eq!(comp_out, [part0.as_slice(), &[0; 12], part2].concat());
    }
}
