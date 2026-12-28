use std::io::{self, Read, Seek, SeekFrom};

use crate::switch::crypto::aes_ctr_ex_apply;

pub const BKTR_NODE_SIZE: usize = 0x4000;
const MAX_BKTR_BUCKETS: u32 = 4096;
const RELOCATION_ENTRY_SIZE: usize = 0x14;
const SUBSECTION_ENTRY_SIZE: usize = 0x10;
const SPARSE_ENTRY_SIZE: usize = 0x10;
const COMPRESSION_ENTRY_SIZE: usize = 0x18;
const SPARSE_HOLE_PHYS: u64 = u64::MAX;
const MAX_COMPRESSED_BLOCK_SIZE: usize = 16 * 1024 * 1024;

/// Single virtual-to-physical range in a BKTR `RelocationTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocationEntry {
    pub virt_start: u64,
    pub virt_end: u64,
    pub phys_offset: u64,
    pub is_patch: bool,
}

/// Parsed BKTR `RelocationTable` (flattened and sorted across all buckets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocationTable {
    pub total_size: u64,
    pub entries: Vec<RelocationEntry>,
}

impl RelocationTable {
    /// Parse a decrypted BKTR relocation table blob (header node + `N` bucket nodes).
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let (bucket_count, total_size) = parse_bktr_table_header(data, "RelocationTable")?;
        let mut entries = Vec::new();
        let mut prev_end = 0u64;

        for b in 0..bucket_count {
            let bucket = bucket_slice(data, b)?;
            let num_entries = u32::from_le_bytes(bucket[0x04..0x08].try_into().unwrap()) as usize;
            let end_offset = u64::from_le_bytes(bucket[0x08..0x10].try_into().unwrap());

            let needed = 0x10usize
                .checked_add(
                    num_entries
                        .checked_mul(RELOCATION_ENTRY_SIZE)
                        .ok_or_else(|| "RelocationTable bucket size overflow".to_string())?,
                )
                .ok_or_else(|| "RelocationTable bucket offset overflow".to_string())?;
            if needed > BKTR_NODE_SIZE {
                return Err(format!(
                    "RelocationTable bucket {b} entry count {num_entries} exceeds node size"
                ));
            }

            let mut raw = Vec::with_capacity(num_entries);
            for i in 0..num_entries {
                let off = 0x10 + i * RELOCATION_ENTRY_SIZE;
                let virt_offset = u64::from_le_bytes(bucket[off..off + 8].try_into().unwrap());
                let phys_offset = u64::from_le_bytes(bucket[off + 8..off + 16].try_into().unwrap());
                let is_patch = u32::from_le_bytes(bucket[off + 16..off + 20].try_into().unwrap());
                raw.push((virt_offset, phys_offset, is_patch != 0));
            }

            for i in 0..raw.len() {
                let (virt_start, phys_offset, is_patch) = raw[i];
                let virt_end = if i + 1 < raw.len() {
                    raw[i + 1].0
                } else {
                    end_offset
                };
                if virt_end < virt_start {
                    return Err(format!(
                        "RelocationTable bucket {b} entry {i} has decreasing offsets (0x{virt_start:X} > 0x{virt_end:X})"
                    ));
                }
                if virt_end == virt_start {
                    continue;
                }
                if virt_start < prev_end {
                    return Err(format!(
                        "RelocationTable entries not sorted/disjoint (0x{virt_start:X} < 0x{prev_end:X})"
                    ));
                }
                prev_end = virt_end;
                entries.push(RelocationEntry {
                    virt_start,
                    virt_end,
                    phys_offset,
                    is_patch,
                });
            }
        }

        Ok(Self {
            total_size,
            entries,
        })
    }

    /// Binary search for the relocation entry covering `virt_offset`.
    pub fn find(&self, virt_offset: u64) -> Option<&RelocationEntry> {
        let idx = self
            .entries
            .partition_point(|e| e.virt_start <= virt_offset);
        if idx == 0 {
            return None;
        }
        let entry = &self.entries[idx - 1];
        if virt_offset < entry.virt_end {
            Some(entry)
        } else {
            None
        }
    }
}

/// Single physical range and AES-CTR-EX counter value in a BKTR `SubsectionTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubsectionEntry {
    pub start: u64,
    pub end: u64,
    pub ctr_val: u32,
}

/// Parsed BKTR `SubsectionTable` (flattened and sorted across all buckets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsectionTable {
    pub total_size: u64,
    pub entries: Vec<SubsectionEntry>,
}

impl SubsectionTable {
    /// Parse a decrypted BKTR subsection table blob (header node + `N` bucket nodes).
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let (bucket_count, total_size) = parse_bktr_table_header(data, "SubsectionTable")?;
        let mut entries = Vec::new();
        let mut prev_end = 0u64;

        for b in 0..bucket_count {
            let bucket = bucket_slice(data, b)?;
            let num_entries = u32::from_le_bytes(bucket[0x04..0x08].try_into().unwrap()) as usize;
            let end_offset = u64::from_le_bytes(bucket[0x08..0x10].try_into().unwrap());

            let needed = 0x10usize
                .checked_add(
                    num_entries
                        .checked_mul(SUBSECTION_ENTRY_SIZE)
                        .ok_or_else(|| "SubsectionTable bucket size overflow".to_string())?,
                )
                .ok_or_else(|| "SubsectionTable bucket offset overflow".to_string())?;
            if needed > BKTR_NODE_SIZE {
                return Err(format!(
                    "SubsectionTable bucket {b} entry count {num_entries} exceeds node size"
                ));
            }

            let mut raw = Vec::with_capacity(num_entries);
            for i in 0..num_entries {
                let off = 0x10 + i * SUBSECTION_ENTRY_SIZE;
                let offset = u64::from_le_bytes(bucket[off..off + 8].try_into().unwrap());
                let ctr_val = u32::from_le_bytes(bucket[off + 12..off + 16].try_into().unwrap());
                raw.push((offset, ctr_val));
            }

            for i in 0..raw.len() {
                let (start, ctr_val) = raw[i];
                let end = if i + 1 < raw.len() {
                    raw[i + 1].0
                } else {
                    end_offset
                };
                if end < start {
                    return Err(format!(
                        "SubsectionTable bucket {b} entry {i} has decreasing offsets (0x{start:X} > 0x{end:X})"
                    ));
                }
                if end == start {
                    continue;
                }
                if start < prev_end {
                    return Err(format!(
                        "SubsectionTable entries not sorted/disjoint (0x{start:X} < 0x{prev_end:X})"
                    ));
                }
                prev_end = end;
                entries.push(SubsectionEntry {
                    start,
                    end,
                    ctr_val,
                });
            }
        }

        Ok(Self {
            total_size,
            entries,
        })
    }

    /// Binary search for the subsection entry covering physical offset `phys_offset`.
    pub fn find(&self, phys_offset: u64) -> Option<&SubsectionEntry> {
        let idx = self.entries.partition_point(|e| e.start <= phys_offset);
        if idx == 0 {
            return None;
        }
        let entry = &self.entries[idx - 1];
        if phys_offset < entry.end {
            Some(entry)
        } else {
            None
        }
    }
}

fn parse_bktr_table_header(data: &[u8], label: &str) -> Result<(usize, u64), String> {
    if data.len() < BKTR_NODE_SIZE {
        return Err(format!(
            "{label} too small ({} bytes, need at least 0x{BKTR_NODE_SIZE:X})",
            data.len()
        ));
    }
    let bucket_count = u32::from_le_bytes(data[0x04..0x08].try_into().unwrap());
    let total_size = u64::from_le_bytes(data[0x08..0x10].try_into().unwrap());
    if bucket_count == 0 || bucket_count > MAX_BKTR_BUCKETS {
        return Err(format!("{label} has invalid bucket count: {bucket_count}"));
    }
    let required_bytes = (bucket_count as usize + 1)
        .checked_mul(BKTR_NODE_SIZE)
        .ok_or_else(|| format!("{label} size overflow"))?;
    if data.len() < required_bytes {
        return Err(format!(
            "{label} truncated: need 0x{required_bytes:X} bytes for {bucket_count} bucket(s), got 0x{:X}",
            data.len()
        ));
    }
    Ok((bucket_count as usize, total_size))
}

fn bucket_slice(data: &[u8], bucket_idx: usize) -> Result<&[u8], String> {
    let start = (bucket_idx + 1)
        .checked_mul(BKTR_NODE_SIZE)
        .ok_or_else(|| "BKTR bucket offset overflow".to_string())?;
    let end = start
        .checked_add(BKTR_NODE_SIZE)
        .ok_or_else(|| "BKTR bucket end overflow".to_string())?;
    data.get(start..end)
        .ok_or_else(|| format!("BKTR bucket {bucket_idx} out of bounds"))
}

/// Virtual `Read + Seek` reader merging a decrypted base NCA section (`B`) with an
/// AES-128-CTR-EX encrypted patch NCA section (`P`) via BKTR relocation & subsection tables.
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
        if buf.is_empty() || self.pos >= self.relocation.total_size {
            return Ok(0);
        }

        let mut total_read = 0usize;
        while total_read < buf.len() && self.pos < self.relocation.total_size {
            let rel = self.relocation.find(self.pos).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "BKTR relocation entry not found for virtual offset 0x{:X}",
                        self.pos
                    ),
                )
            })?;

            let rel_delta = self.pos - rel.virt_start;
            let rel_avail = rel.virt_end - self.pos;
            let phys_pos = rel.phys_offset.checked_add(rel_delta).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "BKTR physical offset overflow")
            })?;

            if !rel.is_patch {
                let to_read = (buf.len() - total_read).min(rel_avail as usize);
                self.base.seek(SeekFrom::Start(phys_pos))?;
                let n = self.base.read(&mut buf[total_read..total_read + to_read])?;
                if n == 0 {
                    if total_read > 0 {
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("Unexpected EOF reading base NCA at 0x{phys_pos:X}"),
                    ));
                }
                self.pos += n as u64;
                total_read += n;
            } else {
                let sub = self.subsection.find(phys_pos).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "BKTR subsection entry not found for physical offset 0x{phys_pos:X}"
                        ),
                    )
                })?;
                let sub_avail = sub.end - phys_pos;
                let to_read = (buf.len() - total_read)
                    .min(rel_avail as usize)
                    .min(sub_avail as usize);

                self.patch_enc.seek(SeekFrom::Start(phys_pos))?;
                let n = self
                    .patch_enc
                    .read(&mut buf[total_read..total_read + to_read])?;
                if n == 0 {
                    if total_read > 0 {
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("Unexpected EOF reading patch NCA at 0x{phys_pos:X}"),
                    ));
                }
                let ctr_offset = self
                    .patch_section_file_offset
                    .checked_add(phys_pos)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "BKTR CTR offset overflow")
                    })?;
                aes_ctr_ex_apply(
                    &self.patch_ctr_key,
                    self.patch_section_ctr,
                    sub.ctr_val,
                    ctr_offset,
                    &mut buf[total_read..total_read + n],
                );
                self.pos += n as u64;
                total_read += n;
            }
        }

        Ok(total_read)
    }
}

impl<B: Read + Seek, P: Read + Seek> Seek for PatchedRomfsReader<B, P> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let target: i128 = match style {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::End(delta) => i128::from(self.relocation.total_size) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to a negative position in PatchedRomfsReader",
            ));
        }
        self.pos = u64::try_from(target)
            .unwrap_or(self.relocation.total_size)
            .min(self.relocation.total_size);
        Ok(self.pos)
    }
}

/// Single virtual-to-physical entry in a Sparse NCA `SparseTable`.
///
/// When `phys_offset == None` (encoded as `u64::MAX` / `-1`), reads in `[virt_start, virt_end)`
/// yield zero bytes without reading from physical storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparseEntry {
    pub virt_start: u64,
    pub virt_end: u64,
    pub phys_offset: Option<u64>,
}

/// Parsed Sparse NCA bucket tree (`FsHeader.sparse_info`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparseTable {
    pub total_size: u64,
    pub entries: Vec<SparseEntry>,
}

impl SparseTable {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let (bucket_count, total_size) = parse_bktr_table_header(data, "SparseTable")?;
        let mut entries = Vec::new();
        let mut prev_end = 0u64;

        for b in 0..bucket_count {
            let bucket = bucket_slice(data, b)?;
            let num_entries = u32::from_le_bytes(bucket[0x04..0x08].try_into().unwrap()) as usize;
            let end_offset = u64::from_le_bytes(bucket[0x08..0x10].try_into().unwrap());
            let needed = 0x10usize
                .checked_add(
                    num_entries
                        .checked_mul(SPARSE_ENTRY_SIZE)
                        .ok_or_else(|| "SparseTable bucket size overflow".to_string())?,
                )
                .ok_or_else(|| "SparseTable bucket offset overflow".to_string())?;
            if needed > BKTR_NODE_SIZE {
                return Err(format!(
                    "SparseTable bucket {b} entry count {num_entries} exceeds node size"
                ));
            }

            let mut raw = Vec::with_capacity(num_entries);
            for i in 0..num_entries {
                let off = 0x10 + i * SPARSE_ENTRY_SIZE;
                let virt_offset = u64::from_le_bytes(bucket[off..off + 8].try_into().unwrap());
                let phys_offset = u64::from_le_bytes(bucket[off + 8..off + 16].try_into().unwrap());
                raw.push((virt_offset, phys_offset));
            }

            for i in 0..raw.len() {
                let (virt_start, phys_raw) = raw[i];
                let virt_end = if i + 1 < raw.len() {
                    raw[i + 1].0
                } else {
                    end_offset
                };
                if virt_end < virt_start {
                    return Err(format!(
                        "SparseTable bucket {b} entry {i} has decreasing offsets"
                    ));
                }
                if virt_end == virt_start {
                    continue;
                }
                if virt_start < prev_end {
                    return Err("SparseTable entries not sorted/disjoint".to_string());
                }
                prev_end = virt_end;
                entries.push(SparseEntry {
                    virt_start,
                    virt_end,
                    phys_offset: (phys_raw != SPARSE_HOLE_PHYS).then_some(phys_raw),
                });
            }
        }

        Ok(Self {
            total_size,
            entries,
        })
    }

    pub fn find(&self, virt_offset: u64) -> Option<&SparseEntry> {
        let idx = self
            .entries
            .partition_point(|e| e.virt_start <= virt_offset);
        if idx == 0 {
            return None;
        }
        let entry = &self.entries[idx - 1];
        if virt_offset < entry.virt_end {
            Some(entry)
        } else {
            None
        }
    }
}

/// Virtual `Read + Seek` reader mapping a sparse NCA storage into a linear address space.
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
        if buf.is_empty() || self.pos >= self.table.total_size {
            return Ok(0);
        }
        let mut total = 0usize;
        while total < buf.len() && self.pos < self.table.total_size {
            let entry = self.table.find(self.pos).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("SparseTable entry not found for offset 0x{:X}", self.pos),
                )
            })?;
            let avail = (entry.virt_end - self.pos) as usize;
            let to_read = (buf.len() - total).min(avail);
            match entry.phys_offset {
                None => {
                    buf[total..total + to_read].fill(0);
                    self.pos += to_read as u64;
                    total += to_read;
                }
                Some(phys_base) => {
                    let phys_pos = phys_base
                        .checked_add(self.pos - entry.virt_start)
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "Sparse phys overflow")
                        })?;
                    self.inner.seek(SeekFrom::Start(phys_pos))?;
                    let n = self.inner.read(&mut buf[total..total + to_read])?;
                    if n == 0 {
                        if total > 0 {
                            break;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("Unexpected EOF reading sparse storage at 0x{phys_pos:X}"),
                        ));
                    }
                    self.pos += n as u64;
                    total += n;
                }
            }
        }
        Ok(total)
    }
}

impl<R: Read + Seek> Seek for SparseReader<R> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let target: i128 = match style {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::End(delta) => i128::from(self.table.total_size) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to negative position in SparseReader",
            ));
        }
        self.pos = u64::try_from(target)
            .unwrap_or(self.table.total_size)
            .min(self.table.total_size);
        Ok(self.pos)
    }
}

/// Compression method for an entry in a Switch NCA `CompressionTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionType {
    None = 0,
    Zero = 1,
    Lz4 = 3,
}

impl CompressionType {
    fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Zero),
            3 => Ok(Self::Lz4),
            other => Err(format!("Unsupported NCA compression type: {other}")),
        }
    }
}

/// Single virtual-to-physical entry in a Switch NCA `CompressionTable` (`FsHeader.compression_info`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionEntry {
    pub virt_start: u64,
    pub virt_end: u64,
    pub phys_offset: u64,
    pub compression_type: CompressionType,
    pub phys_size: u32,
}

/// Parsed Switch NCA `CompressionTable` bucket tree (`FsHeader[0x178..0x1A8]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressionTable {
    pub total_size: u64,
    pub entries: Vec<CompressionEntry>,
}

impl CompressionTable {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let (bucket_count, total_size) = parse_bktr_table_header(data, "CompressionTable")?;
        let mut entries = Vec::new();
        let mut prev_end = 0u64;

        for b in 0..bucket_count {
            let bucket = bucket_slice(data, b)?;
            let num_entries = u32::from_le_bytes(bucket[0x04..0x08].try_into().unwrap()) as usize;
            let end_offset = u64::from_le_bytes(bucket[0x08..0x10].try_into().unwrap());
            let needed = 0x10usize
                .checked_add(
                    num_entries
                        .checked_mul(COMPRESSION_ENTRY_SIZE)
                        .ok_or_else(|| "CompressionTable bucket size overflow".to_string())?,
                )
                .ok_or_else(|| "CompressionTable bucket offset overflow".to_string())?;
            if needed > BKTR_NODE_SIZE {
                return Err(format!(
                    "CompressionTable bucket {b} entry count {num_entries} exceeds node size"
                ));
            }

            let mut raw = Vec::with_capacity(num_entries);
            for i in 0..num_entries {
                let off = 0x10 + i * COMPRESSION_ENTRY_SIZE;
                let virt_offset = u64::from_le_bytes(bucket[off..off + 8].try_into().unwrap());
                let phys_offset = u64::from_le_bytes(bucket[off + 8..off + 16].try_into().unwrap());
                let comp_type = CompressionType::from_u8(bucket[off + 16])?;
                let phys_size = u32::from_le_bytes(bucket[off + 20..off + 24].try_into().unwrap());
                raw.push((virt_offset, phys_offset, comp_type, phys_size));
            }

            for i in 0..raw.len() {
                let (virt_start, phys_offset, compression_type, phys_size) = raw[i];
                let virt_end = if i + 1 < raw.len() {
                    raw[i + 1].0
                } else {
                    end_offset
                };
                if virt_end < virt_start {
                    return Err(format!(
                        "CompressionTable bucket {b} entry {i} has decreasing offsets"
                    ));
                }
                if virt_end == virt_start {
                    continue;
                }
                if virt_start < prev_end {
                    return Err("CompressionTable entries not sorted/disjoint".to_string());
                }
                prev_end = virt_end;
                entries.push(CompressionEntry {
                    virt_start,
                    virt_end,
                    phys_offset,
                    compression_type,
                    phys_size,
                });
            }
        }

        Ok(Self {
            total_size,
            entries,
        })
    }

    pub fn find(&self, virt_offset: u64) -> Option<(usize, &CompressionEntry)> {
        let idx = self
            .entries
            .partition_point(|e| e.virt_start <= virt_offset);
        if idx == 0 {
            return None;
        }
        let entry = &self.entries[idx - 1];
        if virt_offset < entry.virt_end {
            Some((idx - 1, entry))
        } else {
            None
        }
    }
}

/// Virtual `Read + Seek` reader decompressing a Switch Compressed NCA storage on the fly,
/// with a single-block cache for fast sequential and small reads.
pub struct CompressedReader<R> {
    inner: R,
    table: CompressionTable,
    pos: u64,
    cached_entry_idx: Option<usize>,
    cached_block: Vec<u8>,
}

impl<R: Read + Seek> CompressedReader<R> {
    pub fn new(inner: R, table: CompressionTable) -> Self {
        Self {
            inner,
            table,
            pos: 0,
            cached_entry_idx: None,
            cached_block: Vec::new(),
        }
    }

    pub fn len(&self) -> u64 {
        self.table.total_size
    }

    pub fn is_empty(&self) -> bool {
        self.table.total_size == 0
    }

    fn load_lz4_block(&mut self, entry_idx: usize, entry: &CompressionEntry) -> io::Result<()> {
        if self.cached_entry_idx == Some(entry_idx) {
            return Ok(());
        }
        let virt_len = usize::try_from(entry.virt_end - entry.virt_start).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "Compressed block size overflow")
        })?;
        let phys_len = entry.phys_size as usize;
        if virt_len > MAX_COMPRESSED_BLOCK_SIZE || phys_len > MAX_COMPRESSED_BLOCK_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Compressed NCA block too large (virt=0x{virt_len:X}, phys=0x{phys_len:X})"
                ),
            ));
        }
        let mut comp_buf = vec![0u8; phys_len];
        self.inner.seek(SeekFrom::Start(entry.phys_offset))?;
        self.inner.read_exact(&mut comp_buf)?;
        let decomp = lz4_flex::block::decompress(&comp_buf, virt_len).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "LZ4 decompression failed for NCA block {entry_idx} (virt=0x{:X}, phys=0x{:X}): {e}",
                    entry.virt_start, entry.phys_offset
                ),
            )
        })?;
        self.cached_block = decomp;
        self.cached_entry_idx = Some(entry_idx);
        Ok(())
    }
}

impl<R: Read + Seek> Read for CompressedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.table.total_size {
            return Ok(0);
        }
        let mut total = 0usize;
        while total < buf.len() && self.pos < self.table.total_size {
            let (entry_idx, entry) =
                self.table
                    .find(self.pos)
                    .map(|(i, e)| (i, *e))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "CompressionTable entry not found for virtual offset 0x{:X}",
                                self.pos
                            ),
                        )
                    })?;

            let delta = self.pos - entry.virt_start;
            let avail = (entry.virt_end - self.pos) as usize;
            let to_read = (buf.len() - total).min(avail);

            match entry.compression_type {
                CompressionType::Zero => {
                    buf[total..total + to_read].fill(0);
                    self.pos += to_read as u64;
                    total += to_read;
                }
                CompressionType::None => {
                    let phys_pos = entry.phys_offset.checked_add(delta).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "Compressed phys overflow")
                    })?;
                    self.inner.seek(SeekFrom::Start(phys_pos))?;
                    let n = self.inner.read(&mut buf[total..total + to_read])?;
                    if n == 0 {
                        if total > 0 {
                            break;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("Unexpected EOF reading uncompressed block at 0x{phys_pos:X}"),
                        ));
                    }
                    self.pos += n as u64;
                    total += n;
                }
                CompressionType::Lz4 => {
                    self.load_lz4_block(entry_idx, &entry)?;
                    let start = delta as usize;
                    buf[total..total + to_read]
                        .copy_from_slice(&self.cached_block[start..start + to_read]);
                    self.pos += to_read as u64;
                    total += to_read;
                }
            }
        }
        Ok(total)
    }
}

impl<R: Read + Seek> Seek for CompressedReader<R> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let target: i128 = match style {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::End(delta) => i128::from(self.table.total_size) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to negative position in CompressedReader",
            ));
        }
        self.pos = u64::try_from(target)
            .unwrap_or(self.table.total_size)
            .min(self.table.total_size);
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    type RelBucketSpec<'a> = (&'a [(u64, u64, u32)], u64);

    fn build_relocation_blob(total_size: u64, buckets: &[RelBucketSpec<'_>]) -> Vec<u8> {
        let mut out = vec![0u8; (1 + buckets.len()) * BKTR_NODE_SIZE];
        out[0x04..0x08].copy_from_slice(&(buckets.len() as u32).to_le_bytes());
        out[0x08..0x10].copy_from_slice(&total_size.to_le_bytes());
        for (b_idx, (entries, end_off)) in buckets.iter().enumerate() {
            let base = (1 + b_idx) * BKTR_NODE_SIZE;
            out[base + 0x04..base + 0x08].copy_from_slice(&(entries.len() as u32).to_le_bytes());
            out[base + 0x08..base + 0x10].copy_from_slice(&end_off.to_le_bytes());
            for (i, &(virt, phys, is_patch)) in entries.iter().enumerate() {
                let off = base + 0x10 + i * RELOCATION_ENTRY_SIZE;
                out[off..off + 8].copy_from_slice(&virt.to_le_bytes());
                out[off + 8..off + 16].copy_from_slice(&phys.to_le_bytes());
                out[off + 16..off + 20].copy_from_slice(&is_patch.to_le_bytes());
            }
        }
        out
    }

    fn build_subsection_blob(total_size: u64, buckets: &[(&[(u64, u32)], u64)]) -> Vec<u8> {
        let mut out = vec![0u8; (1 + buckets.len()) * BKTR_NODE_SIZE];
        out[0x04..0x08].copy_from_slice(&(buckets.len() as u32).to_le_bytes());
        out[0x08..0x10].copy_from_slice(&total_size.to_le_bytes());
        for (b_idx, (entries, end_off)) in buckets.iter().enumerate() {
            let base = (1 + b_idx) * BKTR_NODE_SIZE;
            out[base + 0x04..base + 0x08].copy_from_slice(&(entries.len() as u32).to_le_bytes());
            out[base + 0x08..base + 0x10].copy_from_slice(&end_off.to_le_bytes());
            for (i, &(offset, ctr_val)) in entries.iter().enumerate() {
                let off = base + 0x10 + i * SUBSECTION_ENTRY_SIZE;
                out[off..off + 8].copy_from_slice(&offset.to_le_bytes());
                out[off + 12..off + 16].copy_from_slice(&ctr_val.to_le_bytes());
            }
        }
        out
    }

    #[test]
    fn test_bktr_patched_reader_crosses_relocation_and_subsection_boundaries() {
        let key = [0x77u8; 16];
        let section_ctr = [0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x01];
        let patch_sec_file_ofs = 0x4000u64;

        // Base storage: 64 bytes of 'B' + index.
        let base_data: Vec<u8> = (0u8..64).map(|i| 0x40 + i).collect();

        // Patch plaintext: 48 bytes split into 2 subsections (0..22 with ctr_val=5, 22..48 with ctr_val=9).
        let patch_plain: Vec<u8> = (0u8..48).map(|i| 0xA0 + i).collect();
        let mut patch_enc = patch_plain.clone();
        aes_ctr_ex_apply(
            &key,
            section_ctr,
            5,
            patch_sec_file_ofs,
            &mut patch_enc[0..22],
        );
        aes_ctr_ex_apply(
            &key,
            section_ctr,
            9,
            patch_sec_file_ofs + 22,
            &mut patch_enc[22..48],
        );

        // Virtual layout (total 80 bytes across 2 buckets):
        //   0..13  -> base[10..23]
        //   13..50 -> patch[5..42] (crosses subsection boundary at phys=22, i.e. virt=30!)
        //   50..65 -> base[0..15]
        //   65..80 -> patch[33..48]
        let rel_blob = build_relocation_blob(
            80,
            &[
                (&[(0, 10, 0), (13, 5, 1)], 50),
                (&[(50, 0, 0), (65, 33, 1)], 80),
            ],
        );
        let sub_blob = build_subsection_blob(48, &[(&[(0, 5), (22, 9)], 48)]);

        let rel = RelocationTable::parse(&rel_blob).unwrap();
        let sub = SubsectionTable::parse(&sub_blob).unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(&base_data[10..23]);
        expected.extend_from_slice(&patch_plain[5..42]);
        expected.extend_from_slice(&base_data[0..15]);
        expected.extend_from_slice(&patch_plain[33..48]);
        assert_eq!(expected.len(), 80);

        let mut reader = PatchedRomfsReader::new(
            Cursor::new(base_data),
            Cursor::new(patch_enc),
            key,
            section_ctr,
            patch_sec_file_ofs,
            rel,
            sub,
        );

        // 1. Read entire virtual space in one shot.
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all, expected);

        // 2. Unaligned reads crossing both relocation and subsection boundaries.
        reader.seek(SeekFrom::Start(9)).unwrap();
        let mut mid = [0u8; 45];
        reader.read_exact(&mut mid).unwrap();
        assert_eq!(&mid[..], &expected[9..54]);

        // 3. Seek near end and read trailing bytes.
        reader.seek(SeekFrom::End(-7)).unwrap();
        let mut tail = Vec::new();
        reader.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, expected[73..80]);
    }

    #[test]
    fn test_sparse_reader_holes_and_data() {
        let mut blob = vec![0u8; 2 * BKTR_NODE_SIZE];
        blob[0x04..0x08].copy_from_slice(&1u32.to_le_bytes()); // 1 bucket
        blob[0x08..0x10].copy_from_slice(&20u64.to_le_bytes()); // total_size = 20
        let b = BKTR_NODE_SIZE;
        blob[b + 0x04..b + 0x08].copy_from_slice(&3u32.to_le_bytes()); // 3 entries
        blob[b + 0x08..b + 0x10].copy_from_slice(&20u64.to_le_bytes()); // end_offset
        // Entry 0: virt 0..6 -> phys 0..6
        blob[b + 0x10..b + 0x18].copy_from_slice(&0u64.to_le_bytes());
        blob[b + 0x18..b + 0x20].copy_from_slice(&0u64.to_le_bytes());
        // Entry 1: virt 6..14 -> sparse zero hole
        blob[b + 0x20..b + 0x28].copy_from_slice(&6u64.to_le_bytes());
        blob[b + 0x28..b + 0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        // Entry 2: virt 14..20 -> phys 6..12
        blob[b + 0x30..b + 0x38].copy_from_slice(&14u64.to_le_bytes());
        blob[b + 0x38..b + 0x40].copy_from_slice(&6u64.to_le_bytes());

        let table = SparseTable::parse(&blob).unwrap();
        let mut reader = SparseReader::new(Cursor::new(b"ABCDEF123456".to_vec()), table);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"ABCDEF\x00\x00\x00\x00\x00\x00\x00\x00123456");
    }

    #[test]
    fn test_compressed_reader_none_zero_and_lz4_blocks() {
        let plain0 = b"HEADER_UNCOMPRESSED!";
        let plain2 = b"lz4 compressed payload repeated repeated repeated repeated!";
        let comp2 = lz4_flex::block::compress(plain2);

        let mut phys = Vec::new();
        phys.extend_from_slice(plain0);
        let comp2_ofs = phys.len() as u64;
        phys.extend_from_slice(&comp2);

        let v0 = 0u64;
        let v1 = plain0.len() as u64;
        let v2 = v1 + 12; // 12 zero bytes
        let v_end = v2 + plain2.len() as u64;

        let mut blob = vec![0u8; 2 * BKTR_NODE_SIZE];
        blob[0x04..0x08].copy_from_slice(&1u32.to_le_bytes());
        blob[0x08..0x10].copy_from_slice(&v_end.to_le_bytes());
        let b = BKTR_NODE_SIZE;
        blob[b + 0x04..b + 0x08].copy_from_slice(&3u32.to_le_bytes());
        blob[b + 0x08..b + 0x10].copy_from_slice(&v_end.to_le_bytes());

        // Entry 0: None (uncompressed)
        let e0 = b + 0x10;
        blob[e0..e0 + 8].copy_from_slice(&v0.to_le_bytes());
        blob[e0 + 8..e0 + 16].copy_from_slice(&0u64.to_le_bytes());
        blob[e0 + 16] = 0; // None
        blob[e0 + 20..e0 + 24].copy_from_slice(&(plain0.len() as u32).to_le_bytes());

        // Entry 1: Zero
        let e1 = b + 0x10 + COMPRESSION_ENTRY_SIZE;
        blob[e1..e1 + 8].copy_from_slice(&v1.to_le_bytes());
        blob[e1 + 8..e1 + 16].copy_from_slice(&0u64.to_le_bytes());
        blob[e1 + 16] = 1; // Zero

        // Entry 2: LZ4
        let e2 = b + 0x10 + 2 * COMPRESSION_ENTRY_SIZE;
        blob[e2..e2 + 8].copy_from_slice(&v2.to_le_bytes());
        blob[e2 + 8..e2 + 16].copy_from_slice(&comp2_ofs.to_le_bytes());
        blob[e2 + 16] = 3; // Lz4
        blob[e2 + 20..e2 + 24].copy_from_slice(&(comp2.len() as u32).to_le_bytes());

        let table = CompressionTable::parse(&blob).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(plain0);
        expected.extend_from_slice(&[0u8; 12]);
        expected.extend_from_slice(plain2);

        let mut reader = CompressedReader::new(Cursor::new(phys), table);
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all, expected);

        // Unaligned seek crossing None -> Zero -> LZ4 boundaries
        reader.seek(SeekFrom::Start(15)).unwrap();
        let mut mid = [0u8; 30];
        reader.read_exact(&mut mid).unwrap();
        assert_eq!(&mid[..], &expected[15..45]);
    }
}
