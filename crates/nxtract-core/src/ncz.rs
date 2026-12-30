use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};

type Aes128Ctr = ctr::Ctr128BE<Aes128>;

pub const NCA_HEADER_SIZE: usize = 0x4000;
const NCZ_SECTN_MAGIC: &[u8; 8] = b"NCZSECTN";
const NCZ_BLOCK_MAGIC: &[u8; 8] = b"NCZBLOCK";
const CHUNK_SIZE: usize = 256 * 1024;
const BULK_DECOMPRESS_LIMIT: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct NczSection {
    pub offset: u64,
    pub size: u64,
    pub crypto_type: u64,
    pub crypto_key: [u8; 16],
    pub crypto_counter: [u8; 16],
}

#[derive(Debug, Clone)]
pub struct NczBlockHeader {
    pub version: u8,
    pub block_type: u8,
    pub block_size_exponent: u8,
    pub decompressed_size: u64,
    pub compressed_block_sizes: Vec<u32>,
}

fn read_u64_le<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_u32_le<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn parse_sections<R: Read>(r: &mut R) -> Result<Vec<NczSection>, String> {
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)
        .map_err(|e| format!("Failed to read NCZSECTN magic: {e}"))?;
    if &magic != NCZ_SECTN_MAGIC {
        return Err(format!(
            "Invalid NCZ header: expected NCZSECTN, got {:?}",
            String::from_utf8_lossy(&magic)
        ));
    }

    let count = read_u64_le(r).map_err(|e| format!("Failed to read NCZ section count: {e}"))?;
    if count > 1_000_000 {
        return Err(format!("Unreasonable NCZ section count: {count}"));
    }

    let mut sections = Vec::with_capacity((count as usize).min(1024));
    for _ in 0..count {
        let offset = read_u64_le(r).map_err(|e| format!("Truncated NCZ section offset: {e}"))?;
        let size = read_u64_le(r).map_err(|e| format!("Truncated NCZ section size: {e}"))?;
        if offset.checked_add(size).is_none() {
            return Err(format!(
                "NCZ section range overflow: offset=0x{offset:X}, size=0x{size:X}"
            ));
        }
        let crypto_type =
            read_u64_le(r).map_err(|e| format!("Truncated NCZ section cryptoType: {e}"))?;
        let _padding = read_u64_le(r).map_err(|e| format!("Truncated NCZ section padding: {e}"))?;
        let mut crypto_key = [0u8; 16];
        r.read_exact(&mut crypto_key)
            .map_err(|e| format!("Truncated NCZ section cryptoKey: {e}"))?;
        let mut crypto_counter = [0u8; 16];
        r.read_exact(&mut crypto_counter)
            .map_err(|e| format!("Truncated NCZ section cryptoCounter: {e}"))?;

        sections.push(NczSection {
            offset,
            size,
            crypto_type,
            crypto_key,
            crypto_counter,
        });
    }

    Ok(sections)
}

fn parse_block_header<R: Read>(
    r: &mut R,
    remaining_input_bytes: Option<u64>,
) -> Result<NczBlockHeader, String> {
    let mut meta = [0u8; 4];
    r.read_exact(&mut meta)
        .map_err(|e| format!("Truncated NCZBLOCK metadata: {e}"))?;
    let version = meta[0];
    let block_type = meta[1];
    let block_size_exponent = meta[3];

    if !(14..=32).contains(&block_size_exponent) {
        return Err(format!(
            "Unsupported NCZBLOCK block size exponent: {block_size_exponent}"
        ));
    }

    let num_blocks = read_u32_le(r).map_err(|e| format!("Truncated NCZBLOCK block count: {e}"))?;
    let decompressed_size =
        read_u64_le(r).map_err(|e| format!("Truncated NCZBLOCK decompressed size: {e}"))?;

    let block_size = 1u64
        .checked_shl(block_size_exponent as u32)
        .ok_or_else(|| "NCZBLOCK block size overflow".to_string())?;
    let expected_blocks = if decompressed_size == 0 {
        0u64
    } else {
        decompressed_size.div_ceil(block_size)
    };
    if u64::from(num_blocks) != expected_blocks {
        return Err(format!(
            "Inconsistent NCZBLOCK block count: header declares {num_blocks}, expected {expected_blocks} for decompressed_size={decompressed_size} and block_size={block_size}"
        ));
    }

    let table_bytes = u64::from(num_blocks)
        .checked_mul(4)
        .ok_or_else(|| "NCZBLOCK size table overflow".to_string())?;
    if let Some(rem) = remaining_input_bytes {
        // 16 bytes already read for meta(4) + num_blocks(4) + decompressed_size(8).
        let rem_for_table = rem.saturating_sub(16);
        if table_bytes > rem_for_table {
            return Err(format!(
                "Truncated NCZBLOCK size table: need {table_bytes} bytes for {num_blocks} blocks, only {rem_for_table} bytes remain"
            ));
        }
    }

    let num_blocks_usize = usize::try_from(num_blocks)
        .map_err(|_| "NCZBLOCK block count exceeds addressable memory".to_string())?;
    let mut compressed_block_sizes = Vec::with_capacity(num_blocks_usize.min(4096));
    for _ in 0..num_blocks_usize {
        let sz = read_u32_le(r).map_err(|e| format!("Truncated NCZBLOCK size table: {e}"))?;
        compressed_block_sizes.push(sz);
    }

    Ok(NczBlockHeader {
        version,
        block_type,
        block_size_exponent,
        decompressed_size,
        compressed_block_sizes,
    })
}

/// Encrypts a decompressed NCA body stream according to `NCZSECTN` entries and writes to `writer`.
struct SectionEncryptWriter<W: Write> {
    writer: W,
    sections: Vec<NczSection>,
    section_idx: usize,
    pos: u64,
    active_cipher: Option<(usize, Aes128Ctr)>,
}

impl<W: Write> SectionEncryptWriter<W> {
    fn new(writer: W, sections: Vec<NczSection>) -> Self {
        Self {
            writer,
            sections,
            section_idx: 0,
            pos: NCA_HEADER_SIZE as u64,
            active_cipher: None,
        }
    }

    fn write_decompressed(&mut self, mut data: &mut [u8]) -> Result<(), String> {
        while !data.is_empty() {
            // Advance past any sections that end at or before `self.pos`.
            while self.section_idx < self.sections.len() {
                let sec = &self.sections[self.section_idx];
                let end = sec.offset.saturating_add(sec.size);
                if self.pos >= end {
                    self.section_idx += 1;
                } else {
                    break;
                }
            }

            if self.section_idx >= self.sections.len() {
                // Past all sections: write remaining bytes as plaintext.
                self.writer
                    .write_all(data)
                    .map_err(|e| format!("Failed writing NCA output: {e}"))?;
                self.pos = self.pos.saturating_add(data.len() as u64);
                break;
            }

            let sec = &self.sections[self.section_idx];
            if self.pos < sec.offset {
                // Gap before next section: write plaintext up to `sec.offset`.
                let gap = (sec.offset - self.pos).min(data.len() as u64) as usize;
                self.writer
                    .write_all(&data[..gap])
                    .map_err(|e| format!("Failed writing NCA gap: {e}"))?;
                self.pos += gap as u64;
                data = &mut data[gap..];
                continue;
            }

            let sec_end = sec.offset.saturating_add(sec.size);
            let take = (sec_end - self.pos).min(data.len() as u64) as usize;
            let slice = &mut data[..take];

            // cryptoType 3 (AES-CTR) and 4 (AES-CTR + BKTR) require AES-128-CTR re-encryption.
            if sec.crypto_type == 3 || sec.crypto_type == 4 {
                let need_init = !matches!(self.active_cipher, Some((idx, _)) if idx == self.section_idx);
                if need_init {
                    let mut iv = [0u8; 16];
                    iv[..8].copy_from_slice(&sec.crypto_counter[..8]);
                    iv[8..16].copy_from_slice(&(self.pos >> 4).to_be_bytes());
                    let mut cipher = Aes128Ctr::new((&sec.crypto_key).into(), (&iv).into());
                    let sub = (self.pos & 0xf) as usize;
                    if sub != 0 {
                        cipher.seek(sub);
                    }
                    self.active_cipher = Some((self.section_idx, cipher));
                }
                if let Some((_, ref mut cipher)) = self.active_cipher {
                    cipher.apply_keystream(slice);
                }
            }

            self.writer
                .write_all(slice)
                .map_err(|e| format!("Failed writing NCA section data: {e}"))?;
            self.pos += take as u64;
            data = &mut data[take..];
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), String> {
        self.writer
            .flush()
            .map_err(|e| format!("Failed flushing NCA output: {e}"))
    }
}

/// Decompresses a `.ncz` file into a standard `.nca` file (supporting both solid zstd
/// streams and `NCZBLOCK` random-access block compression).
pub fn decompress_ncz<F>(
    ncz_path: &Path,
    nca_path: &Path,
    cancelled: &Arc<AtomicBool>,
    on_progress: F,
) -> Result<u64, String>
where
    F: FnMut(u64, u64),
{
    let input_file =
        File::open(ncz_path).map_err(|e| format!("Failed to open {}: {e}", ncz_path.display()))?;
    let input_len = input_file.metadata().ok().map(|m| m.len());
    decompress_ncz_reader(input_file, input_len, nca_path, cancelled, on_progress)
}

struct ParsedNczHeader {
    header: Vec<u8>,
    sections: Vec<NczSection>,
    expected_total: u64,
    peek: [u8; 8],
    peek_len: usize,
    block_hdr: Option<NczBlockHeader>,
}

fn parse_ncz_header<R: Read>(
    reader: &mut R,
    input_len: Option<u64>,
) -> Result<ParsedNczHeader, String> {
    let mut header = vec![0u8; NCA_HEADER_SIZE];
    reader
        .read_exact(&mut header)
        .map_err(|e| format!("Failed to read NCA header from NCZ stream: {e}"))?;

    let sections = parse_sections(reader)?;
    let section_end: u64 = sections
        .iter()
        .map(|s| s.offset.saturating_add(s.size))
        .max()
        .unwrap_or(NCA_HEADER_SIZE as u64);

    // Peek 8 bytes to detect optional NCZBLOCK header vs raw solid zstd stream.
    let mut peek = [0u8; 8];
    let mut peek_len = 0usize;
    while peek_len < 8 {
        match reader.read(&mut peek[peek_len..]) {
            Ok(0) => break,
            Ok(n) => peek_len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("Failed reading NCZ stream header: {e}")),
        }
    }

    let (block_hdr, expected_total) = if peek_len == 8 && &peek == NCZ_BLOCK_MAGIC {
        let bytes_consumed = (NCA_HEADER_SIZE as u64)
            .saturating_add(16)
            .saturating_add((sections.len() as u64).saturating_mul(64))
            .saturating_add(8);
        let remaining_after_magic = input_len.map(|len| len.saturating_sub(bytes_consumed));
        let hdr = parse_block_header(reader, remaining_after_magic)?;
        let total_size = (NCA_HEADER_SIZE as u64)
            .checked_add(hdr.decompressed_size)
            .ok_or_else(|| "NCZBLOCK decompressed size overflow".to_string())?;
        (Some(hdr), total_size)
    } else {
        (None, section_end)
    };

    Ok(ParsedNczHeader {
        header,
        sections,
        expected_total,
        peek,
        peek_len,
        block_hdr,
    })
}

/// Peeks an `.ncz` stream's headers to determine its expected decompressed `.nca` size.
pub fn peek_ncz_decompressed_size<R: Read>(
    reader: R,
    input_len: Option<u64>,
) -> Result<u64, String> {
    let mut reader = BufReader::new(reader);
    let parsed = parse_ncz_header(&mut reader, input_len)?;
    Ok(parsed.expected_total)
}

/// Streams and decompresses a `.ncz` payload directly from `reader` into `nca_path`
/// without requiring an intermediate `.ncz` file on disk.
pub fn decompress_ncz_reader<R, F>(
    reader: R,
    input_len: Option<u64>,
    nca_path: &Path,
    cancelled: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<u64, String>
where
    R: Read,
    F: FnMut(u64, u64),
{
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, reader);
    let ParsedNczHeader {
        header,
        sections,
        expected_total,
        peek,
        peek_len,
        block_hdr,
    } = parse_ncz_header(&mut reader, input_len)?;

    let output_file = File::create(nca_path)
        .map_err(|e| format!("Failed to create {}: {e}", nca_path.display()))?;

    let result = (|| -> Result<u64, String> {
        let mut writer = BufWriter::with_capacity(CHUNK_SIZE, output_file);
        writer
            .write_all(&header)
            .map_err(|e| format!("Failed to write NCA header to {}: {e}", nca_path.display()))?;

        if let Some(ref hdr) = block_hdr {
            decompress_blocks(
                &mut reader,
                writer,
                sections,
                hdr,
                expected_total,
                cancelled,
                &mut on_progress,
            )
        } else {
            let chained = io::Cursor::new(peek[..peek_len].to_vec()).chain(reader);
            decompress_solid(
                chained,
                writer,
                sections,
                expected_total,
                cancelled,
                &mut on_progress,
            )
        }
    })();

    if result.is_err() {
        let _ = fs::remove_file(nca_path);
    }
    result
}

fn decompress_solid<R: Read, W: Write, F: FnMut(u64, u64)>(
    reader: R,
    writer: W,
    sections: Vec<NczSection>,
    expected_total: u64,
    cancelled: &Arc<AtomicBool>,
    on_progress: &mut F,
) -> Result<u64, String> {
    let mut decoder = zstd::stream::read::Decoder::new(reader)
        .map_err(|e| format!("Failed to initialize zstd decoder for NCZ: {e}"))?;
    let mut enc_writer = SectionEncryptWriter::new(writer, sections);
    let mut buf = vec![0u8; CHUNK_SIZE];

    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err("Cancelled. Partial output and working files were retained.".to_string());
        }
        let n = decoder
            .read(&mut buf)
            .map_err(|e| format!("Failed decompressing NCZ zstd stream: {e}"))?;
        if n == 0 {
            break;
        }
        enc_writer.write_decompressed(&mut buf[..n])?;
        on_progress(enc_writer.pos, expected_total.max(enc_writer.pos));
    }

    enc_writer.flush()?;
    on_progress(enc_writer.pos, enc_writer.pos);
    Ok(enc_writer.pos)
}

fn decompress_blocks<R: BufRead, W: Write, F: FnMut(u64, u64)>(
    reader: &mut R,
    writer: W,
    sections: Vec<NczSection>,
    block_hdr: &NczBlockHeader,
    total_size: u64,
    cancelled: &Arc<AtomicBool>,
    on_progress: &mut F,
) -> Result<u64, String> {
    let block_size = 1u64
        .checked_shl(block_hdr.block_size_exponent as u32)
        .ok_or_else(|| "NCZBLOCK block size overflow".to_string())?;
    let mut enc_writer = SectionEncryptWriter::new(writer, sections);
    let mut remaining = block_hdr.decompressed_size;
    let mut compressed_buf = Vec::new();
    let mut decompressed_buf = Vec::new();
    let mut stream_buf = Vec::new();
    let mut decompressor = zstd::bulk::Decompressor::new()
        .map_err(|e| format!("Failed to initialize zstd decompressor for NCZBLOCK: {e}"))?;

    for (idx, &comp_size_u32) in block_hdr.compressed_block_sizes.iter().enumerate() {
        if cancelled.load(Ordering::SeqCst) {
            return Err("Cancelled. Partial output and working files were retained.".to_string());
        }
        let comp_size_u64 = u64::from(comp_size_u32);
        let expected_decomp_u64 = remaining.min(block_size);
        if expected_decomp_u64 == 0 {
            break;
        }
        if comp_size_u64 > expected_decomp_u64 {
            return Err(format!(
                "Invalid NCZBLOCK {idx}: compressed size ({comp_size_u64}) exceeds block size ({expected_decomp_u64})"
            ));
        }

        if expected_decomp_u64 <= BULK_DECOMPRESS_LIMIT as u64 {
            let comp_size = comp_size_u64 as usize;
            let expected_decomp = expected_decomp_u64 as usize;

            if compressed_buf.len() < comp_size {
                compressed_buf
                    .try_reserve(comp_size - compressed_buf.len())
                    .map_err(|e| {
                        format!("Failed to allocate compressed buffer for NCZBLOCK {idx}: {e}")
                    })?;
            }
            compressed_buf.resize(comp_size, 0);
            reader
                .read_exact(&mut compressed_buf)
                .map_err(|e| format!("Truncated NCZBLOCK {idx}: {e}"))?;

            if comp_size < expected_decomp {
                if decompressed_buf.len() < expected_decomp {
                    decompressed_buf
                        .try_reserve(expected_decomp - decompressed_buf.len())
                        .map_err(|e| {
                            format!("Failed to allocate buffer for NCZBLOCK {idx}: {e}")
                        })?;
                    decompressed_buf.resize(expected_decomp, 0);
                }
                let actual_len = decompressor
                    .decompress_to_buffer(&compressed_buf, &mut decompressed_buf[..expected_decomp])
                    .map_err(|e| {
                        format!("Failed decompressing NCZBLOCK {idx} (size mismatch or corrupt stream): {e}")
                    })?;
                if actual_len != expected_decomp {
                    return Err(format!(
                        "NCZBLOCK {idx} size mismatch: expected {expected_decomp}, got {actual_len}"
                    ));
                }
                enc_writer.write_decompressed(&mut decompressed_buf[..actual_len])?;
            } else {
                // Uncompressed fallback block stored raw as plaintext.
                enc_writer.write_decompressed(&mut compressed_buf)?;
            }
        } else {
            // Stream oversized blocks (up to 4 GiB for exponent 32) without eager allocation.
            if stream_buf.is_empty() {
                stream_buf.resize(CHUNK_SIZE, 0);
            }
            if comp_size_u64 < expected_decomp_u64 {
                let comp_reader = reader.by_ref().take(comp_size_u64);
                let mut decoder =
                    zstd::stream::read::Decoder::with_buffer(comp_reader).map_err(|e| {
                        format!("Failed to initialize zstd decoder for NCZBLOCK {idx}: {e}")
                    })?;
                let mut actual_len = 0u64;
                {
                    let mut limited = (&mut decoder).take(expected_decomp_u64.saturating_add(1));
                    loop {
                        if cancelled.load(Ordering::SeqCst) {
                            return Err(
                                "Cancelled. Partial output and working files were retained."
                                    .to_string(),
                            );
                        }
                        let n = limited.read(&mut stream_buf).map_err(|e| {
                            format!("Failed decompressing NCZBLOCK {idx} (size mismatch or corrupt stream): {e}")
                        })?;
                        if n == 0 {
                            break;
                        }
                        actual_len = actual_len.saturating_add(n as u64);
                        if actual_len > expected_decomp_u64 {
                            return Err(format!(
                                "NCZBLOCK {idx} size mismatch: decompressed data exceeds expected {expected_decomp_u64} bytes"
                            ));
                        }
                        enc_writer.write_decompressed(&mut stream_buf[..n])?;
                    }
                }
                if actual_len != expected_decomp_u64 {
                    return Err(format!(
                        "NCZBLOCK {idx} size mismatch: expected {expected_decomp_u64}, got {actual_len}"
                    ));
                }
                let mut comp_reader = decoder.finish();
                if comp_reader.limit() > 0 {
                    io::copy(&mut comp_reader, &mut io::sink())
                        .map_err(|e| format!("Truncated NCZBLOCK {idx}: {e}"))?;
                }
            } else {
                let mut raw_reader = reader.by_ref().take(expected_decomp_u64);
                let mut actual_len = 0u64;
                loop {
                    if cancelled.load(Ordering::SeqCst) {
                        return Err(
                            "Cancelled. Partial output and working files were retained."
                                .to_string(),
                        );
                    }
                    let n = raw_reader
                        .read(&mut stream_buf)
                        .map_err(|e| format!("Truncated NCZBLOCK {idx}: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    actual_len = actual_len.saturating_add(n as u64);
                    enc_writer.write_decompressed(&mut stream_buf[..n])?;
                }
                if actual_len != expected_decomp_u64 {
                    return Err(format!("Truncated NCZBLOCK {idx}: unexpected EOF"));
                }
            }
        }

        remaining -= expected_decomp_u64;
        on_progress(enc_writer.pos, total_size.max(enc_writer.pos));
    }

    if remaining != 0 {
        return Err(format!(
            "Truncated NCZBLOCK stream: {remaining} decompressed bytes remaining after block list"
        ));
    }

    enc_writer.flush()?;
    on_progress(enc_writer.pos, enc_writer.pos);
    Ok(enc_writer.pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_section_bytes(sections: &[NczSection]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(NCZ_SECTN_MAGIC);
        out.extend_from_slice(&(sections.len() as u64).to_le_bytes());
        for s in sections {
            out.extend_from_slice(&s.offset.to_le_bytes());
            out.extend_from_slice(&s.size.to_le_bytes());
            out.extend_from_slice(&s.crypto_type.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&s.crypto_key);
            out.extend_from_slice(&s.crypto_counter);
        }
        out
    }

    #[test]
    fn test_decompress_solid_ncz_with_ctr_and_plaintext() {
        let tmp = tempfile::tempdir().unwrap();
        let ncz_path = tmp.path().join("test.ncz");
        let nca_path = tmp.path().join("test.nca");

        let header = vec![0xABu8; NCA_HEADER_SIZE];
        let sec0_plain = vec![0x11u8; 0x2000];
        let sec1_plain = vec![0x22u8; 0x1500];

        let key = [0x42u8; 16];
        let mut counter = [0u8; 16];
        counter[..8].copy_from_slice(&[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x06]);

        let sections = vec![
            NczSection {
                offset: NCA_HEADER_SIZE as u64,
                size: sec0_plain.len() as u64,
                crypto_type: 1, // plaintext
                crypto_key: [0u8; 16],
                crypto_counter: [0u8; 16],
            },
            NczSection {
                offset: (NCA_HEADER_SIZE + sec0_plain.len()) as u64,
                size: sec1_plain.len() as u64,
                crypto_type: 3, // AES-128-CTR
                crypto_key: key,
                crypto_counter: counter,
            },
        ];

        let mut plain_body = Vec::new();
        plain_body.extend_from_slice(&sec0_plain);
        plain_body.extend_from_slice(&sec1_plain);
        let compressed = zstd::bulk::compress(&plain_body, 1).unwrap();

        let mut ncz_bytes = Vec::new();
        ncz_bytes.extend_from_slice(&header);
        ncz_bytes.extend_from_slice(&build_section_bytes(&sections));
        ncz_bytes.extend_from_slice(&compressed);
        fs::write(&ncz_path, &ncz_bytes).unwrap();

        let cancelled = Arc::new(AtomicBool::new(false));
        let out_size = decompress_ncz(&ncz_path, &nca_path, &cancelled, |_, _| {}).unwrap();
        assert_eq!(out_size as usize, NCA_HEADER_SIZE + plain_body.len());

        let result = fs::read(&nca_path).unwrap();
        assert_eq!(&result[..NCA_HEADER_SIZE], &header[..]);
        assert_eq!(
            &result[NCA_HEADER_SIZE..NCA_HEADER_SIZE + sec0_plain.len()],
            &sec0_plain[..]
        );

        // Decrypt sec1 back and verify it matches sec1_plain
        let sec1_start = NCA_HEADER_SIZE + sec0_plain.len();
        let mut decrypted = result[sec1_start..].to_vec();
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&counter[..8]);
        let mut cipher = Aes128Ctr::new((&key).into(), (&iv).into());
        cipher.seek(sec1_start as u64);
        cipher.apply_keystream(&mut decrypted);
        assert_eq!(decrypted, sec1_plain);
    }

    #[test]
    fn test_decompress_block_ncz_including_uncompressed_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let ncz_path = tmp.path().join("block.ncz");
        let nca_path = tmp.path().join("block.nca");

        let header = vec![0xCDu8; NCA_HEADER_SIZE];
        let exp: u8 = 14; // 16 KiB blocks
        let block_size = 1usize << exp;

        // Block 0: compressible (all zeros)
        let block0 = vec![0x00u8; block_size];
        let block0_comp = zstd::bulk::compress(&block0, 1).unwrap();
        assert!(block0_comp.len() < block_size);

        // Block 1: stored uncompressed (comp_size == expected_decomp)
        let block1: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();

        let total_body = (block0.len() + block1.len()) as u64;
        let sections = vec![NczSection {
            offset: NCA_HEADER_SIZE as u64,
            size: total_body,
            crypto_type: 1,
            crypto_key: [0u8; 16],
            crypto_counter: [0u8; 16],
        }];

        let mut ncz_bytes = Vec::new();
        ncz_bytes.extend_from_slice(&header);
        ncz_bytes.extend_from_slice(&build_section_bytes(&sections));
        ncz_bytes.extend_from_slice(NCZ_BLOCK_MAGIC);
        ncz_bytes.extend_from_slice(&[2u8, 1u8, 0u8, exp]);
        ncz_bytes.extend_from_slice(&2u32.to_le_bytes());
        ncz_bytes.extend_from_slice(&total_body.to_le_bytes());
        ncz_bytes.extend_from_slice(&(block0_comp.len() as u32).to_le_bytes());
        ncz_bytes.extend_from_slice(&(block1.len() as u32).to_le_bytes());
        ncz_bytes.extend_from_slice(&block0_comp);
        ncz_bytes.extend_from_slice(&block1);
        fs::write(&ncz_path, &ncz_bytes).unwrap();

        let cancelled = Arc::new(AtomicBool::new(false));
        let out_size = decompress_ncz(&ncz_path, &nca_path, &cancelled, |_, _| {}).unwrap();
        assert_eq!(out_size, NCA_HEADER_SIZE as u64 + total_body);

        let result = fs::read(&nca_path).unwrap();
        assert_eq!(
            &result[NCA_HEADER_SIZE..NCA_HEADER_SIZE + block_size],
            &block0[..]
        );
        assert_eq!(&result[NCA_HEADER_SIZE + block_size..], &block1[..]);
    }

    #[test]
    fn test_block_header_validation_and_bounds() {
        // 1. Huge num_blocks (u32::MAX) with small decompressed_size -> rejected without OOM.
        let mut raw = Vec::new();
        raw.extend_from_slice(&[2u8, 1u8, 0u8, 14u8]);
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.extend_from_slice(&16384u64.to_le_bytes());
        let err =
            parse_block_header(&mut io::Cursor::new(&raw), Some(raw.len() as u64)).unwrap_err();
        assert!(
            err.contains("Inconsistent NCZBLOCK block count"),
            "got: {err}"
        );

        // 2. Huge consistent num_blocks on truncated input -> rejected by remaining_input_bytes without OOM.
        let mut huge_consistent = Vec::new();
        huge_consistent.extend_from_slice(&[2u8, 1u8, 0u8, 14u8]);
        huge_consistent.extend_from_slice(&100_000u32.to_le_bytes());
        huge_consistent.extend_from_slice(&(100_000u64 * (1u64 << 14)).to_le_bytes());
        let err = parse_block_header(
            &mut io::Cursor::new(&huge_consistent),
            Some(huge_consistent.len() as u64),
        )
        .unwrap_err();
        assert!(err.contains("Truncated NCZBLOCK size table"), "got: {err}");

        // 3. Zero-size stream with 0 blocks -> valid.
        let mut zero_ok = Vec::new();
        zero_ok.extend_from_slice(&[2u8, 1u8, 0u8, 14u8]);
        zero_ok.extend_from_slice(&0u32.to_le_bytes());
        zero_ok.extend_from_slice(&0u64.to_le_bytes());
        let hdr =
            parse_block_header(&mut io::Cursor::new(&zero_ok), Some(zero_ok.len() as u64)).unwrap();
        assert_eq!(hdr.decompressed_size, 0);
        assert!(hdr.compressed_block_sizes.is_empty());

        // 4. Zero-size stream with non-zero block count -> rejected.
        let mut zero_bad = Vec::new();
        zero_bad.extend_from_slice(&[2u8, 1u8, 0u8, 14u8]);
        zero_bad.extend_from_slice(&1u32.to_le_bytes());
        zero_bad.extend_from_slice(&0u64.to_le_bytes());
        let err = parse_block_header(&mut io::Cursor::new(&zero_bad), Some(zero_bad.len() as u64))
            .unwrap_err();
        assert!(
            err.contains("Inconsistent NCZBLOCK block count"),
            "got: {err}"
        );

        // 5. Exponent 32 boundary case (1 block for 4 GiB, 2 blocks for 4 GiB + 1).
        let mut exp32 = Vec::new();
        exp32.extend_from_slice(&[2u8, 1u8, 0u8, 32u8]);
        exp32.extend_from_slice(&1u32.to_le_bytes());
        exp32.extend_from_slice(&(1u64 << 32).to_le_bytes());
        exp32.extend_from_slice(&128u32.to_le_bytes());
        let hdr32 =
            parse_block_header(&mut io::Cursor::new(&exp32), Some(exp32.len() as u64)).unwrap();
        assert_eq!(hdr32.compressed_block_sizes, vec![128]);
    }

    #[test]
    fn test_decompress_ncz_cleans_up_on_corrupt_block_header_and_truncated_body() {
        let tmp = tempfile::tempdir().unwrap();
        let header = vec![0xEEu8; NCA_HEADER_SIZE];
        let sections = vec![NczSection {
            offset: NCA_HEADER_SIZE as u64,
            size: 16384,
            crypto_type: 1,
            crypto_key: [0u8; 16],
            crypto_counter: [0u8; 16],
        }];
        let cancelled = Arc::new(AtomicBool::new(false));

        // Case 1: Truncated NCZBLOCK header.
        let ncz_bad_hdr = tmp.path().join("bad_hdr.ncz");
        let nca_bad_hdr = tmp.path().join("bad_hdr.nca");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&build_section_bytes(&sections));
        bytes.extend_from_slice(NCZ_BLOCK_MAGIC);
        bytes.extend_from_slice(&[2u8, 1u8]); // truncated metadata
        fs::write(&ncz_bad_hdr, &bytes).unwrap();
        assert!(decompress_ncz(&ncz_bad_hdr, &nca_bad_hdr, &cancelled, |_, _| {}).is_err());
        assert!(!nca_bad_hdr.exists(), "partial output must not remain");

        // Case 2: Valid NCZBLOCK header, truncated block payload after output file is created.
        let ncz_trunc = tmp.path().join("trunc_body.ncz");
        let nca_trunc = tmp.path().join("trunc_body.nca");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&build_section_bytes(&sections));
        bytes.extend_from_slice(NCZ_BLOCK_MAGIC);
        bytes.extend_from_slice(&[2u8, 1u8, 0u8, 14u8]);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&16384u64.to_le_bytes());
        bytes.extend_from_slice(&200u32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 10]); // truncated block body
        fs::write(&ncz_trunc, &bytes).unwrap();
        assert!(decompress_ncz(&ncz_trunc, &nca_trunc, &cancelled, |_, _| {}).is_err());
        assert!(
            !nca_trunc.exists(),
            "partial output must be removed on error"
        );

        // Case 3: Zstd block decompressing larger than declared block size -> rejected & cleaned up.
        let ncz_bomb = tmp.path().join("oversized_block.ncz");
        let nca_bomb = tmp.path().join("oversized_block.nca");
        let big_comp = zstd::bulk::compress(&vec![0u8; 64 * 1024], 1).unwrap();
        assert!(big_comp.len() < 16384);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&build_section_bytes(&sections));
        bytes.extend_from_slice(NCZ_BLOCK_MAGIC);
        bytes.extend_from_slice(&[2u8, 1u8, 0u8, 14u8]);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&16384u64.to_le_bytes());
        bytes.extend_from_slice(&(big_comp.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&big_comp);
        fs::write(&ncz_bomb, &bytes).unwrap();
        let err = decompress_ncz(&ncz_bomb, &nca_bomb, &cancelled, |_, _| {}).unwrap_err();
        assert!(err.contains("size mismatch"), "got: {err}");
        assert!(
            !nca_bomb.exists(),
            "partial output must be removed on oversized block"
        );
    }

    #[test]
    fn test_decompress_huge_exponent_malformed_block_fails_without_oom() {
        let tmp = tempfile::tempdir().unwrap();
        let header = vec![0xFFu8; NCA_HEADER_SIZE];
        let four_gib = 1u64 << 32;
        let sections = vec![NczSection {
            offset: NCA_HEADER_SIZE as u64,
            size: four_gib,
            crypto_type: 1,
            crypto_key: [0u8; 16],
            crypto_counter: [0u8; 16],
        }];
        let cancelled = Arc::new(AtomicBool::new(false));

        // Corrupt tiny payload with block_size_exponent = 32 (4 GiB block).
        let ncz_corrupt = tmp.path().join("exp32_corrupt.ncz");
        let nca_corrupt = tmp.path().join("exp32_corrupt.nca");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&build_section_bytes(&sections));
        bytes.extend_from_slice(NCZ_BLOCK_MAGIC);
        bytes.extend_from_slice(&[2u8, 1u8, 0u8, 32u8]);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&four_gib.to_le_bytes());
        bytes.extend_from_slice(&16u32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 16]);
        fs::write(&ncz_corrupt, &bytes).unwrap();
        assert!(decompress_ncz(&ncz_corrupt, &nca_corrupt, &cancelled, |_, _| {}).is_err());
        assert!(!nca_corrupt.exists());

        // Valid small zstd frame shorter than declared 4 GiB block.
        let ncz_short = tmp.path().join("exp32_short.ncz");
        let nca_short = tmp.path().join("exp32_short.nca");
        let small_comp = zstd::bulk::compress(&vec![0u8; 16 * 1024], 1).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&build_section_bytes(&sections));
        bytes.extend_from_slice(NCZ_BLOCK_MAGIC);
        bytes.extend_from_slice(&[2u8, 1u8, 0u8, 32u8]);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&four_gib.to_le_bytes());
        bytes.extend_from_slice(&(small_comp.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&small_comp);
        fs::write(&ncz_short, &bytes).unwrap();
        let err = decompress_ncz(&ncz_short, &nca_short, &cancelled, |_, _| {}).unwrap_err();
        assert!(err.contains("size mismatch"), "got: {err}");
        assert!(!nca_short.exists());

        // Declared compressed block size of u32::MAX on a tiny file.
        let ncz_huge_comp = tmp.path().join("exp32_huge_comp.ncz");
        let nca_huge_comp = tmp.path().join("exp32_huge_comp.nca");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&build_section_bytes(&sections));
        bytes.extend_from_slice(NCZ_BLOCK_MAGIC);
        bytes.extend_from_slice(&[2u8, 1u8, 0u8, 32u8]);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&four_gib.to_le_bytes());
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 16]);
        fs::write(&ncz_huge_comp, &bytes).unwrap();
        assert!(decompress_ncz(&ncz_huge_comp, &nca_huge_comp, &cancelled, |_, _| {}).is_err());
        assert!(!nca_huge_comp.exists());
    }

    #[test]
    fn test_peek_ncz_decompressed_size() {
        let header = vec![0xAAu8; NCA_HEADER_SIZE];

        // Solid NCZ with two sections.
        let solid_sections = vec![
            NczSection {
                offset: NCA_HEADER_SIZE as u64,
                size: 0x2000,
                crypto_type: 1,
                crypto_key: [0u8; 16],
                crypto_counter: [0u8; 16],
            },
            NczSection {
                offset: NCA_HEADER_SIZE as u64 + 0x2000,
                size: 0x1500,
                crypto_type: 3,
                crypto_key: [0u8; 16],
                crypto_counter: [0u8; 16],
            },
        ];
        let mut solid = Vec::new();
        solid.extend_from_slice(&header);
        solid.extend_from_slice(&build_section_bytes(&solid_sections));
        solid.extend_from_slice(&zstd::bulk::compress(b"hello", 1).unwrap());
        let expected_solid = NCA_HEADER_SIZE as u64 + 0x3500;
        assert_eq!(
            peek_ncz_decompressed_size(io::Cursor::new(&solid), Some(solid.len() as u64)).unwrap(),
            expected_solid
        );

        // Solid NCZ with no sections falls back to NCA_HEADER_SIZE.
        let mut empty_solid = Vec::new();
        empty_solid.extend_from_slice(&header);
        empty_solid.extend_from_slice(&build_section_bytes(&[]));
        assert_eq!(
            peek_ncz_decompressed_size(
                io::Cursor::new(&empty_solid),
                Some(empty_solid.len() as u64)
            )
            .unwrap(),
            NCA_HEADER_SIZE as u64
        );

        // NCZBLOCK uses NCA_HEADER_SIZE + decompressed_size.
        let block_body_size = 0x5000u64;
        let block_sections = vec![NczSection {
            offset: NCA_HEADER_SIZE as u64,
            size: block_body_size,
            crypto_type: 1,
            crypto_key: [0u8; 16],
            crypto_counter: [0u8; 16],
        }];
        let mut block = Vec::new();
        block.extend_from_slice(&header);
        block.extend_from_slice(&build_section_bytes(&block_sections));
        block.extend_from_slice(NCZ_BLOCK_MAGIC);
        block.extend_from_slice(&[2u8, 1u8, 0u8, 14u8]);
        block.extend_from_slice(&2u32.to_le_bytes());
        block.extend_from_slice(&block_body_size.to_le_bytes());
        block.extend_from_slice(&10u32.to_le_bytes());
        block.extend_from_slice(&20u32.to_le_bytes());
        assert_eq!(
            peek_ncz_decompressed_size(io::Cursor::new(&block), Some(block.len() as u64)).unwrap(),
            NCA_HEADER_SIZE as u64 + block_body_size
        );

        // Invalid magic fails cleanly.
        let mut bad = Vec::new();
        bad.extend_from_slice(&header);
        bad.extend_from_slice(b"BADMAGIC");
        assert!(peek_ncz_decompressed_size(io::Cursor::new(&bad), Some(bad.len() as u64)).is_err());

        // Truncated NCZBLOCK header fails cleanly.
        let mut bad_block = Vec::new();
        bad_block.extend_from_slice(&header);
        bad_block.extend_from_slice(&build_section_bytes(&block_sections));
        bad_block.extend_from_slice(NCZ_BLOCK_MAGIC);
        bad_block.extend_from_slice(&[2u8, 1u8]);
        assert!(
            peek_ncz_decompressed_size(io::Cursor::new(&bad_block), Some(bad_block.len() as u64))
                .is_err()
        );
    }
}
