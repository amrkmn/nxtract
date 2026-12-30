use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};

use crate::switch::io::{Bin, BoolErr, StrErr, read_u32_le, read_u64_le};

type Aes128Ctr = ctr::Ctr128BE<Aes128>;

pub const NCA_HEADER_SIZE: usize = 0x4000;
const CHUNK_SIZE: usize = 256 * 1024;
const BULK_BLOCK_LIMIT: u64 = 64 * 1024 * 1024;
const CANCEL_MSG: &str = "Cancelled. Partial output and working files were retained.";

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

fn parse_sections<R: Read>(reader: &mut R) -> Result<Vec<NczSection>, String> {
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic).ctx("read NCZSECTN")?;
    (&magic == b"NCZSECTN").or_err("Invalid NCZ header: expected NCZSECTN")?;
    let count = read_u64_le(reader).ctx("NCZ section count")?;
    (count <= 1_000_000).or_err("Unreasonable NCZ section count")?;
    let mut sections = Vec::with_capacity((count as usize).min(1024));
    let mut raw = [0u8; 64];
    for _ in 0..count {
        reader.read_exact(&mut raw).ctx("NCZ section")?;
        let mut cursor = Bin::new(&raw);
        let [offset, size, crypto_type, _] = cursor.u64s()?;
        offset.checked_add(size).ctx("NCZ section overflow")?;
        sections.push(NczSection {
            offset,
            size,
            crypto_type,
            crypto_key: cursor.arr()?,
            crypto_counter: cursor.arr()?,
        });
    }
    Ok(sections)
}

fn parse_block_header<R: Read>(
    reader: &mut R,
    remaining_input: Option<u64>,
) -> Result<NczBlockHeader, String> {
    let mut meta = [0u8; 4];
    reader.read_exact(&mut meta).ctx("NCZBLOCK meta")?;
    let (version, block_type, exponent) = (meta[0], meta[1], meta[3]);
    (14..=32)
        .contains(&exponent)
        .or_err("Unsupported NCZBLOCK exponent")?;
    let block_count = read_u32_le(reader).ctx("NCZBLOCK count")?;
    let decompressed_size = read_u64_le(reader).ctx("NCZBLOCK decompressed size")?;
    let block_size = 1u64
        .checked_shl(exponent as u32)
        .ctx("NCZBLOCK size overflow")?;
    let expected_blocks = if decompressed_size == 0 {
        0
    } else {
        decompressed_size.div_ceil(block_size)
    };
    (u64::from(block_count) == expected_blocks).or_err("Inconsistent NCZBLOCK block count")?;
    let table_bytes = u64::from(block_count)
        .checked_mul(4)
        .ctx("NCZBLOCK table overflow")?;
    if let Some(remaining) = remaining_input {
        (table_bytes <= remaining.saturating_sub(16)).or_err("Truncated NCZBLOCK size table")?;
    }
    let count = usize::try_from(block_count).ctx("NCZBLOCK OOM")?;
    let mut sizes = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        sizes.push(read_u32_le(reader).ctx("NCZBLOCK table")?);
    }
    Ok(NczBlockHeader {
        version,
        block_type,
        block_size_exponent: exponent,
        decompressed_size,
        compressed_block_sizes: sizes,
    })
}

struct SectionEncryptWriter<W: Write> {
    writer: W,
    sections: Vec<NczSection>,
    section_idx: usize,
    pos: u64,
    cipher: Option<(usize, Aes128Ctr)>,
}

impl<W: Write> SectionEncryptWriter<W> {
    fn new(writer: W, sections: Vec<NczSection>) -> Self {
        Self {
            writer,
            sections,
            section_idx: 0,
            pos: NCA_HEADER_SIZE as u64,
            cipher: None,
        }
    }

    fn write_decompressed(&mut self, mut data: &mut [u8]) -> Result<(), String> {
        while !data.is_empty() {
            while self.section_idx < self.sections.len()
                && self.pos
                    >= self.sections[self.section_idx]
                        .offset
                        .saturating_add(self.sections[self.section_idx].size)
            {
                self.section_idx += 1;
            }
            let Some(section) = self.sections.get(self.section_idx) else {
                self.writer.write_all(data).ctx("write NCA")?;
                self.pos = self.pos.saturating_add(data.len() as u64);
                break;
            };
            if self.pos < section.offset {
                let gap = (section.offset - self.pos).min(data.len() as u64) as usize;
                self.writer.write_all(&data[..gap]).ctx("write gap")?;
                self.pos += gap as u64;
                data = &mut data[gap..];
                continue;
            }
            let take = (section.offset.saturating_add(section.size) - self.pos)
                .min(data.len() as u64) as usize;
            let slice = &mut data[..take];
            if matches!(section.crypto_type, 3 | 4) {
                if !matches!(self.cipher, Some((idx, _)) if idx == self.section_idx) {
                    let mut iv = [0u8; 16];
                    iv[..8].copy_from_slice(&section.crypto_counter[..8]);
                    iv[8..16].copy_from_slice(&(self.pos >> 4).to_be_bytes());
                    let mut cipher = Aes128Ctr::new((&section.crypto_key).into(), (&iv).into());
                    let sub_offset = (self.pos & 0xf) as usize;
                    if sub_offset != 0 {
                        cipher.seek(sub_offset);
                    }
                    self.cipher = Some((self.section_idx, cipher));
                }
                if let Some((_, ref mut cipher)) = self.cipher {
                    cipher.apply_keystream(slice);
                }
            }
            self.writer.write_all(slice).ctx("write section")?;
            self.pos += take as u64;
            data = &mut data[take..];
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), String> {
        self.writer.flush().ctx("flush NCA")
    }
}

pub fn decompress_ncz<F: FnMut(u64, u64)>(
    ncz_path: &Path,
    nca_path: &Path,
    cancelled: &Arc<AtomicBool>,
    on_progress: F,
) -> Result<u64, String> {
    let file = File::open(ncz_path).map_err(|err| format!("open {}: {err}", ncz_path.display()))?;
    let input_len = file.metadata().ok().map(|meta| meta.len());
    decompress_ncz_reader(file, input_len, nca_path, cancelled, on_progress)
}

struct ParsedNcz {
    header: Vec<u8>,
    sections: Vec<NczSection>,
    expected_total: u64,
    peek: [u8; 8],
    peek_len: usize,
    block_header: Option<NczBlockHeader>,
}

fn parse_ncz_header<R: Read>(reader: &mut R, input_len: Option<u64>) -> Result<ParsedNcz, String> {
    let mut header = vec![0u8; NCA_HEADER_SIZE];
    reader.read_exact(&mut header).ctx("read NCA header")?;
    let sections = parse_sections(reader)?;
    let sections_end = sections
        .iter()
        .map(|sec| sec.offset.saturating_add(sec.size))
        .max()
        .unwrap_or(NCA_HEADER_SIZE as u64);

    let (mut peek, mut peek_len) = ([0u8; 8], 0usize);
    while peek_len < 8 {
        match reader.read(&mut peek[peek_len..]) {
            Ok(0) => break,
            Ok(read_len) => peek_len += read_len,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(format!("read NCZ stream: {err}")),
        }
    }
    let (block_header, expected_total) = if peek_len == 8 && &peek == b"NCZBLOCK" {
        let consumed = NCA_HEADER_SIZE as u64 + 24 + (sections.len() as u64) * 64;
        let block_hdr =
            parse_block_header(reader, input_len.map(|len| len.saturating_sub(consumed)))?;
        let total = (NCA_HEADER_SIZE as u64)
            .checked_add(block_hdr.decompressed_size)
            .ctx("NCZ size overflow")?;
        (Some(block_hdr), total)
    } else {
        (None, sections_end)
    };
    Ok(ParsedNcz {
        header,
        sections,
        expected_total,
        peek,
        peek_len,
        block_header,
    })
}

pub fn peek_ncz_decompressed_size<R: Read>(
    reader: R,
    input_len: Option<u64>,
) -> Result<u64, String> {
    Ok(parse_ncz_header(&mut BufReader::new(reader), input_len)?.expected_total)
}

pub fn decompress_ncz_reader<R: Read, F: FnMut(u64, u64)>(
    reader: R,
    input_len: Option<u64>,
    nca_path: &Path,
    cancelled: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<u64, String> {
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, reader);
    let parsed = parse_ncz_header(&mut reader, input_len)?;
    let out_file =
        File::create(nca_path).map_err(|err| format!("create {}: {err}", nca_path.display()))?;
    let res = (|| -> Result<u64, String> {
        let mut writer = BufWriter::with_capacity(CHUNK_SIZE, out_file);
        writer.write_all(&parsed.header).ctx("write NCA header")?;
        if let Some(ref block_hdr) = parsed.block_header {
            decompress_blocks(
                &mut reader,
                writer,
                parsed.sections,
                block_hdr,
                parsed.expected_total,
                cancelled,
                &mut on_progress,
            )
        } else {
            let chained = io::Cursor::new(parsed.peek[..parsed.peek_len].to_vec()).chain(reader);
            decompress_solid(
                chained,
                writer,
                parsed.sections,
                parsed.expected_total,
                cancelled,
                &mut on_progress,
            )
        }
    })();
    if res.is_err() {
        let _ = fs::remove_file(nca_path);
    }
    res
}

fn stream_exact<W: Write>(
    src: &mut dyn Read,
    encrypt_writer: &mut SectionEncryptWriter<W>,
    buf: &mut [u8],
    limit: Option<u64>,
    cancelled: &AtomicBool,
) -> Result<u64, String> {
    let mut total = 0u64;
    loop {
        (!cancelled.load(Ordering::SeqCst)).or_err(CANCEL_MSG)?;
        let read_len = src.read(buf).ctx("NCZ stream read/decompress")?;
        if read_len == 0 {
            return Ok(total);
        }
        total = total.saturating_add(read_len as u64);
        if let Some(max_bytes) = limit {
            (total <= max_bytes).or_err("NCZBLOCK size mismatch")?;
        }
        encrypt_writer.write_decompressed(&mut buf[..read_len])?;
    }
}

fn decompress_solid<R: Read, W: Write>(
    reader: R,
    writer: W,
    sections: Vec<NczSection>,
    expected_total: u64,
    cancelled: &AtomicBool,
    on_progress: &mut impl FnMut(u64, u64),
) -> Result<u64, String> {
    let mut decoder = zstd::stream::read::Decoder::new(reader).ctx("zstd init")?;
    let mut encrypt_writer = SectionEncryptWriter::new(writer, sections);
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        (!cancelled.load(Ordering::SeqCst)).or_err(CANCEL_MSG)?;
        let read_len = decoder.read(&mut buf).ctx("NCZ zstd")?;
        if read_len == 0 {
            break;
        }
        encrypt_writer.write_decompressed(&mut buf[..read_len])?;
        on_progress(encrypt_writer.pos, expected_total.max(encrypt_writer.pos));
    }
    encrypt_writer.flush()?;
    on_progress(encrypt_writer.pos, encrypt_writer.pos);
    Ok(encrypt_writer.pos)
}

fn decompress_blocks<R: BufRead, W: Write>(
    reader: &mut R,
    writer: W,
    sections: Vec<NczSection>,
    header: &NczBlockHeader,
    total_size: u64,
    cancelled: &AtomicBool,
    on_progress: &mut impl FnMut(u64, u64),
) -> Result<u64, String> {
    let block_size = 1u64
        .checked_shl(header.block_size_exponent as u32)
        .ctx("NCZBLOCK size overflow")?;
    let mut encrypt_writer = SectionEncryptWriter::new(writer, sections);
    let mut remaining = header.decompressed_size;
    let (mut comp_buf, mut decomp_buf, mut stream_buf) = (vec![], vec![], vec![]);
    let mut bulk_decoder = zstd::bulk::Decompressor::new().ctx("zstd init")?;

    for &comp_size_u32 in &header.compressed_block_sizes {
        (!cancelled.load(Ordering::SeqCst)).or_err(CANCEL_MSG)?;
        let (comp_size, expected_size) = (u64::from(comp_size_u32), remaining.min(block_size));
        if expected_size == 0 {
            break;
        }
        (comp_size <= expected_size).or_err("Invalid NCZBLOCK compressed > decompressed")?;
        if expected_size <= BULK_BLOCK_LIMIT {
            let (comp_len, expected_len) = (comp_size as usize, expected_size as usize);
            comp_buf.resize(comp_len, 0);
            reader.read_exact(&mut comp_buf).ctx("Truncated NCZBLOCK")?;
            if comp_len < expected_len {
                if decomp_buf.len() < expected_len {
                    decomp_buf.resize(expected_len, 0);
                }
                let decoded = bulk_decoder
                    .decompress_to_buffer(&comp_buf, &mut decomp_buf[..expected_len])
                    .ctx("NCZBLOCK size mismatch/corrupt")?;
                (decoded == expected_len).or_err("NCZBLOCK size mismatch")?;
                encrypt_writer.write_decompressed(&mut decomp_buf[..decoded])?;
            } else {
                encrypt_writer.write_decompressed(&mut comp_buf)?;
            }
        } else {
            if stream_buf.is_empty() {
                stream_buf.resize(CHUNK_SIZE, 0);
            }
            if comp_size < expected_size {
                let mut decoder =
                    zstd::stream::read::Decoder::with_buffer(reader.by_ref().take(comp_size))
                        .ctx("zstd")?;
                let written = stream_exact(
                    &mut (&mut decoder).take(expected_size.saturating_add(1)),
                    &mut encrypt_writer,
                    &mut stream_buf,
                    Some(expected_size),
                    cancelled,
                )?;
                (written == expected_size).or_err("NCZBLOCK size mismatch")?;
                let mut inner = decoder.finish();
                if inner.limit() > 0 {
                    io::copy(&mut inner, &mut io::sink()).ctx("NCZBLOCK EOF")?;
                }
            } else {
                let written = stream_exact(
                    &mut reader.by_ref().take(expected_size),
                    &mut encrypt_writer,
                    &mut stream_buf,
                    None,
                    cancelled,
                )?;
                (written == expected_size).or_err("Truncated NCZBLOCK")?;
            }
        }
        remaining -= expected_size;
        on_progress(encrypt_writer.pos, total_size.max(encrypt_writer.pos));
    }
    (remaining == 0).or_err("Truncated NCZBLOCK stream")?;
    encrypt_writer.flush()?;
    on_progress(encrypt_writer.pos, encrypt_writer.pos);
    Ok(encrypt_writer.pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_section(
        offset: u64,
        size: u64,
        crypto_type: u64,
        crypto_key: [u8; 16],
        crypto_counter: [u8; 16],
    ) -> NczSection {
        NczSection {
            offset,
            size,
            crypto_type,
            crypto_key,
            crypto_counter,
        }
    }

    fn build_sections(sections: &[NczSection]) -> Vec<u8> {
        let mut out = b"NCZSECTN".to_vec();
        out.extend_from_slice(&(sections.len() as u64).to_le_bytes());
        for sec in sections {
            for chunk in [
                &sec.offset.to_le_bytes()[..],
                &sec.size.to_le_bytes(),
                &sec.crypto_type.to_le_bytes(),
                &[0; 8],
                &sec.crypto_key,
                &sec.crypto_counter,
            ] {
                out.extend_from_slice(chunk);
            }
        }
        out
    }

    fn build_block_ncz(
        header: &[u8],
        sections: &[NczSection],
        exponent: u8,
        decompressed: u64,
        sizes: &[u32],
        body: &[u8],
    ) -> Vec<u8> {
        let mut out = [
            header,
            &build_sections(sections),
            b"NCZBLOCK",
            &[2, 1, 0, exponent],
            &(sizes.len() as u32).to_le_bytes(),
            &decompressed.to_le_bytes(),
        ]
        .concat();
        for &size in sizes {
            out.extend_from_slice(&size.to_le_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn test_solid_and_block_decompression() {
        let tmp = tempfile::tempdir().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let header = vec![0xABu8; NCA_HEADER_SIZE];
        let (sec0_data, sec1_data) = (vec![0x11u8; 0x2000], vec![0x22u8; 0x1500]);
        let (key, mut counter) = ([0x42u8; 16], [0u8; 16]);
        counter[..8].copy_from_slice(&[0, 0, 0, 2, 0, 0, 0, 6]);
        let sections = [
            make_section(NCA_HEADER_SIZE as u64, 0x2000, 1, [0; 16], [0; 16]),
            make_section(NCA_HEADER_SIZE as u64 + 0x2000, 0x1500, 3, key, counter),
        ];
        let plain = [sec0_data.as_slice(), &sec1_data].concat();
        let (solid_path, solid_out) = (tmp.path().join("s.ncz"), tmp.path().join("s.nca"));
        fs::write(
            &solid_path,
            [
                header.as_slice(),
                &build_sections(&sections),
                &zstd::bulk::compress(&plain, 1).unwrap(),
            ]
            .concat(),
        )
        .unwrap();
        assert_eq!(
            decompress_ncz(&solid_path, &solid_out, &cancelled, |_, _| {}).unwrap() as usize,
            NCA_HEADER_SIZE + plain.len()
        );
        let output = fs::read(&solid_out).unwrap();
        assert_eq!(&output[..NCA_HEADER_SIZE], header.as_slice());
        assert_eq!(
            &output[NCA_HEADER_SIZE..NCA_HEADER_SIZE + 0x2000],
            sec0_data.as_slice()
        );

        let (mut decrypted, mut iv) = (output[NCA_HEADER_SIZE + 0x2000..].to_vec(), [0u8; 16]);
        iv[..8].copy_from_slice(&counter[..8]);
        let mut cipher = Aes128Ctr::new((&key).into(), (&iv).into());
        cipher.seek((NCA_HEADER_SIZE + 0x2000) as u64);
        cipher.apply_keystream(&mut decrypted);
        assert_eq!(decrypted, sec1_data);

        let block0 = vec![0u8; 16384];
        let block1: Vec<u8> = (0..5000).map(|idx| (idx % 251) as u8).collect();
        let block0_comp = zstd::bulk::compress(&block0, 1).unwrap();
        let total = (block0.len() + block1.len()) as u64;
        let block_ncz = build_block_ncz(
            &header,
            &[make_section(
                NCA_HEADER_SIZE as u64,
                total,
                1,
                [0; 16],
                [0; 16],
            )],
            14,
            total,
            &[block0_comp.len() as u32, block1.len() as u32],
            &[block0_comp.as_slice(), &block1].concat(),
        );
        let (block_path, block_out) = (tmp.path().join("b.ncz"), tmp.path().join("b.nca"));
        fs::write(&block_path, &block_ncz).unwrap();
        assert_eq!(
            decompress_ncz(&block_path, &block_out, &cancelled, |_, _| {}).unwrap(),
            NCA_HEADER_SIZE as u64 + total
        );
        let block_result = fs::read(&block_out).unwrap();
        assert_eq!(
            &block_result[NCA_HEADER_SIZE..NCA_HEADER_SIZE + 16384],
            block0.as_slice()
        );
        assert_eq!(&block_result[NCA_HEADER_SIZE + 16384..], block1.as_slice());
    }

    #[test]
    fn test_validation_cleanup_and_peek() {
        let parse_hdr = |exponent: u8, count: u32, decomp: u64, extra: &[u32]| {
            let mut raw = [
                &[2, 1, 0, exponent][..],
                &count.to_le_bytes(),
                &decomp.to_le_bytes(),
            ]
            .concat();
            for &size in extra {
                raw.extend_from_slice(&size.to_le_bytes());
            }
            parse_block_header(&mut io::Cursor::new(&raw), Some(raw.len() as u64))
        };
        assert!(
            parse_hdr(14, u32::MAX, 16384, &[])
                .unwrap_err()
                .contains("Inconsistent")
        );
        assert!(
            parse_hdr(14, 100_000, 100_000 * 16384, &[])
                .unwrap_err()
                .contains("Truncated")
        );
        assert_eq!(parse_hdr(14, 0, 0, &[]).unwrap().decompressed_size, 0);
        assert!(parse_hdr(14, 1, 0, &[]).is_err());
        assert_eq!(
            parse_hdr(32, 1, 1u64 << 32, &[128])
                .unwrap()
                .compressed_block_sizes,
            vec![128]
        );

        let tmp = tempfile::tempdir().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let header = vec![0xEEu8; NCA_HEADER_SIZE];
        let secs_16k = [make_section(
            NCA_HEADER_SIZE as u64,
            16384,
            1,
            [0; 16],
            [0; 16],
        )];
        let four_gib = 1u64 << 32;
        let secs_4g = [make_section(
            NCA_HEADER_SIZE as u64,
            four_gib,
            1,
            [0; 16],
            [0; 16],
        )];
        let big_comp = zstd::bulk::compress(&vec![0u8; 65536], 1).unwrap();
        let small_comp = zstd::bulk::compress(&vec![0u8; 16384], 1).unwrap();
        for (idx, case) in [
            [
                header.as_slice(),
                &build_sections(&secs_16k),
                b"NCZBLOCK",
                &[2, 1],
            ]
            .concat(),
            build_block_ncz(&header, &secs_16k, 14, 16384, &[200], &[0; 10]),
            build_block_ncz(
                &header,
                &secs_16k,
                14,
                16384,
                &[big_comp.len() as u32],
                &big_comp,
            ),
            build_block_ncz(&header, &secs_4g, 32, four_gib, &[16], &[0; 16]),
            build_block_ncz(
                &header,
                &secs_4g,
                32,
                four_gib,
                &[small_comp.len() as u32],
                &small_comp,
            ),
            build_block_ncz(&header, &secs_4g, 32, four_gib, &[u32::MAX], &[0; 16]),
        ]
        .iter()
        .enumerate()
        {
            let (in_path, out_path) = (
                tmp.path().join(format!("c{idx}.ncz")),
                tmp.path().join(format!("c{idx}.nca")),
            );
            fs::write(&in_path, case).unwrap();
            assert!(
                decompress_ncz(&in_path, &out_path, &cancelled, |_, _| {}).is_err()
                    && !out_path.exists()
            );
        }

        let two_secs = [
            make_section(NCA_HEADER_SIZE as u64, 0x2000, 1, [0; 16], [0; 16]),
            make_section(NCA_HEADER_SIZE as u64 + 0x2000, 0x1500, 3, [0; 16], [0; 16]),
        ];
        let solid = [
            header.as_slice(),
            &build_sections(&two_secs),
            &zstd::bulk::compress(b"hi", 1).unwrap(),
        ]
        .concat();
        assert_eq!(
            peek_ncz_decompressed_size(io::Cursor::new(&solid), Some(solid.len() as u64)).unwrap(),
            NCA_HEADER_SIZE as u64 + 0x3500
        );
        let empty = [header.as_slice(), &build_sections(&[])].concat();
        assert_eq!(
            peek_ncz_decompressed_size(io::Cursor::new(&empty), Some(empty.len() as u64)).unwrap(),
            NCA_HEADER_SIZE as u64
        );
        let block = build_block_ncz(
            &header,
            &[make_section(
                NCA_HEADER_SIZE as u64,
                0x5000,
                1,
                [0; 16],
                [0; 16],
            )],
            14,
            0x5000,
            &[10, 20],
            &[],
        );
        assert_eq!(
            peek_ncz_decompressed_size(io::Cursor::new(&block), Some(block.len() as u64)).unwrap(),
            NCA_HEADER_SIZE as u64 + 0x5000
        );
        assert!(
            peek_ncz_decompressed_size(
                io::Cursor::new([header.as_slice(), b"BADMAGIC"].concat()),
                None
            )
            .is_err()
        );
    }
}
