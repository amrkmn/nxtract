use std::io::Cursor;

use crate::switch::nacp::Nacp;
use crate::switch::romfs::RomFs;

const NSO_MAGIC: &[u8; 4] = b"NSO0";
const NSO_HEADER_SIZE: usize = 0x100;
const NRO_MAGIC: &[u8; 4] = b"NRO0";
const NRO_MIN_SIZE: usize = 0x80;
const ASET_MAGIC: &[u8; 4] = b"ASET";
const ASET_HEADER_SIZE: usize = 0x38;
const MAX_DECOMPRESSED_SEGMENT: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NsoSegmentKind {
    Text,
    Ro,
    Data,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NsoSegmentHeader {
    pub file_offset: u32,
    pub memory_offset: u32,
    pub decompressed_size: u32,
    pub compressed_size: u32,
    pub compressed: bool,
    pub sha256: [u8; 32],
}

/// Parsed Nintendo Switch `NSO0` executable header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsoHeader {
    pub version: u32,
    pub flags: u32,
    pub text: NsoSegmentHeader,
    pub ro: NsoSegmentHeader,
    pub data: NsoSegmentHeader,
    pub bss_size: u32,
    pub module_id: [u8; 32],
}

impl NsoHeader {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < NSO_HEADER_SIZE {
            return Err(format!("Truncated NSO0 header ({} bytes)", data.len()));
        }
        if &data[0..4] != NSO_MAGIC {
            return Err(format!(
                "Invalid NSO magic: expected NSO0, got {:?}",
                String::from_utf8_lossy(&data[0..4])
            ));
        }

        let u32_at = |off: usize| u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let version = u32_at(0x04);
        let flags = u32_at(0x0C);

        let mut module_id = [0u8; 32];
        module_id.copy_from_slice(&data[0x40..0x60]);

        let mut text_hash = [0u8; 32];
        let mut ro_hash = [0u8; 32];
        let mut data_hash = [0u8; 32];
        text_hash.copy_from_slice(&data[0xA0..0xC0]);
        ro_hash.copy_from_slice(&data[0xC0..0xE0]);
        data_hash.copy_from_slice(&data[0xE0..0x100]);

        let text = NsoSegmentHeader {
            file_offset: u32_at(0x10),
            memory_offset: u32_at(0x14),
            decompressed_size: u32_at(0x18),
            compressed_size: u32_at(0x60),
            compressed: (flags & 0x01) != 0,
            sha256: text_hash,
        };
        let ro = NsoSegmentHeader {
            file_offset: u32_at(0x20),
            memory_offset: u32_at(0x24),
            decompressed_size: u32_at(0x28),
            compressed_size: u32_at(0x64),
            compressed: (flags & 0x02) != 0,
            sha256: ro_hash,
        };
        let data_seg = NsoSegmentHeader {
            file_offset: u32_at(0x30),
            memory_offset: u32_at(0x34),
            decompressed_size: u32_at(0x38),
            compressed_size: u32_at(0x68),
            compressed: (flags & 0x04) != 0,
            sha256: data_hash,
        };
        let bss_size = u32_at(0x3C);

        Ok(Self {
            version,
            flags,
            text,
            ro,
            data: data_seg,
            bss_size,
            module_id,
        })
    }

    pub fn module_id_hex(&self) -> String {
        hex_lower(&self.module_id)
    }

    /// Read and LZ4-decompress (if flagged compressed) a segment from the full NSO0 bytes.
    pub fn read_segment(&self, raw: &[u8], kind: NsoSegmentKind) -> Result<Vec<u8>, String> {
        let seg = match kind {
            NsoSegmentKind::Text => self.text,
            NsoSegmentKind::Ro => self.ro,
            NsoSegmentKind::Data => self.data,
        };
        let start = seg.file_offset as usize;
        let stored_len = if seg.compressed {
            seg.compressed_size as usize
        } else {
            seg.decompressed_size as usize
        };
        let end = start
            .checked_add(stored_len)
            .ok_or_else(|| format!("NSO {kind:?} segment offset overflow"))?;
        let slice = raw.get(start..end).ok_or_else(|| {
            format!("NSO {kind:?} segment (0x{start:X}..0x{end:X}) out of bounds")
        })?;

        if !seg.compressed {
            return Ok(slice.to_vec());
        }
        let decomp_len = seg.decompressed_size as usize;
        if decomp_len > MAX_DECOMPRESSED_SEGMENT {
            return Err(format!(
                "NSO {kind:?} decompressed size {decomp_len} exceeds limit"
            ));
        }
        lz4_flex::block::decompress(slice, decomp_len)
            .map_err(|e| format!("Failed to LZ4-decompress NSO {kind:?} segment: {e}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsetSection {
    pub offset: u64,
    pub size: u64,
}

/// Homebrew `ASET` asset blob appended to an `NRO0` binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsetHeader {
    pub version: u32,
    pub base_offset: u64,
    pub icon: AsetSection,
    pub nacp: AsetSection,
    pub romfs: AsetSection,
}

/// Parsed Nintendo Switch `NRO0` binary header (plus optional trailing `ASET` blob).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NroHeader {
    pub version: u32,
    pub size: u32,
    pub flags: u32,
    pub text_offset: u32,
    pub text_size: u32,
    pub ro_offset: u32,
    pub ro_size: u32,
    pub data_offset: u32,
    pub data_size: u32,
    pub bss_size: u32,
    pub build_id: [u8; 32],
    pub aset: Option<AsetHeader>,
}

impl NroHeader {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < NRO_MIN_SIZE {
            return Err(format!("Truncated NRO0 ({} bytes)", data.len()));
        }
        if &data[0x10..0x14] != NRO_MAGIC {
            return Err(format!(
                "Invalid NRO magic at 0x10: expected NRO0, got {:?}",
                String::from_utf8_lossy(&data[0x10..0x14])
            ));
        }
        let u32_at = |off: usize| u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let version = u32_at(0x14);
        let size = u32_at(0x18);
        let flags = u32_at(0x1C);
        let text_offset = u32_at(0x20);
        let text_size = u32_at(0x24);
        let ro_offset = u32_at(0x28);
        let ro_size = u32_at(0x2C);
        let data_offset = u32_at(0x30);
        let data_size = u32_at(0x34);
        let bss_size = u32_at(0x38);
        let mut build_id = [0u8; 32];
        build_id.copy_from_slice(&data[0x40..0x60]);

        let aset = if (size as usize) + ASET_HEADER_SIZE <= data.len()
            && &data[size as usize..size as usize + 4] == ASET_MAGIC
        {
            let a = &data[size as usize..];
            let u64_at = |off: usize| u64::from_le_bytes(a[off..off + 8].try_into().unwrap());
            Some(AsetHeader {
                version: u32::from_le_bytes(a[0x04..0x08].try_into().unwrap()),
                base_offset: u64::from(size),
                icon: AsetSection {
                    offset: u64_at(0x08),
                    size: u64_at(0x10),
                },
                nacp: AsetSection {
                    offset: u64_at(0x18),
                    size: u64_at(0x20),
                },
                romfs: AsetSection {
                    offset: u64_at(0x28),
                    size: u64_at(0x30),
                },
            })
        } else {
            None
        };

        Ok(Self {
            version,
            size,
            flags,
            text_offset,
            text_size,
            ro_offset,
            ro_size,
            data_offset,
            data_size,
            bss_size,
            build_id,
            aset,
        })
    }

    pub fn build_id_hex(&self) -> String {
        hex_lower(&self.build_id)
    }

    /// Return the embedded JPEG icon bytes from the `ASET` blob, if present.
    pub fn aset_icon<'a>(&self, data: &'a [u8]) -> Result<Option<&'a [u8]>, String> {
        let Some(aset) = self.aset else {
            return Ok(None);
        };
        if aset.icon.size == 0 {
            return Ok(None);
        }
        aset_slice(data, aset.base_offset, aset.icon, "icon").map(Some)
    }

    /// Parse the embedded `Nacp` metadata from the `ASET` blob, if present.
    pub fn aset_nacp(&self, data: &[u8]) -> Result<Option<Nacp>, String> {
        let Some(aset) = self.aset else {
            return Ok(None);
        };
        if aset.nacp.size == 0 {
            return Ok(None);
        }
        let slice = aset_slice(data, aset.base_offset, aset.nacp, "nacp")?;
        Nacp::parse(slice).map(Some)
    }

    /// Open the embedded `RomFs` from the `ASET` blob, if present.
    pub fn aset_romfs<'a>(
        &self,
        data: &'a [u8],
    ) -> Result<Option<RomFs<Cursor<&'a [u8]>>>, String> {
        let Some(aset) = self.aset else {
            return Ok(None);
        };
        if aset.romfs.size == 0 {
            return Ok(None);
        }
        let slice = aset_slice(data, aset.base_offset, aset.romfs, "romfs")?;
        RomFs::open(Cursor::new(slice)).map(Some)
    }
}

fn aset_slice<'a>(
    data: &'a [u8],
    base: u64,
    sec: AsetSection,
    label: &str,
) -> Result<&'a [u8], String> {
    let start = base
        .checked_add(sec.offset)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| format!("ASET {label} offset overflow"))?;
    let len = usize::try_from(sec.size).map_err(|_| format!("ASET {label} size overflow"))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| format!("ASET {label} end overflow"))?;
    data.get(start..end)
        .ok_or_else(|| format!("ASET {label} (0x{start:X}..0x{end:X}) out of bounds"))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use crate::switch::nacp::NACP_SIZE;

    use super::*;

    #[test]
    fn test_nso0_parse_and_lz4_decompress() {
        let text_plain = b"hello world from compressed NSO text segment! hello world!";
        let text_comp = lz4_flex::block::compress(text_plain);

        let mut raw = vec![0u8; NSO_HEADER_SIZE];
        raw[0..4].copy_from_slice(b"NSO0");
        raw[0x0C..0x10].copy_from_slice(&0x01u32.to_le_bytes()); // text compressed
        raw[0x10..0x14].copy_from_slice(&(NSO_HEADER_SIZE as u32).to_le_bytes());
        raw[0x18..0x1C].copy_from_slice(&(text_plain.len() as u32).to_le_bytes());
        raw[0x60..0x64].copy_from_slice(&(text_comp.len() as u32).to_le_bytes());
        raw.extend_from_slice(&text_comp);

        let nso = NsoHeader::parse(&raw).unwrap();
        assert!(nso.text.compressed);
        let decomp = nso.read_segment(&raw, NsoSegmentKind::Text).unwrap();
        assert_eq!(decomp, text_plain);
    }

    #[test]
    fn test_nro0_with_aset_icon_and_nacp() {
        let nro_size = 0x100usize;
        let icon = b"\xFF\xD8\xFF\xE0fakejpeg";
        let mut nacp = vec![0u8; NACP_SIZE];
        nacp[0..8].copy_from_slice(b"Homebrew");
        nacp[0x3060..0x3065].copy_from_slice(b"2.0.0");

        let mut raw = vec![0u8; nro_size];
        raw[0x10..0x14].copy_from_slice(b"NRO0");
        raw[0x18..0x1C].copy_from_slice(&(nro_size as u32).to_le_bytes());

        let icon_ofs = ASET_HEADER_SIZE as u64;
        let nacp_ofs = icon_ofs + icon.len() as u64;
        let mut aset = vec![0u8; ASET_HEADER_SIZE];
        aset[0..4].copy_from_slice(b"ASET");
        aset[0x08..0x10].copy_from_slice(&icon_ofs.to_le_bytes());
        aset[0x10..0x18].copy_from_slice(&(icon.len() as u64).to_le_bytes());
        aset[0x18..0x20].copy_from_slice(&nacp_ofs.to_le_bytes());
        aset[0x20..0x28].copy_from_slice(&(nacp.len() as u64).to_le_bytes());

        raw.extend_from_slice(&aset);
        raw.extend_from_slice(icon);
        raw.extend_from_slice(&nacp);

        let nro = NroHeader::parse(&raw).unwrap();
        assert!(nro.aset.is_some());
        assert_eq!(nro.aset_icon(&raw).unwrap(), Some(icon.as_slice()));
        let parsed_nacp = nro.aset_nacp(&raw).unwrap().unwrap();
        assert_eq!(parsed_nacp.primary_title(), Some(("Homebrew", "")));
        assert_eq!(parsed_nacp.display_version, "2.0.0");
    }
}
