use std::io::Cursor;

use crate::switch::io::{BoolErr, StrErr, hex_lower, le_u32, le_u64};
use crate::switch::nacp::Nacp;
use crate::switch::romfs::RomFs;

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
        (data.len() >= 0x100 && &data[0..4] == b"NSO0").or_err("Invalid or truncated NSO0")?;
        let flags = le_u32(data, 0x0C);
        let seg = |idx: usize| NsoSegmentHeader {
            file_offset: le_u32(data, 0x10 + idx * 0x10),
            memory_offset: le_u32(data, 0x14 + idx * 0x10),
            decompressed_size: le_u32(data, 0x18 + idx * 0x10),
            compressed_size: le_u32(data, 0x60 + idx * 4),
            compressed: (flags & (1 << idx)) != 0,
            sha256: data[0xA0 + idx * 0x20..0xC0 + idx * 0x20]
                .try_into()
                .unwrap(),
        };
        Ok(Self {
            version: le_u32(data, 4),
            flags,
            text: seg(0),
            ro: seg(1),
            data: seg(2),
            bss_size: le_u32(data, 0x3C),
            module_id: data[0x40..0x60].try_into().unwrap(),
        })
    }

    pub fn module_id_hex(&self) -> String {
        hex_lower(&self.module_id)
    }

    pub fn read_segment(&self, raw: &[u8], kind: NsoSegmentKind) -> Result<Vec<u8>, String> {
        let seg = match kind {
            NsoSegmentKind::Text => self.text,
            NsoSegmentKind::Ro => self.ro,
            NsoSegmentKind::Data => self.data,
        };
        let len = if seg.compressed {
            seg.compressed_size
        } else {
            seg.decompressed_size
        } as usize;
        let end = (seg.file_offset as usize)
            .checked_add(len)
            .ctx("NSO segment overflow")?;
        let slice = raw
            .get(seg.file_offset as usize..end)
            .ctx("NSO segment OOB")?;
        if !seg.compressed {
            return Ok(slice.to_vec());
        }
        let dlen = seg.decompressed_size as usize;
        (dlen <= 256 << 20).or_err("NSO segment exceeds limit")?;
        lz4_flex::block::decompress(slice, dlen).ctx("NSO LZ4 decompress")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsetSection {
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsetHeader {
    pub version: u32,
    pub base_offset: u64,
    pub icon: AsetSection,
    pub nacp: AsetSection,
    pub romfs: AsetSection,
}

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
        (data.len() >= 0x80 && &data[0x10..0x14] == b"NRO0").or_err("Invalid or truncated NRO0")?;
        let size = le_u32(data, 0x18);
        let aset = if size as usize + 0x38 <= data.len()
            && &data[size as usize..size as usize + 4] == b"ASET"
        {
            let aset_raw = &data[size as usize..];
            let section = |off| AsetSection {
                offset: le_u64(aset_raw, off),
                size: le_u64(aset_raw, off + 8),
            };
            Some(AsetHeader {
                version: le_u32(aset_raw, 4),
                base_offset: u64::from(size),
                icon: section(8),
                nacp: section(0x18),
                romfs: section(0x28),
            })
        } else {
            None
        };
        Ok(Self {
            version: le_u32(data, 0x14),
            size,
            flags: le_u32(data, 0x1C),
            text_offset: le_u32(data, 0x20),
            text_size: le_u32(data, 0x24),
            ro_offset: le_u32(data, 0x28),
            ro_size: le_u32(data, 0x2C),
            data_offset: le_u32(data, 0x30),
            data_size: le_u32(data, 0x34),
            bss_size: le_u32(data, 0x38),
            build_id: data[0x40..0x60].try_into().unwrap(),
            aset,
        })
    }

    pub fn build_id_hex(&self) -> String {
        hex_lower(&self.build_id)
    }

    fn aset_bytes<'a>(
        &self,
        data: &'a [u8],
        get_section: fn(AsetHeader) -> AsetSection,
    ) -> Result<Option<&'a [u8]>, String> {
        let Some(aset) = self.aset else {
            return Ok(None);
        };
        let sec = get_section(aset);
        if sec.size == 0 {
            return Ok(None);
        }
        let start = aset
            .base_offset
            .checked_add(sec.offset)
            .and_then(|val| usize::try_from(val).ok())
            .ctx("ASET offset overflow")?;
        let end = start
            .checked_add(usize::try_from(sec.size).ctx("ASET size overflow")?)
            .ctx("ASET end overflow")?;
        data.get(start..end).ctx("ASET section OOB").map(Some)
    }

    pub fn aset_icon<'a>(&self, data: &'a [u8]) -> Result<Option<&'a [u8]>, String> {
        self.aset_bytes(data, |aset| aset.icon)
    }
    pub fn aset_nacp(&self, data: &[u8]) -> Result<Option<Nacp>, String> {
        self.aset_bytes(data, |aset| aset.nacp)?
            .map(Nacp::parse)
            .transpose()
    }
    pub fn aset_romfs<'a>(
        &self,
        data: &'a [u8],
    ) -> Result<Option<RomFs<Cursor<&'a [u8]>>>, String> {
        self.aset_bytes(data, |aset| aset.romfs)?
            .map(|slice| RomFs::open(Cursor::new(slice)))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::switch::nacp::NACP_SIZE;

    #[test]
    fn test_nso0_and_nro0_aset() {
        let plain = b"hello world from compressed NSO text segment! hello world!";
        let comp = lz4_flex::block::compress(plain);
        let mut raw = vec![0u8; 0x100];
        raw[..4].copy_from_slice(b"NSO0");
        for (o, v) in [
            (0x0C, 1u32),
            (0x10, 0x100),
            (0x18, plain.len() as u32),
            (0x60, comp.len() as u32),
        ] {
            raw[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        raw.extend_from_slice(&comp);
        let nso = NsoHeader::parse(&raw).unwrap();
        assert!(nso.text.compressed);
        assert_eq!(nso.read_segment(&raw, NsoSegmentKind::Text).unwrap(), plain);

        let (icon, mut nacp) = (b"\xFF\xD8\xFF\xE0fakejpeg", vec![0u8; NACP_SIZE]);
        nacp[..8].copy_from_slice(b"Homebrew");
        nacp[0x3060..0x3065].copy_from_slice(b"2.0.0");
        let mut nro = vec![0u8; 0x100];
        nro[0x10..0x14].copy_from_slice(b"NRO0");
        nro[0x18..0x1C].copy_from_slice(&0x100u32.to_le_bytes());
        let mut aset = vec![0u8; 0x38];
        aset[..4].copy_from_slice(b"ASET");
        for (o, v) in [
            (8, 0x38u64),
            (0x10, icon.len() as u64),
            (0x18, 0x38 + icon.len() as u64),
            (0x20, nacp.len() as u64),
        ] {
            aset[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        nro.extend_from_slice(&aset);
        nro.extend_from_slice(icon);
        nro.extend_from_slice(&nacp);
        let parsed = NroHeader::parse(&nro).unwrap();
        assert_eq!(parsed.aset_icon(&nro).unwrap(), Some(icon.as_slice()));
        let pn = parsed.aset_nacp(&nro).unwrap().unwrap();
        assert_eq!(
            (pn.primary_title(), pn.display_version.as_str()),
            (Some(("Homebrew", "")), "2.0.0")
        );
    }
}
