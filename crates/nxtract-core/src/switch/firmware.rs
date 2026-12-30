use crate::switch::io::{BoolErr, StrErr, cstr, le_u32, le_u64};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kip1SectionHeader {
    pub out_offset: u32,
    pub decompressed_size: u32,
    pub compressed_size: u32,
    pub attribute: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kip1Header {
    pub name: String,
    pub title_id: u64,
    pub process_category: u32,
    pub main_thread_priority: u8,
    pub default_core: u8,
    pub flags: u8,
    pub text: Kip1SectionHeader,
    pub ro: Kip1SectionHeader,
    pub data: Kip1SectionHeader,
    pub bss: Kip1SectionHeader,
    pub total_size: usize,
}

impl Kip1Header {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        (raw.len() >= 0x100 && &raw[0..4] == b"KIP1").or_err("Invalid or truncated KIP1")?;
        let sec = |off: usize| Kip1SectionHeader {
            out_offset: le_u32(raw, off),
            decompressed_size: le_u32(raw, off + 4),
            compressed_size: le_u32(raw, off + 8),
            attribute: le_u32(raw, off + 12),
        };
        let (text, ro, data, bss) = (sec(0x20), sec(0x30), sec(0x40), sec(0x50));
        let total_size = 0x100usize
            .checked_add(text.compressed_size as usize)
            .and_then(|val| val.checked_add(ro.compressed_size as usize))
            .and_then(|val| val.checked_add(data.compressed_size as usize))
            .ctx("KIP1 total size overflow")?;
        (total_size <= raw.len()).or_err("Truncated KIP1")?;
        Ok(Self {
            name: cstr(&raw[0x04..0x10]),
            title_id: le_u64(raw, 0x10),
            process_category: le_u32(raw, 0x18),
            main_thread_priority: raw[0x1C],
            default_core: raw[0x1D],
            flags: raw[0x1F],
            text,
            ro,
            data,
            bss,
            total_size,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ini1Entry {
    pub offset: usize,
    pub header: Kip1Header,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ini1 {
    pub size: u32,
    pub process_count: u32,
    pub entries: Vec<Ini1Entry>,
}

impl Ini1 {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        (raw.len() >= 0x10 && &raw[0..4] == b"INI1").or_err("Invalid or truncated INI1")?;
        let (size, process_count) = (le_u32(raw, 4), le_u32(raw, 8));
        (size as usize <= raw.len()).or_err("INI1 size exceeds input")?;
        let (mut entries, mut pos, limit) = (
            Vec::with_capacity((process_count as usize).min(256)),
            0x10,
            size as usize,
        );
        for _ in 0..process_count {
            (pos < limit).or_err("INI1 truncated")?;
            let header = Kip1Header::parse(&raw[pos..limit])?;
            let next = pos.checked_add(header.total_size).ctx("INI1 overflow")?;
            entries.push(Ini1Entry {
                offset: pos,
                header,
            });
            pos = next;
        }
        Ok(Self {
            size,
            process_count,
            entries,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pk11Header {
    pub warmboot_size: u32,
    pub warmboot_offset: u32,
    pub bootloader_size: u32,
    pub bootloader_offset: u32,
    pub secure_monitor_size: u32,
    pub secure_monitor_offset: u32,
}

impl Pk11Header {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        (raw.len() >= 0x20 && &raw[0..4] == b"PK11").or_err("Invalid or truncated PK11")?;
        Ok(Self {
            warmboot_size: le_u32(raw, 0x04),
            warmboot_offset: le_u32(raw, 0x08),
            bootloader_size: le_u32(raw, 0x10),
            bootloader_offset: le_u32(raw, 0x14),
            secure_monitor_size: le_u32(raw, 0x18),
            secure_monitor_offset: le_u32(raw, 0x1C),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pk21Header {
    pub header_ctr: [u8; 16],
    pub section_ctrs: [[u8; 16]; 4],
    pub base_offset: u32,
    pub version: u8,
    pub section_sizes: [u32; 4],
    pub section_offsets: [u32; 4],
    pub section_hashes: [[u8; 32]; 4],
}

impl Pk21Header {
    pub fn parse_decrypted(raw: &[u8]) -> Result<Self, String> {
        let hdr = if raw.len() >= 0x200 && &raw[0x150..0x154] == b"PK21" {
            &raw[0x100..0x200]
        } else if raw.len() >= 0x100 && &raw[0x50..0x54] == b"PK21" {
            &raw[..0x100]
        } else {
            return Err("Invalid or encrypted PK21 header".into());
        };
        Ok(Self {
            header_ctr: hdr[..16].try_into().unwrap(),
            section_ctrs: std::array::from_fn(|i| {
                hdr[0x10 + i * 16..0x20 + i * 16].try_into().unwrap()
            }),
            base_offset: le_u32(hdr, 0x54),
            version: hdr[0x5C],
            section_sizes: std::array::from_fn(|i| le_u32(hdr, 0x60 + i * 4)),
            section_offsets: std::array::from_fn(|i| le_u32(hdr, 0x70 + i * 4)),
            section_hashes: std::array::from_fn(|i| {
                hdr[0x80 + i * 32..0xA0 + i * 32].try_into().unwrap()
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ini1_kip1_pk11_pk21() {
        let kip = |nm: &str, tid: u64, pl: usize| {
            let mut r = vec![0u8; 0x100 + pl];
            r[..4].copy_from_slice(b"KIP1");
            r[4..4 + nm.len()].copy_from_slice(nm.as_bytes());
            r[0x10..0x18].copy_from_slice(&tid.to_le_bytes());
            r[0x28..0x2C].copy_from_slice(&(pl as u32).to_le_bytes());
            r
        };
        let (k1, k2) = (
            kip("FS", 0x0100_0000_0000_0000, 16),
            kip("Loader", 0x0100_0000_0000_0001, 32),
        );
        let mut ini = vec![0u8; 0x10];
        ini[..4].copy_from_slice(b"INI1");
        ini[4..8].copy_from_slice(&((0x10 + k1.len() + k2.len()) as u32).to_le_bytes());
        ini[8..12].copy_from_slice(&2u32.to_le_bytes());
        ini.extend_from_slice(&k1);
        ini.extend_from_slice(&k2);
        let p = Ini1::parse(&ini).unwrap();
        assert_eq!(
            (
                p.entries.len(),
                p.entries[0].header.name.as_str(),
                p.entries[1].header.name.as_str(),
                p.entries[1].header.title_id
            ),
            (2, "FS", "Loader", 0x0100_0000_0000_0001)
        );

        let mut pk11 = vec![0u8; 0x20];
        pk11[..4].copy_from_slice(b"PK11");
        for (o, v) in [(4, 0x1000u32), (0x10, 0x2000), (0x18, 0x3000)] {
            pk11[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        let p1 = Pk11Header::parse(&pk11).unwrap();
        assert_eq!(
            (p1.warmboot_size, p1.bootloader_size, p1.secure_monitor_size),
            (0x1000, 0x2000, 0x3000)
        );

        let mut pk21 = vec![0u8; 0x200];
        pk21[0x150..0x154].copy_from_slice(b"PK21");
        pk21[0x15C] = 0x0E;
        pk21[0x160..0x164].copy_from_slice(&0x40000u32.to_le_bytes());
        let p2 = Pk21Header::parse_decrypted(&pk21).unwrap();
        assert_eq!((p2.version, p2.section_sizes[0]), (0x0E, 0x40000));
    }
}
