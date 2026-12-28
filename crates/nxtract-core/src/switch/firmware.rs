const INI1_MAGIC: &[u8; 4] = b"INI1";
const INI1_HEADER_SIZE: usize = 0x10;
const KIP1_MAGIC: &[u8; 4] = b"KIP1";
const KIP1_HEADER_SIZE: usize = 0x100;
const PK11_MAGIC: &[u8; 4] = b"PK11";
const PK11_HEADER_SIZE: usize = 0x20;
const PK21_MAGIC: &[u8; 4] = b"PK21";
const PK21_HEADER_OFFSET: usize = 0x100;
const PK21_HEADER_SIZE: usize = 0x100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kip1SectionHeader {
    pub out_offset: u32,
    pub decompressed_size: u32,
    pub compressed_size: u32,
    pub attribute: u32,
}

/// Parsed Nintendo Switch Horizon OS `KIP1` (Kernel Initial Process) header.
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

fn read_cstr(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

impl Kip1Header {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < KIP1_HEADER_SIZE {
            return Err(format!("Truncated KIP1 header ({} bytes)", data.len()));
        }
        if &data[0..4] != KIP1_MAGIC {
            return Err(format!(
                "Invalid KIP1 magic: expected KIP1, got {:?}",
                String::from_utf8_lossy(&data[0..4])
            ));
        }

        let u32_at = |off: usize| u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let name = read_cstr(&data[0x04..0x10]);
        let title_id = u64::from_le_bytes(data[0x10..0x18].try_into().unwrap());
        let process_category = u32_at(0x18);
        let main_thread_priority = data[0x1C];
        let default_core = data[0x1D];
        let flags = data[0x1F];

        let parse_sec = |off: usize| Kip1SectionHeader {
            out_offset: u32_at(off),
            decompressed_size: u32_at(off + 4),
            compressed_size: u32_at(off + 8),
            attribute: u32_at(off + 12),
        };
        let text = parse_sec(0x20);
        let ro = parse_sec(0x30);
        let data_sec = parse_sec(0x40);
        let bss = parse_sec(0x50);

        let total_size = KIP1_HEADER_SIZE
            .checked_add(text.compressed_size as usize)
            .and_then(|v| v.checked_add(ro.compressed_size as usize))
            .and_then(|v| v.checked_add(data_sec.compressed_size as usize))
            .ok_or_else(|| "KIP1 total size overflow".to_string())?;
        if total_size > data.len() {
            return Err(format!(
                "Truncated KIP1 {name:?}: header declares 0x{total_size:X} bytes, got 0x{:X}",
                data.len()
            ));
        }

        Ok(Self {
            name,
            title_id,
            process_category,
            main_thread_priority,
            default_core,
            flags,
            text,
            ro,
            data: data_sec,
            bss,
            total_size,
        })
    }
}

/// Parsed `INI1` (Initial Process Image) container listing embedded `KIP1` processes.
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
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < INI1_HEADER_SIZE {
            return Err(format!("Truncated INI1 header ({} bytes)", data.len()));
        }
        if &data[0..4] != INI1_MAGIC {
            return Err(format!(
                "Invalid INI1 magic: expected INI1, got {:?}",
                String::from_utf8_lossy(&data[0..4])
            ));
        }
        let size = u32::from_le_bytes(data[0x04..0x08].try_into().unwrap());
        let process_count = u32::from_le_bytes(data[0x08..0x0C].try_into().unwrap());
        if (size as usize) > data.len() {
            return Err(format!(
                "INI1 size (0x{size:X}) exceeds input length (0x{:X})",
                data.len()
            ));
        }

        let mut entries = Vec::with_capacity((process_count as usize).min(256));
        let mut pos = INI1_HEADER_SIZE;
        let limit = size as usize;
        for i in 0..process_count {
            if pos >= limit {
                return Err(format!("INI1 truncated before KIP1 #{i}"));
            }
            let header = Kip1Header::parse(&data[pos..limit])?;
            let next_pos = pos
                .checked_add(header.total_size)
                .ok_or_else(|| "INI1 KIP1 offset overflow".to_string())?;
            entries.push(Ini1Entry {
                offset: pos,
                header,
            });
            pos = next_pos;
        }

        Ok(Self {
            size,
            process_count,
            entries,
        })
    }
}

/// Parsed Nintendo Switch `PK11` (Package1) inner header.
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
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < PK11_HEADER_SIZE {
            return Err(format!("Truncated PK11 header ({} bytes)", data.len()));
        }
        if &data[0..4] != PK11_MAGIC {
            return Err(format!(
                "Invalid PK11 magic: expected PK11, got {:?}",
                String::from_utf8_lossy(&data[0..4])
            ));
        }
        let u32_at = |off: usize| u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        Ok(Self {
            warmboot_size: u32_at(0x04),
            warmboot_offset: u32_at(0x08),
            bootloader_size: u32_at(0x10),
            bootloader_offset: u32_at(0x14),
            secure_monitor_size: u32_at(0x18),
            secure_monitor_offset: u32_at(0x1C),
        })
    }
}

/// Parsed Nintendo Switch `PK21` (Package2) header (decrypted `0x100..0x200`).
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
    /// Parse an already-decrypted `PK21` header (`0x100` bytes starting at offset `0x100`
    /// of the Package2 file, or a standalone `0x100`-byte decrypted header buffer).
    pub fn parse_decrypted(data: &[u8]) -> Result<Self, String> {
        let hdr = if data.len() >= PK21_HEADER_OFFSET + PK21_HEADER_SIZE
            && &data[PK21_HEADER_OFFSET + 0x50..PK21_HEADER_OFFSET + 0x54] == PK21_MAGIC
        {
            &data[PK21_HEADER_OFFSET..PK21_HEADER_OFFSET + PK21_HEADER_SIZE]
        } else if data.len() >= PK21_HEADER_SIZE && &data[0x50..0x54] == PK21_MAGIC {
            &data[0..PK21_HEADER_SIZE]
        } else {
            return Err("Invalid or encrypted PK21 header (magic PK21 not found)".to_string());
        };

        let mut header_ctr = [0u8; 16];
        header_ctr.copy_from_slice(&hdr[0x00..0x10]);
        let mut section_ctrs = [[0u8; 16]; 4];
        for (i, ctr) in section_ctrs.iter_mut().enumerate() {
            let off = 0x10 + i * 16;
            ctr.copy_from_slice(&hdr[off..off + 16]);
        }
        let base_offset = u32::from_le_bytes(hdr[0x54..0x58].try_into().unwrap());
        let version = hdr[0x5C];

        let mut section_sizes = [0u32; 4];
        let mut section_offsets = [0u32; 4];
        for i in 0..4 {
            section_sizes[i] =
                u32::from_le_bytes(hdr[0x60 + i * 4..0x64 + i * 4].try_into().unwrap());
            section_offsets[i] =
                u32::from_le_bytes(hdr[0x70 + i * 4..0x74 + i * 4].try_into().unwrap());
        }
        let mut section_hashes = [[0u8; 32]; 4];
        for (i, hash) in section_hashes.iter_mut().enumerate() {
            let off = 0x80 + i * 32;
            hash.copy_from_slice(&hdr[off..off + 32]);
        }

        Ok(Self {
            header_ctr,
            section_ctrs,
            base_offset,
            version,
            section_sizes,
            section_offsets,
            section_hashes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_kip1(name: &str, tid: u64, payload_len: usize) -> Vec<u8> {
        let mut raw = vec![0u8; KIP1_HEADER_SIZE + payload_len];
        raw[0..4].copy_from_slice(b"KIP1");
        raw[0x04..0x04 + name.len()].copy_from_slice(name.as_bytes());
        raw[0x10..0x18].copy_from_slice(&tid.to_le_bytes());
        raw[0x28..0x2C].copy_from_slice(&(payload_len as u32).to_le_bytes()); // text compressed_size
        raw
    }

    #[test]
    fn test_ini1_and_kip1_parse() {
        let k1 = build_kip1("FS", 0x0100_0000_0000_0000, 16);
        let k2 = build_kip1("Loader", 0x0100_0000_0000_0001, 32);
        let total = (INI1_HEADER_SIZE + k1.len() + k2.len()) as u32;

        let mut ini = vec![0u8; INI1_HEADER_SIZE];
        ini[0..4].copy_from_slice(b"INI1");
        ini[0x04..0x08].copy_from_slice(&total.to_le_bytes());
        ini[0x08..0x0C].copy_from_slice(&2u32.to_le_bytes());
        ini.extend_from_slice(&k1);
        ini.extend_from_slice(&k2);

        let parsed = Ini1::parse(&ini).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].header.name, "FS");
        assert_eq!(parsed.entries[1].header.name, "Loader");
        assert_eq!(parsed.entries[1].header.title_id, 0x0100_0000_0000_0001);
    }

    #[test]
    fn test_pk11_and_pk21_header_parse() {
        let mut pk11 = vec![0u8; PK11_HEADER_SIZE];
        pk11[0..4].copy_from_slice(b"PK11");
        pk11[0x04..0x08].copy_from_slice(&0x1000u32.to_le_bytes());
        pk11[0x10..0x14].copy_from_slice(&0x2000u32.to_le_bytes());
        pk11[0x18..0x1C].copy_from_slice(&0x3000u32.to_le_bytes());
        let p1 = Pk11Header::parse(&pk11).unwrap();
        assert_eq!(p1.warmboot_size, 0x1000);
        assert_eq!(p1.bootloader_size, 0x2000);
        assert_eq!(p1.secure_monitor_size, 0x3000);

        let mut pk21 = vec![0u8; PK21_HEADER_OFFSET + PK21_HEADER_SIZE];
        let h = &mut pk21[PK21_HEADER_OFFSET..];
        h[0x50..0x54].copy_from_slice(b"PK21");
        h[0x5C] = 0x0E;
        h[0x60..0x64].copy_from_slice(&0x40000u32.to_le_bytes());
        let p2 = Pk21Header::parse_decrypted(&pk21).unwrap();
        assert_eq!(p2.version, 0x0E);
        assert_eq!(p2.section_sizes[0], 0x40000);
    }
}
