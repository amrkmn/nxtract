const INI1_MAGIC: &[u8; 4] = b"INI1";
const INI1_HEADER_SIZE: usize = 0x10;
const KIP1_MAGIC: &[u8; 4] = b"KIP1";
const KIP1_HEADER_SIZE: usize = 0x100;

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
}
