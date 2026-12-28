use std::fs;
use std::path::Path;

const META_MAGIC: &[u8; 4] = b"META";
const ACI0_MAGIC: &[u8; 4] = b"ACI0";
const ACID_MAGIC: &[u8; 4] = b"ACID";
const NPDM_MIN_SIZE: usize = 0x80;

/// Parsed Nintendo Switch `META` / `main.npdm` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Npdm {
    pub flags: u8,
    pub is_64bit: bool,
    pub address_space_type: u8,
    pub main_thread_priority: u8,
    pub main_thread_core: u8,
    pub system_resource_size: u32,
    pub version: u32,
    pub main_thread_stack_size: u32,
    pub name: String,
    pub product_code: String,
    pub program_id: Option<u64>,
    pub acid_program_id_min: Option<u64>,
    pub acid_program_id_max: Option<u64>,
}

fn read_cstr(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

impl Npdm {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < NPDM_MIN_SIZE {
            return Err(format!("Truncated NPDM ({} bytes)", data.len()));
        }
        if &data[0..4] != META_MAGIC {
            return Err(format!(
                "Invalid NPDM magic: expected META, got {:?}",
                String::from_utf8_lossy(&data[0..4])
            ));
        }

        let flags = data[0x0C];
        let is_64bit = (flags & 0x01) != 0;
        let address_space_type = (flags >> 1) & 0x07;
        let main_thread_priority = data[0x0E];
        let main_thread_core = data[0x0F];
        let system_resource_size = u32::from_le_bytes(data[0x14..0x18].try_into().unwrap());
        let version = u32::from_le_bytes(data[0x18..0x1C].try_into().unwrap());
        let main_thread_stack_size = u32::from_le_bytes(data[0x1C..0x20].try_into().unwrap());
        let name = read_cstr(&data[0x20..0x30]);
        let product_code = read_cstr(&data[0x30..0x40]);

        let aci0_ofs = u32::from_le_bytes(data[0x70..0x74].try_into().unwrap()) as usize;
        let aci0_size = u32::from_le_bytes(data[0x74..0x78].try_into().unwrap()) as usize;
        let acid_ofs = u32::from_le_bytes(data[0x78..0x7C].try_into().unwrap()) as usize;
        let acid_size = u32::from_le_bytes(data[0x7C..0x80].try_into().unwrap()) as usize;

        let program_id = if aci0_size >= 0x18 {
            let end = aci0_ofs
                .checked_add(aci0_size)
                .ok_or_else(|| "NPDM ACI0 range overflow".to_string())?;
            if end > data.len() {
                return Err("NPDM ACI0 exceeds file size".to_string());
            }
            let aci0 = &data[aci0_ofs..end];
            if &aci0[0..4] != ACI0_MAGIC {
                return Err("NPDM ACI0 magic mismatch".to_string());
            }
            Some(u64::from_le_bytes(aci0[0x10..0x18].try_into().unwrap()))
        } else {
            None
        };

        let (acid_program_id_min, acid_program_id_max) = if acid_size >= 0x220 {
            let end = acid_ofs
                .checked_add(acid_size)
                .ok_or_else(|| "NPDM ACID range overflow".to_string())?;
            if end > data.len() {
                return Err("NPDM ACID exceeds file size".to_string());
            }
            let acid = &data[acid_ofs..end];
            if &acid[0x200..0x204] != ACID_MAGIC {
                return Err("NPDM ACID magic mismatch".to_string());
            }
            let min_id = u64::from_le_bytes(acid[0x210..0x218].try_into().unwrap());
            let max_id = u64::from_le_bytes(acid[0x218..0x220].try_into().unwrap());
            (Some(min_id), Some(max_id))
        } else {
            (None, None)
        };

        Ok(Self {
            flags,
            is_64bit,
            address_space_type,
            main_thread_priority,
            main_thread_core,
            system_resource_size,
            version,
            main_thread_stack_size,
            name,
            product_code,
            program_id,
            acid_program_id_min,
            acid_program_id_max,
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let data = fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        Self::parse(&data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_npdm_parse() {
        let mut raw = vec![0u8; 0x300];
        raw[0..4].copy_from_slice(b"META");
        raw[0x0C] = 0x07; // 64-bit, addr space 3
        raw[0x0E] = 44;
        raw[0x0F] = 0;
        raw[0x1C..0x20].copy_from_slice(&0x10_0000u32.to_le_bytes());
        raw[0x20..0x2B].copy_from_slice(b"Application");
        raw[0x70..0x74].copy_from_slice(&0x80u32.to_le_bytes());
        raw[0x74..0x78].copy_from_slice(&0x40u32.to_le_bytes());
        raw[0x80..0x84].copy_from_slice(b"ACI0");
        raw[0x90..0x98].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());

        let npdm = Npdm::parse(&raw).unwrap();
        assert!(npdm.is_64bit);
        assert_eq!(npdm.name, "Application");
        assert_eq!(npdm.program_id, Some(0x0100_0000_0001_0000));
        assert_eq!(npdm.main_thread_stack_size, 0x10_0000);
    }
}
