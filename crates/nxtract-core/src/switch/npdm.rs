use std::fs;
use std::path::Path;

use crate::switch::io::{BoolErr, StrErr, cstr, le_u32, le_u64};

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

impl Npdm {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        (data.len() >= 0x80).or_err("Truncated NPDM")?;
        (&data[0..4] == b"META").or_err("Invalid NPDM magic")?;
        let slice = |offset: usize, size: usize| -> Result<&[u8], String> {
            let end = offset.checked_add(size).ctx("NPDM range overflow")?;
            data.get(offset..end).ctx("NPDM section exceeds file")
        };
        let (aci0_offset, aci0_size, acid_offset, acid_size) = (
            le_u32(data, 0x70) as usize,
            le_u32(data, 0x74) as usize,
            le_u32(data, 0x78) as usize,
            le_u32(data, 0x7C) as usize,
        );
        let program_id = if aci0_size >= 0x18 {
            let aci0 = slice(aci0_offset, aci0_size)?;
            (&aci0[0..4] == b"ACI0").or_err("NPDM ACI0 magic mismatch")?;
            Some(le_u64(aci0, 0x10))
        } else {
            None
        };
        let (acid_program_id_min, acid_program_id_max) = if acid_size >= 0x220 {
            let acid = slice(acid_offset, acid_size)?;
            (&acid[0x200..0x204] == b"ACID").or_err("NPDM ACID magic mismatch")?;
            (Some(le_u64(acid, 0x210)), Some(le_u64(acid, 0x218)))
        } else {
            (None, None)
        };
        let flags = data[0x0C];
        Ok(Self {
            flags,
            is_64bit: (flags & 1) != 0,
            address_space_type: (flags >> 1) & 7,
            main_thread_priority: data[0x0E],
            main_thread_core: data[0x0F],
            system_resource_size: le_u32(data, 0x14),
            version: le_u32(data, 0x18),
            main_thread_stack_size: le_u32(data, 0x1C),
            name: cstr(&data[0x20..0x30]),
            product_code: cstr(&data[0x30..0x40]),
            program_id,
            acid_program_id_min,
            acid_program_id_max,
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        Self::parse(&fs::read(path).ctx("read NPDM")?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_npdm_parse() {
        let mut raw = vec![0u8; 0x300];
        raw[0..4].copy_from_slice(b"META");
        raw[0x0C] = 7;
        raw[0x0E] = 44;
        raw[0x1C..0x20].copy_from_slice(&0x10_0000u32.to_le_bytes());
        raw[0x20..0x2B].copy_from_slice(b"Application");
        raw[0x70..0x74].copy_from_slice(&0x80u32.to_le_bytes());
        raw[0x74..0x78].copy_from_slice(&0x40u32.to_le_bytes());
        raw[0x80..0x84].copy_from_slice(b"ACI0");
        raw[0x90..0x98].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());
        let n = Npdm::parse(&raw).unwrap();
        assert!(n.is_64bit);
        assert_eq!(
            (n.name.as_str(), n.program_id, n.main_thread_stack_size),
            ("Application", Some(0x0100_0000_0001_0000), 0x10_0000)
        );
    }
}
