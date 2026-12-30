use std::fs;
use std::path::Path;

use crate::switch::io::{BoolErr, StrErr, le_u32, le_u64};

const SAVE_MIN: usize = 0x4000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveHeader {
    pub disf_version: u32,
    pub layout_data_size: u64,
    pub duplex_master_offset_a: u64,
    pub duplex_master_offset_b: u64,
    pub duplex_master_size: u64,
    pub journal_data_offset: u64,
    pub journal_size: u64,
    pub has_dpfs: bool,
    pub has_jngl: bool,
    pub has_save_block: bool,
    pub has_rmap: bool,
    pub title_id: u64,
    pub user_id: [u8; 16],
    pub save_id: u64,
    pub save_data_type: u8,
}

impl SaveHeader {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        (data.len() >= SAVE_MIN).or_err("Truncated Save container")?;
        (&data[0x100..0x104] == b"DISF").or_err("Invalid Save DISF magic")?;
        Ok(Self {
            disf_version: le_u32(data, 0x104),
            duplex_master_offset_a: le_u64(data, 0x328),
            duplex_master_offset_b: le_u64(data, 0x330),
            duplex_master_size: le_u64(data, 0x338),
            journal_data_offset: le_u64(data, 0x350),
            journal_size: le_u64(data, 0x358),
            layout_data_size: le_u64(data, 0x378),
            has_dpfs: &data[0x190..0x194] == b"DPFS",
            has_jngl: &data[0x408..0x40C] == b"JNGL",
            has_rmap: &data[0x460..0x464] == b"RMAP",
            has_save_block: &data[0x508..0x50C] == b"SAVE",
            title_id: le_u64(data, 0x6D8),
            user_id: data[0x6E0..0x6F0].try_into().unwrap(),
            save_id: le_u64(data, 0x6F0),
            save_data_type: data[0x6F8],
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let mut raw = vec![0u8; SAVE_MIN];
        let mut file = fs::File::open(path).ctx("open Save")?;
        std::io::Read::read_exact(&mut file, &mut raw).ctx("read Save")?;
        Self::parse(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_save_header_parse() {
        let mut raw = vec![0u8; SAVE_MIN];
        for (o, m) in [
            (0x100, b"DISF"),
            (0x190, b"DPFS"),
            (0x408, b"JNGL"),
            (0x460, b"RMAP"),
            (0x508, b"SAVE"),
        ] {
            raw[o..o + 4].copy_from_slice(m);
        }
        raw[0x104..0x108].copy_from_slice(&0x0004_0000u32.to_le_bytes());
        raw[0x6D8..0x6E0].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());
        raw[0x6F8] = 1;
        let h = SaveHeader::parse(&raw).unwrap();
        assert_eq!(
            (h.disf_version, h.title_id, h.save_data_type),
            (0x40000, 0x0100_0000_0001_0000, 1)
        );
        assert!(h.has_dpfs && h.has_jngl && h.has_rmap && h.has_save_block);
    }
}
