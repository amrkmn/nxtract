use std::fs;
use std::path::Path;

const DISF_MAGIC: &[u8; 4] = b"DISF";
const DPFS_MAGIC: &[u8; 4] = b"DPFS";
const JNGL_MAGIC: &[u8; 4] = b"JNGL";
const SAVE_MAGIC: &[u8; 4] = b"SAVE";
const RMAP_MAGIC: &[u8; 4] = b"RMAP";
const SAVE_HEADER_MIN_SIZE: usize = 0x4000;

/// Parsed Nintendo Switch Save Data (`DISF` / `DPFS` / `IVFC` / `JNGL` / `RMAP`) header.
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
    /// Parse a Switch Save container header (`0x4000` bytes).
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < SAVE_HEADER_MIN_SIZE {
            return Err(format!(
                "Truncated Save container ({} bytes, need at least 0x{SAVE_HEADER_MIN_SIZE:X})",
                data.len()
            ));
        }
        if &data[0x100..0x104] != DISF_MAGIC {
            return Err(format!(
                "Invalid Save DISF magic at 0x100: expected DISF, got {:?}",
                String::from_utf8_lossy(&data[0x100..0x104])
            ));
        }

        let u32_at = |off: usize| u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let u64_at = |off: usize| u64::from_le_bytes(data[off..off + 8].try_into().unwrap());

        let disf_version = u32_at(0x104);
        // FsLayout at 0x300
        let duplex_master_offset_a = u64_at(0x328);
        let duplex_master_offset_b = u64_at(0x330);
        let duplex_master_size = u64_at(0x338);
        let journal_data_offset = u64_at(0x350);
        let journal_size = u64_at(0x358);
        let layout_data_size = u64_at(0x378);

        let has_dpfs = &data[0x190..0x194] == DPFS_MAGIC;
        let has_jngl = &data[0x408..0x40C] == JNGL_MAGIC;
        let has_save_block = &data[0x508..0x50C] == SAVE_MAGIC;
        let has_rmap = &data[0x460..0x464] == RMAP_MAGIC;

        // ExtraData at 0x6D8 (TitleId, UserId, SaveId, SaveDataType)
        let title_id = u64_at(0x6D8);
        let mut user_id = [0u8; 16];
        user_id.copy_from_slice(&data[0x6E0..0x6F0]);
        let save_id = u64_at(0x6F0);
        let save_data_type = data[0x6F8];

        Ok(Self {
            disf_version,
            layout_data_size,
            duplex_master_offset_a,
            duplex_master_offset_b,
            duplex_master_size,
            journal_data_offset,
            journal_size,
            has_dpfs,
            has_jngl,
            has_save_block,
            has_rmap,
            title_id,
            user_id,
            save_id,
            save_data_type,
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let mut raw = vec![0u8; SAVE_HEADER_MIN_SIZE];
        let mut f =
            fs::File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
        std::io::Read::read_exact(&mut f, &mut raw)
            .map_err(|e| format!("Failed to read Save header from {}: {e}", path.display()))?;
        Self::parse(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_save_header_parse() {
        let mut raw = vec![0u8; SAVE_HEADER_MIN_SIZE];
        raw[0x100..0x104].copy_from_slice(DISF_MAGIC);
        raw[0x104..0x108].copy_from_slice(&0x0004_0000u32.to_le_bytes());
        raw[0x190..0x194].copy_from_slice(DPFS_MAGIC);
        raw[0x408..0x40C].copy_from_slice(JNGL_MAGIC);
        raw[0x460..0x464].copy_from_slice(RMAP_MAGIC);
        raw[0x508..0x50C].copy_from_slice(SAVE_MAGIC);
        raw[0x6D8..0x6E0].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());
        raw[0x6F8] = 1; // Account save

        let hdr = SaveHeader::parse(&raw).unwrap();
        assert_eq!(hdr.disf_version, 0x0004_0000);
        assert!(hdr.has_dpfs && hdr.has_jngl && hdr.has_rmap && hdr.has_save_block);
        assert_eq!(hdr.title_id, 0x0100_0000_0001_0000);
        assert_eq!(hdr.save_data_type, 1);
    }
}
