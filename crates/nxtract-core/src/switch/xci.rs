use std::io::{Read, Seek, SeekFrom};

use crate::switch::crypto::verify_sha256_reader;
use crate::switch::io::{SubReader, read_exact_at, stream_len};
use crate::switch::pfs::{Hfs0, Hfs0Entry};

const HEAD_MAGIC: &[u8; 4] = b"HEAD";
const XCI_HEADER_OFFSET: u64 = 0x100;
const XCI_HEADER_LEN: usize = 0x100;

/// Parsed Nintendo Switch GameCard (`XCI`) `HEAD` header (`0x100..0x200`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XciHeader {
    pub rom_area_start_page: u32,
    pub backup_area_start_page: u32,
    pub title_kek_index: u8,
    pub kek_index: u8,
    pub rom_size: u8,
    pub card_header_version: u8,
    pub flags: u8,
    pub package_id: u64,
    pub valid_data_end_page: u64,
    pub iv: [u8; 16],
    pub root_hfs0_offset: u64,
    pub root_hfs0_header_size: u64,
    pub root_hfs0_sha256: [u8; 32],
}

/// Streaming reader for Nintendo Switch GameCard (`XCI` / `XCZ`) images.
#[derive(Debug)]
pub struct Xci<R> {
    reader: R,
    header: XciHeader,
    root_entries: Vec<Hfs0Entry>,
}

impl<R: Read + Seek> Xci<R> {
    pub fn open(mut reader: R) -> Result<Self, String> {
        let total_len =
            stream_len(&mut reader).map_err(|e| format!("Failed to determine XCI length: {e}"))?;
        if total_len < XCI_HEADER_OFFSET + XCI_HEADER_LEN as u64 {
            return Err(format!("XCI too small ({total_len} bytes)"));
        }

        let mut raw = [0u8; XCI_HEADER_LEN];
        read_exact_at(&mut reader, XCI_HEADER_OFFSET, &mut raw)
            .map_err(|e| format!("Failed to read XCI HEAD header: {e}"))?;

        if &raw[0x00..0x04] != HEAD_MAGIC {
            return Err(format!(
                "Invalid XCI magic at 0x100: expected HEAD, got {:?}",
                String::from_utf8_lossy(&raw[0x00..0x04])
            ));
        }

        let rom_area_start_page = u32::from_le_bytes(raw[0x04..0x08].try_into().unwrap());
        let backup_area_start_page = u32::from_le_bytes(raw[0x08..0x0C].try_into().unwrap());
        let kek_byte = raw[0x0C];
        let title_kek_index = kek_byte >> 4;
        let kek_index = kek_byte & 0x0F;
        let rom_size = raw[0x0D];
        let card_header_version = raw[0x0E];
        let flags = raw[0x0F];
        let package_id = u64::from_le_bytes(raw[0x10..0x18].try_into().unwrap());
        let valid_data_end_page = u64::from_le_bytes(raw[0x18..0x20].try_into().unwrap());
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&raw[0x20..0x30]);
        let root_hfs0_offset = u64::from_le_bytes(raw[0x30..0x38].try_into().unwrap());
        let root_hfs0_header_size = u64::from_le_bytes(raw[0x38..0x40].try_into().unwrap());
        let mut root_hfs0_sha256 = [0u8; 32];
        root_hfs0_sha256.copy_from_slice(&raw[0x40..0x60]);

        let root_header_end = root_hfs0_offset
            .checked_add(root_hfs0_header_size)
            .ok_or_else(|| "XCI root HFS0 header range overflow".to_string())?;
        if root_header_end > total_len {
            return Err(format!(
                "XCI root HFS0 header (0x{root_hfs0_offset:X}..0x{root_header_end:X}) exceeds file size 0x{total_len:X}"
            ));
        }

        let root_span = total_len
            .checked_sub(root_hfs0_offset)
            .ok_or_else(|| "XCI root HFS0 offset exceeds file size".to_string())?;
        let root_sub = SubReader::new(&mut reader, root_hfs0_offset, root_span)
            .map_err(|e| format!("Failed to open XCI root HFS0 region: {e}"))?;
        let root_hfs0 = Hfs0::open(root_sub)?;
        let root_entries = root_hfs0.entries().to_vec();

        Ok(Self {
            reader,
            header: XciHeader {
                rom_area_start_page,
                backup_area_start_page,
                title_kek_index,
                kek_index,
                rom_size,
                card_header_version,
                flags,
                package_id,
                valid_data_end_page,
                iv,
                root_hfs0_offset,
                root_hfs0_header_size,
                root_hfs0_sha256,
            },
            root_entries,
        })
    }

    pub fn header(&self) -> &XciHeader {
        &self.header
    }

    /// Root HFS0 partition entries (typically `update`, `normal`, `secure`, and optionally `logo`).
    pub fn root_entries(&self) -> &[Hfs0Entry] {
        &self.root_entries
    }

    /// Verify the root HFS0 header SHA-256 stored at `0x140..0x160` of the XCI header.
    pub fn verify_root_header(&mut self) -> Result<bool, String> {
        self.reader
            .seek(SeekFrom::Start(self.header.root_hfs0_offset))
            .map_err(|e| format!("Failed to seek to XCI root HFS0: {e}"))?;
        verify_sha256_reader(
            &mut self.reader,
            self.header.root_hfs0_header_size,
            &self.header.root_hfs0_sha256,
        )
        .map_err(|e| format!("Failed to verify XCI root HFS0 header: {e}"))
    }

    fn partition_bounds(&self, name: &str) -> Result<(u64, u64), String> {
        let entry = self
            .root_entries
            .iter()
            .find(|e| e.name == name)
            .ok_or_else(|| format!("XCI partition not found: {name:?}"))?;
        let abs_offset = self
            .header
            .root_hfs0_offset
            .checked_add(entry.abs_offset)
            .ok_or_else(|| format!("XCI partition {name:?} offset overflow"))?;
        Ok((abs_offset, entry.size))
    }

    /// Open a named XCI partition (`"secure"`, `"update"`, `"normal"`, `"logo"`) as an `Hfs0`.
    pub fn partition(&mut self, name: &str) -> Result<Hfs0<SubReader<&mut R>>, String> {
        let (abs_offset, size) = self.partition_bounds(name)?;
        let sub = SubReader::new(&mut self.reader, abs_offset, size)
            .map_err(|e| format!("Failed to open XCI partition {name:?}: {e}"))?;
        Hfs0::open(sub)
    }

    /// Consume `self` and open a named XCI partition as an owned `Hfs0<SubReader<R>>`.
    pub fn into_partition(self, name: &str) -> Result<Hfs0<SubReader<R>>, String> {
        let (abs_offset, size) = self.partition_bounds(name)?;
        let sub = SubReader::new(self.reader, abs_offset, size)
            .map_err(|e| format!("Failed to open XCI partition {name:?}: {e}"))?;
        Hfs0::open(sub)
    }

    pub fn into_inner(self) -> R {
        self.reader
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read};

    use crate::switch::crypto::sha256_bytes;
    use crate::switch::pfs::test_helpers::build_hfs0;

    use super::*;

    fn build_synthetic_xci() -> Vec<u8> {
        let secure_hfs0 = build_hfs0(&[("game.nca", b"secure-nca-data", None)]);
        let update_hfs0 = build_hfs0(&[("fw.nca", b"update-fw-data", None)]);
        let root_hfs0 = build_hfs0(&[
            ("update", &update_hfs0, Some(0x20)),
            ("secure", &secure_hfs0, Some(0x20)),
        ]);

        // Root HFS0 header size = 0x10 + 2 * 0x40 + str_table_size.
        let str_table_size = u32::from_le_bytes(root_hfs0[8..12].try_into().unwrap()) as usize;
        let root_header_size = 0x10 + 2 * 0x40 + str_table_size;
        let root_header_hash = sha256_bytes(&root_hfs0[..root_header_size]);

        let root_offset: u64 = 0x200;
        let mut xci = vec![0u8; root_offset as usize];
        xci[0x100..0x104].copy_from_slice(b"HEAD");
        xci[0x10E] = 0; // card_header_version
        xci[0x10F] = 0; // flags
        xci[0x110..0x118].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        xci[0x130..0x138].copy_from_slice(&root_offset.to_le_bytes());
        xci[0x138..0x140].copy_from_slice(&(root_header_size as u64).to_le_bytes());
        xci[0x140..0x160].copy_from_slice(&root_header_hash);
        xci.extend_from_slice(&root_hfs0);
        xci
    }

    #[test]
    fn test_xci_open_verify_and_read_partitions() {
        let raw = build_synthetic_xci();
        let mut xci = Xci::open(Cursor::new(raw.clone())).unwrap();
        assert_eq!(xci.header().package_id, 0x1122_3344_5566_7788);
        assert!(xci.verify_root_header().unwrap());
        assert_eq!(xci.root_entries().len(), 2);

        let mut secure = xci.partition("secure").unwrap();
        assert_eq!(secure.entries().len(), 1);
        assert_eq!(secure.entries()[0].name, "game.nca");
        assert!(secure.verify_entry(0).unwrap());

        let mut buf = Vec::new();
        secure
            .open_entry("game.nca")
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, b"secure-nca-data");

        // Corrupt a byte in the root HFS0 header -> verify_root_header returns false.
        let mut bad = raw;
        bad[0x204] ^= 0x00; // keep file_count valid; flip reserved byte at 0x20C
        bad[0x20C] ^= 0xFF;
        let mut xci_bad = Xci::open(Cursor::new(bad)).unwrap();
        assert!(!xci_bad.verify_root_header().unwrap());
    }
}
