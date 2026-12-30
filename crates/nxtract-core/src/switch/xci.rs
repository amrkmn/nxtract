use std::io::{Read, Seek, SeekFrom};

use crate::switch::crypto::verify_sha256_reader;
use crate::switch::io::{Bin, BoolErr, StrErr, SubReader, read_exact_at, stream_len};
use crate::switch::pfs::{Hfs0, Hfs0Entry};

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

#[derive(Debug)]
pub struct Xci<R> {
    reader: R,
    header: XciHeader,
    root_entries: Vec<Hfs0Entry>,
}

impl<R: Read + Seek> Xci<R> {
    pub fn open(mut reader: R) -> Result<Self, String> {
        let total = stream_len(&mut reader).ctx("XCI len")?;
        (total >= 0x200).or_err("XCI too small")?;
        let mut raw = [0u8; 0x100];
        read_exact_at(&mut reader, 0x100, &mut raw).ctx("read XCI HEAD")?;
        let mut bin = Bin::new(&raw);
        bin.magic(b"HEAD", "Invalid XCI magic")?;
        let (rom_area_start_page, backup_area_start_page) = (bin.u32()?, bin.u32()?);
        let (kek_byte, rom_size, card_header_version, flags) =
            (bin.u8()?, bin.u8()?, bin.u8()?, bin.u8()?);
        let (package_id, valid_data_end_page, iv) = (bin.u64()?, bin.u64()?, bin.arr::<16>()?);
        let (root_hfs0_offset, root_hfs0_header_size, root_hfs0_sha256) =
            (bin.u64()?, bin.u64()?, bin.arr::<32>()?);

        let end = root_hfs0_offset
            .checked_add(root_hfs0_header_size)
            .ctx("XCI HFS0 overflow")?;
        (end <= total).or_err("XCI root HFS0 exceeds file")?;
        let root_sub = SubReader::new(&mut reader, root_hfs0_offset, total - root_hfs0_offset)
            .ctx("XCI root HFS0")?;
        let root_entries = Hfs0::open(root_sub)?.entries().to_vec();
        Ok(Self {
            reader,
            header: XciHeader {
                rom_area_start_page,
                backup_area_start_page,
                title_kek_index: kek_byte >> 4,
                kek_index: kek_byte & 0xF,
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
    pub fn root_entries(&self) -> &[Hfs0Entry] {
        &self.root_entries
    }

    pub fn verify_root_header(&mut self) -> Result<bool, String> {
        self.reader
            .seek(SeekFrom::Start(self.header.root_hfs0_offset))
            .ctx("seek XCI root")?;
        verify_sha256_reader(
            &mut self.reader,
            self.header.root_hfs0_header_size,
            &self.header.root_hfs0_sha256,
        )
        .ctx("verify XCI root")
    }

    fn partition_bounds(&self, name: &str) -> Result<(u64, u64), String> {
        let entry = self
            .root_entries
            .iter()
            .find(|entry| entry.name == name)
            .ctx(&format!("XCI partition not found: {name:?}"))?;
        let abs = self
            .header
            .root_hfs0_offset
            .checked_add(entry.abs_offset)
            .ctx("XCI partition overflow")?;
        Ok((abs, entry.size))
    }

    pub fn partition(&mut self, name: &str) -> Result<Hfs0<SubReader<&mut R>>, String> {
        let (abs, size) = self.partition_bounds(name)?;
        Hfs0::open(SubReader::new(&mut self.reader, abs, size).ctx("XCI partition")?)
    }

    pub fn into_partition(self, name: &str) -> Result<Hfs0<SubReader<R>>, String> {
        let (abs, size) = self.partition_bounds(name)?;
        Hfs0::open(SubReader::new(self.reader, abs, size).ctx("XCI partition")?)
    }

    pub fn into_inner(self) -> R {
        self.reader
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::switch::crypto::sha256_bytes;
    use crate::switch::io::le_u32;
    use crate::switch::pfs::test_helpers::build_hfs0;
    use std::io::Cursor;

    #[test]
    fn test_xci_open_verify_and_read_partitions() {
        let sec = build_hfs0(&[("game.nca", b"secure-nca-data", None)]);
        let upd = build_hfs0(&[("fw.nca", b"update-fw-data", None)]);
        let root = build_hfs0(&[("update", &upd, Some(0x20)), ("secure", &sec, Some(0x20))]);
        let rhsz = 0x10 + 2 * 0x40 + le_u32(&root, 8) as usize;
        let mut xci_raw = vec![0u8; 0x200];
        xci_raw[0x100..0x104].copy_from_slice(b"HEAD");
        xci_raw[0x110..0x118].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        xci_raw[0x130..0x138].copy_from_slice(&0x200u64.to_le_bytes());
        xci_raw[0x138..0x140].copy_from_slice(&(rhsz as u64).to_le_bytes());
        xci_raw[0x140..0x160].copy_from_slice(&sha256_bytes(&root[..rhsz]));
        xci_raw.extend_from_slice(&root);

        let mut xci = Xci::open(Cursor::new(xci_raw.clone())).unwrap();
        assert_eq!(
            (xci.header().package_id, xci.root_entries().len()),
            (0x1122_3344_5566_7788, 2)
        );
        assert!(xci.verify_root_header().unwrap());
        let mut sp = xci.partition("secure").unwrap();
        assert!(sp.verify_entry(0).unwrap());
        let mut buf = Vec::new();
        sp.open_entry("game.nca")
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, b"secure-nca-data");

        let mut bad = xci_raw;
        bad[0x20C] ^= 0xFF;
        assert!(
            !Xci::open(Cursor::new(bad))
                .unwrap()
                .verify_root_header()
                .unwrap()
        );
    }
}
