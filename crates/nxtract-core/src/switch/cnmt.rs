use std::fs;
use std::path::Path;

use crate::switch::io::{BoolErr, StrErr, hex_lower, le_u16, le_u32, le_u64};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentMetaType {
    SystemProgram,
    SystemData,
    SystemUpdate,
    BootImagePackage,
    BootImagePackageSafe,
    Application,
    Patch,
    AddOnContent,
    Delta,
    DataPatch,
    Unknown(u8),
}

impl ContentMetaType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0x01 => Self::SystemProgram,
            0x02 => Self::SystemData,
            0x03 => Self::SystemUpdate,
            0x04 => Self::BootImagePackage,
            0x05 => Self::BootImagePackageSafe,
            0x80 => Self::Application,
            0x81 => Self::Patch,
            0x82 => Self::AddOnContent,
            0x83 => Self::Delta,
            0x84 => Self::DataPatch,
            _ => Self::Unknown(v),
        }
    }
    pub fn as_u8(self) -> u8 {
        match self {
            Self::SystemProgram => 0x01,
            Self::SystemData => 0x02,
            Self::SystemUpdate => 0x03,
            Self::BootImagePackage => 0x04,
            Self::BootImagePackageSafe => 0x05,
            Self::Application => 0x80,
            Self::Patch => 0x81,
            Self::AddOnContent => 0x82,
            Self::Delta => 0x83,
            Self::DataPatch => 0x84,
            Self::Unknown(v) => v,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::SystemProgram => "SystemProgram",
            Self::SystemData => "SystemData",
            Self::SystemUpdate => "SystemUpdate",
            Self::BootImagePackage => "BootImagePackage",
            Self::BootImagePackageSafe => "BootImagePackageSafe",
            Self::Application => "Application",
            Self::Patch => "Patch",
            Self::AddOnContent => "AddOnContent",
            Self::Delta => "Delta",
            Self::DataPatch => "DataPatch",
            Self::Unknown(_) => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    Meta,
    Program,
    Data,
    Control,
    HtmlDocument,
    LegalInformation,
    DeltaFragment,
    Unknown(u8),
}

impl ContentType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Meta,
            1 => Self::Program,
            2 => Self::Data,
            3 => Self::Control,
            4 => Self::HtmlDocument,
            5 => Self::LegalInformation,
            6 => Self::DeltaFragment,
            _ => Self::Unknown(v),
        }
    }
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Meta => 0,
            Self::Program => 1,
            Self::Data => 2,
            Self::Control => 3,
            Self::HtmlDocument => 4,
            Self::LegalInformation => 5,
            Self::DeltaFragment => 6,
            Self::Unknown(v) => v,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Meta => "Meta",
            Self::Program => "Program",
            Self::Data => "Data",
            Self::Control => "Control",
            Self::HtmlDocument => "HtmlDocument",
            Self::LegalInformation => "LegalInformation",
            Self::DeltaFragment => "DeltaFragment",
            Self::Unknown(_) => "Unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CnmtContentEntry {
    pub hash: [u8; 32],
    pub content_id: [u8; 16],
    pub size: u64,
    pub content_type: ContentType,
    pub id_offset: u8,
}

impl CnmtContentEntry {
    pub fn content_id_hex(&self) -> String {
        hex_lower(&self.content_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cnmt {
    pub title_id: u64,
    pub version: u32,
    pub meta_type: ContentMetaType,
    pub extended_header_size: u16,
    pub content_count: u16,
    pub content_meta_count: u16,
    pub attributes: u8,
    pub storage_id: u8,
    pub content_install_type: u8,
    pub required_download_system_version: u32,
    pub application_id: Option<u64>,
    pub contents: Vec<CnmtContentEntry>,
}

impl Cnmt {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        (data.len() >= 0x20).or_err("Truncated CNMT header")?;
        let (title_id, version, meta_type) = (
            le_u64(data, 0),
            le_u32(data, 8),
            ContentMetaType::from_u8(data[0x0C]),
        );
        let (extended_header_size, content_count, content_meta_count) =
            (le_u16(data, 0x0E), le_u16(data, 0x10), le_u16(data, 0x12));
        let (extra, count) = (
            usize::from(extended_header_size),
            usize::from(content_count),
        );
        let start = 0x20usize.checked_add(extra).ctx("CNMT ext overflow")?;
        let end = start
            .checked_add(count.checked_mul(0x38).ctx("CNMT tbl overflow")?)
            .ctx("CNMT end overflow")?;
        (end <= data.len()).or_err("Truncated CNMT content list")?;

        let application_id = match meta_type {
            ContentMetaType::Application => Some(title_id),
            ContentMetaType::Patch | ContentMetaType::AddOnContent | ContentMetaType::Delta => {
                (extra >= 8).or_err("CNMT missing application_id")?;
                Some(le_u64(data, 0x20))
            }
            ContentMetaType::DataPatch => {
                (extra >= 16).or_err("CNMT DataPatch missing application_id")?;
                Some(le_u64(data, 0x28))
            }
            _ => None,
        };
        let contents = (0..count)
            .map(|idx| {
                let offset = start + idx * 0x38;
                let mut size_bytes = [0u8; 8];
                size_bytes[..6].copy_from_slice(&data[offset + 0x30..offset + 0x36]);
                CnmtContentEntry {
                    hash: data[offset..offset + 0x20].try_into().unwrap(),
                    content_id: data[offset + 0x20..offset + 0x30].try_into().unwrap(),
                    size: u64::from_le_bytes(size_bytes),
                    content_type: ContentType::from_u8(data[offset + 0x36]),
                    id_offset: data[offset + 0x37],
                }
            })
            .collect();

        Ok(Self {
            title_id,
            version,
            meta_type,
            extended_header_size,
            content_count,
            content_meta_count,
            attributes: data[0x14],
            storage_id: data[0x15],
            content_install_type: data[0x16],
            required_download_system_version: le_u32(data, 0x18),
            application_id,
            contents,
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        Self::parse(&fs::read(path).ctx("read CNMT")?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_cnmt(tid: u64, ver: u32, mt: u8, ext: &[u8], es: &[([u8; 16], u64, u8, u8)]) -> Vec<u8> {
        let mut o = vec![0u8; 0x20];
        o[..8].copy_from_slice(&tid.to_le_bytes());
        o[8..12].copy_from_slice(&ver.to_le_bytes());
        o[12] = mt;
        o[14..16].copy_from_slice(&(ext.len() as u16).to_le_bytes());
        o[16..18].copy_from_slice(&(es.len() as u16).to_le_bytes());
        o.extend_from_slice(ext);
        for &(cid, sz, ct, id_o) in es {
            o.extend_from_slice(&[0; 32]);
            o.extend_from_slice(&cid);
            o.extend_from_slice(&sz.to_le_bytes()[..6]);
            o.extend_from_slice(&[ct, id_o]);
        }
        o
    }

    #[test]
    fn test_cnmt_parse_all_types() {
        let app = Cnmt::parse(&mk_cnmt(
            0x0100_0000_0001_0000,
            0,
            0x80,
            &[0; 16],
            &[([1; 16], 0x1_0000_0000, 1, 0)],
        ))
        .unwrap();
        assert_eq!(
            (
                app.meta_type,
                app.application_id,
                app.contents[0].size,
                app.contents[0].content_type
            ),
            (
                ContentMetaType::Application,
                Some(0x0100_0000_0001_0000),
                0x1_0000_0000,
                ContentType::Program
            )
        );
        assert_eq!(app.contents[0].content_id_hex(), "01".repeat(16));

        let mut pe = vec![0u8; 16];
        pe[..8].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());
        assert_eq!(
            Cnmt::parse(&mk_cnmt(0x0100_0000_0001_0800, 65536, 0x81, &pe, &[]))
                .unwrap()
                .application_id,
            Some(0x0100_0000_0001_0000)
        );
        assert_eq!(
            Cnmt::parse(&mk_cnmt(1, 1, 1, &[], &[]))
                .unwrap()
                .application_id,
            None
        );
        let mut dp = vec![0u8; 24];
        dp[8..16].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());
        assert_eq!(
            Cnmt::parse(&mk_cnmt(0x0100_0000_0001_1800, 65536, 0x84, &dp, &[]))
                .unwrap()
                .application_id,
            Some(0x0100_0000_0001_0000)
        );
    }
}
