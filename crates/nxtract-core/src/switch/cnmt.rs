use std::fs;
use std::path::Path;

const CNMT_HEADER_SIZE: usize = 0x20;
const CNMT_CONTENT_ENTRY_SIZE: usize = 0x38;

/// Nintendo Switch Content Meta Type (`CNMT` header byte `0x0C`).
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
            other => Self::Unknown(other),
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

/// Content type of an entry inside a CNMT (`0x36`).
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
            other => Self::Unknown(other),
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

/// Parsed Nintendo Switch `.cnmt` (Packaged Content Meta) structure.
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
    /// Target application ID (`title_id` for `Application`; parsed from extended header for
    /// `Patch`, `AddOnContent`, `Delta`, and `DataPatch`).
    pub application_id: Option<u64>,
    pub contents: Vec<CnmtContentEntry>,
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

impl Cnmt {
    /// Parse a `.cnmt` binary from memory.
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < CNMT_HEADER_SIZE {
            return Err(format!(
                "Truncated CNMT header ({} bytes, need at least {CNMT_HEADER_SIZE})",
                data.len()
            ));
        }

        let title_id = u64::from_le_bytes(data[0x00..0x08].try_into().unwrap());
        let version = u32::from_le_bytes(data[0x08..0x0C].try_into().unwrap());
        let meta_type = ContentMetaType::from_u8(data[0x0C]);
        let extended_header_size = u16::from_le_bytes(data[0x0E..0x10].try_into().unwrap());
        let content_count = u16::from_le_bytes(data[0x10..0x12].try_into().unwrap());
        let content_meta_count = u16::from_le_bytes(data[0x12..0x14].try_into().unwrap());
        let attributes = data[0x14];
        let storage_id = data[0x15];
        let content_install_type = data[0x16];
        let required_download_system_version =
            u32::from_le_bytes(data[0x18..0x1C].try_into().unwrap());

        let extra = usize::from(extended_header_size);
        let count = usize::from(content_count);
        let entries_start = CNMT_HEADER_SIZE
            .checked_add(extra)
            .ok_or_else(|| "CNMT extended header size overflow".to_string())?;
        let entries_bytes = count
            .checked_mul(CNMT_CONTENT_ENTRY_SIZE)
            .ok_or_else(|| "CNMT content entry table size overflow".to_string())?;
        let entries_end = entries_start
            .checked_add(entries_bytes)
            .ok_or_else(|| "CNMT content table end overflow".to_string())?;
        if entries_end > data.len() {
            return Err(format!(
                "Truncated CNMT content list: need {entries_end} bytes, got {}",
                data.len()
            ));
        }

        let application_id = match meta_type {
            ContentMetaType::Application => Some(title_id),
            ContentMetaType::Patch | ContentMetaType::AddOnContent | ContentMetaType::Delta => {
                if extra < 8 {
                    return Err(format!(
                        "CNMT ({}) missing application_id in extended header",
                        meta_type.label()
                    ));
                }
                Some(u64::from_le_bytes(data[0x20..0x28].try_into().unwrap()))
            }
            ContentMetaType::DataPatch => {
                if extra < 16 {
                    return Err("CNMT (DataPatch) missing application_id in extended header".into());
                }
                Some(u64::from_le_bytes(data[0x28..0x30].try_into().unwrap()))
            }
            _ => None,
        };

        let mut contents = Vec::with_capacity(count);
        for i in 0..count {
            let off = entries_start + i * CNMT_CONTENT_ENTRY_SIZE;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&data[off..off + 0x20]);
            let mut content_id = [0u8; 16];
            content_id.copy_from_slice(&data[off + 0x20..off + 0x30]);
            let mut size_bytes = [0u8; 8];
            size_bytes[0..6].copy_from_slice(&data[off + 0x30..off + 0x36]);
            let size = u64::from_le_bytes(size_bytes);
            let content_type = ContentType::from_u8(data[off + 0x36]);
            let id_offset = data[off + 0x37];

            contents.push(CnmtContentEntry {
                hash,
                content_id,
                size,
                content_type,
                id_offset,
            });
        }

        Ok(Self {
            title_id,
            version,
            meta_type,
            extended_header_size,
            content_count,
            content_meta_count,
            attributes,
            storage_id,
            content_install_type,
            required_download_system_version,
            application_id,
            contents,
        })
    }

    /// Read and parse a `.cnmt` file from disk.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let data = fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        Self::parse(&data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_cnmt(
        title_id: u64,
        version: u32,
        meta_type: u8,
        ext_hdr: &[u8],
        entries: &[([u8; 16], u64, u8, u8)],
    ) -> Vec<u8> {
        let mut out = vec![0u8; 0x20];
        out[0..8].copy_from_slice(&title_id.to_le_bytes());
        out[8..12].copy_from_slice(&version.to_le_bytes());
        out[12] = meta_type;
        out[14..16].copy_from_slice(&(ext_hdr.len() as u16).to_le_bytes());
        out[16..18].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(ext_hdr);
        for (cid, size, ctype, id_off) in entries {
            out.extend_from_slice(&[0u8; 32]); // hash
            out.extend_from_slice(cid);
            out.extend_from_slice(&size.to_le_bytes()[0..6]);
            out.push(*ctype);
            out.push(*id_off);
        }
        out
    }

    #[test]
    fn test_cnmt_parse_application_patch_and_system_types() {
        let cid = [0x01u8; 16];
        let app_raw = build_cnmt(
            0x0100_0000_0001_0000,
            0,
            0x80,
            &[0u8; 16],
            &[(cid, 0x1_0000_0000, 1, 0)],
        );
        let app = Cnmt::parse(&app_raw).unwrap();
        assert_eq!(app.meta_type, ContentMetaType::Application);
        assert_eq!(app.application_id, Some(0x0100_0000_0001_0000));
        assert_eq!(app.contents.len(), 1);
        assert_eq!(app.contents[0].size, 0x1_0000_0000);
        assert_eq!(app.contents[0].content_type, ContentType::Program);
        assert_eq!(app.contents[0].content_id_hex(), "01".repeat(16));

        let mut patch_ext = vec![0u8; 16];
        patch_ext[0..8].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());
        let patch_raw = build_cnmt(0x0100_0000_0001_0800, 65536, 0x81, &patch_ext, &[]);
        let patch = Cnmt::parse(&patch_raw).unwrap();
        assert_eq!(patch.meta_type, ContentMetaType::Patch);
        assert_eq!(patch.application_id, Some(0x0100_0000_0001_0000));

        // SystemProgram (0x01) and DataPatch (0x84)
        let sys_raw = build_cnmt(0x0100_0000_0000_0001, 1, 0x01, &[], &[]);
        let sys = Cnmt::parse(&sys_raw).unwrap();
        assert_eq!(sys.meta_type, ContentMetaType::SystemProgram);
        assert_eq!(sys.application_id, None);

        let mut dp_ext = vec![0u8; 24];
        dp_ext[8..16].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());
        let dp_raw = build_cnmt(0x0100_0000_0001_1800, 65536, 0x84, &dp_ext, &[]);
        let dp = Cnmt::parse(&dp_raw).unwrap();
        assert_eq!(dp.meta_type, ContentMetaType::DataPatch);
        assert_eq!(dp.application_id, Some(0x0100_0000_0001_0000));
    }
}
