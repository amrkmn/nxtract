pub mod bktr;
pub mod cnmt;
pub mod crypto;
pub mod extract;
pub mod io;
pub mod keys;
pub mod nca;
pub mod pfs;
pub mod romfs;
pub mod ticket;
pub mod xci;

use std::io::{self as stdio, Read, Seek, SeekFrom};

/// Detected Switch / Switch 2 container format based on magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatKind {
    Pfs0,
    Hfs0,
    Xci,
    Nup,
    Unknown,
}

impl FormatKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pfs0 => "PFS0",
            Self::Hfs0 => "HFS0",
            Self::Xci => "XCI",
            Self::Nup => "NUP",
            Self::Unknown => "Unknown",
        }
    }
}

/// Inspect magic bytes to identify a container format, preserving stream position.
pub fn detect_format<R: Read + Seek>(reader: &mut R) -> stdio::Result<FormatKind> {
    let orig = reader.stream_position()?;
    let len = io::stream_len(reader)?;

    let mut kind = FormatKind::Unknown;
    if len >= 4 {
        let mut magic = [0u8; 4];
        reader.seek(SeekFrom::Start(0))?;
        reader.read_exact(&mut magic)?;
        kind = match &magic {
            b"PFS0" => FormatKind::Pfs0,
            b"HFS0" => FormatKind::Hfs0,
            b"NUP\x01" => FormatKind::Nup,
            _ => FormatKind::Unknown,
        };
    }

    if kind == FormatKind::Unknown && len >= 0x104 {
        let mut xci_magic = [0u8; 4];
        reader.seek(SeekFrom::Start(0x100))?;
        reader.read_exact(&mut xci_magic)?;
        if &xci_magic == b"HEAD" {
            kind = FormatKind::Xci;
        }
    }

    reader.seek(SeekFrom::Start(orig))?;
    Ok(kind)
}
