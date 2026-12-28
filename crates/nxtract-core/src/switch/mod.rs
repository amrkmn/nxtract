pub mod bktr;
pub mod cert;
pub mod cnmt;
pub mod crypto;
pub mod exec;
pub mod extract;
pub mod firmware;
pub mod io;
pub mod keys;
pub mod nacp;
pub mod nax0;
pub mod nca;
pub mod npdm;
pub mod pfs;
pub mod romfs;
pub mod save;
pub mod ticket;
pub mod xci;

use std::io::{self as stdio, Read, Seek, SeekFrom};
use std::path::Path;

/// Detected Switch / Switch 2 format based on magic bytes (and extension fallback).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatKind {
    Pfs0,
    Hfs0,
    Xci,
    Nup,
    Npdm,
    Nso0,
    Nro0,
    Ini1,
    Kip1,
    Pk11,
    Pk21,
    Nax0,
    Save,
    RomFs,
    Nacp,
    Cert,
    Tik,
    Cnmt,
    Nca,
    Unknown,
}

impl FormatKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pfs0 => "PFS0",
            Self::Hfs0 => "HFS0",
            Self::Xci => "XCI",
            Self::Nup => "NUP",
            Self::Npdm => "NPDM",
            Self::Nso0 => "NSO0",
            Self::Nro0 => "NRO0",
            Self::Ini1 => "INI1",
            Self::Kip1 => "KIP1",
            Self::Pk11 => "PK11",
            Self::Pk21 => "PK21",
            Self::Nax0 => "NAX0",
            Self::Save => "SAVE",
            Self::RomFs => "RomFS",
            Self::Nacp => "NACP",
            Self::Cert => "CERT",
            Self::Tik => "TIK",
            Self::Cnmt => "CNMT",
            Self::Nca => "NCA",
            Self::Unknown => "Unknown",
        }
    }
}

/// Inspect magic bytes to identify a container/asset format, preserving stream position.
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
            b"META" => FormatKind::Npdm,
            b"NSO0" => FormatKind::Nso0,
            b"INI1" => FormatKind::Ini1,
            b"KIP1" => FormatKind::Kip1,
            b"PK11" => FormatKind::Pk11,
            _ => FormatKind::Unknown,
        };
    }

    if kind == FormatKind::Unknown && len >= 0x14 {
        let mut nro_magic = [0u8; 4];
        reader.seek(SeekFrom::Start(0x10))?;
        reader.read_exact(&mut nro_magic)?;
        if &nro_magic == b"NRO0" {
            kind = FormatKind::Nro0;
        }
    }

    if kind == FormatKind::Unknown && len >= 0x24 {
        let mut nax_magic = [0u8; 4];
        reader.seek(SeekFrom::Start(0x20))?;
        reader.read_exact(&mut nax_magic)?;
        if &nax_magic == b"NAX0" {
            kind = FormatKind::Nax0;
        }
    }

    if kind == FormatKind::Unknown && len >= 0x104 {
        let mut xci_magic = [0u8; 4];
        reader.seek(SeekFrom::Start(0x100))?;
        reader.read_exact(&mut xci_magic)?;
        match &xci_magic {
            b"HEAD" => kind = FormatKind::Xci,
            b"DISF" => kind = FormatKind::Save,
            _ => {}
        }
    }

    if kind == FormatKind::Unknown && len >= 0x154 {
        let mut pk21_magic = [0u8; 4];
        reader.seek(SeekFrom::Start(0x150))?;
        reader.read_exact(&mut pk21_magic)?;
        if &pk21_magic == b"PK21" {
            kind = FormatKind::Pk21;
        }
    }

    if kind == FormatKind::Unknown && len >= 0x50 {
        let mut hdr_sz = [0u8; 8];
        reader.seek(SeekFrom::Start(0))?;
        reader.read_exact(&mut hdr_sz)?;
        if u64::from_le_bytes(hdr_sz) == 0x50 {
            kind = FormatKind::RomFs;
        }
    }

    reader.seek(SeekFrom::Start(orig))?;
    Ok(kind)
}

/// Detect format using magic bytes first, falling back to file extension for headerless/encrypted formats.
pub fn detect_format_with_path<R: Read + Seek>(
    reader: &mut R,
    path: &Path,
) -> stdio::Result<FormatKind> {
    let by_magic = detect_format(reader)?;
    if by_magic != FormatKind::Unknown {
        return Ok(by_magic);
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    Ok(match ext.as_deref() {
        Some("nacp") => FormatKind::Nacp,
        Some("cert") => FormatKind::Cert,
        Some("tik") => FormatKind::Tik,
        Some("cnmt") => FormatKind::Cnmt,
        Some("nca") => FormatKind::Nca,
        Some("romfs") => FormatKind::RomFs,
        _ => FormatKind::Unknown,
    })
}
