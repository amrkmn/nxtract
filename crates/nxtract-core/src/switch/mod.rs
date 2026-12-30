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
        [
            "PFS0", "HFS0", "XCI", "NUP", "NPDM", "NSO0", "NRO0", "INI1", "KIP1", "PK11", "PK21",
            "NAX0", "SAVE", "RomFS", "NACP", "CERT", "TIK", "CNMT", "NCA", "Unknown",
        ][self as usize]
    }
}

pub fn detect_format<R: Read + Seek>(reader: &mut R) -> stdio::Result<FormatKind> {
    let (orig, len) = (reader.stream_position()?, io::stream_len(reader)?);
    let mut magic_at = |offset: u64| -> stdio::Result<Option<[u8; 4]>> {
        if len < offset + 4 {
            return Ok(None);
        }
        let mut magic = [0u8; 4];
        io::read_exact_at(reader, offset, &mut magic)?;
        Ok(Some(magic))
    };
    let mut kind = match magic_at(0)?.as_ref() {
        Some(b"PFS0") => FormatKind::Pfs0,
        Some(b"HFS0") => FormatKind::Hfs0,
        Some(b"NUP\x01") => FormatKind::Nup,
        Some(b"META") => FormatKind::Npdm,
        Some(b"NSO0") => FormatKind::Nso0,
        Some(b"INI1") => FormatKind::Ini1,
        Some(b"KIP1") => FormatKind::Kip1,
        Some(b"PK11") => FormatKind::Pk11,
        _ => FormatKind::Unknown,
    };
    for (offset, expected, detected) in [
        (0x10, *b"NRO0", FormatKind::Nro0),
        (0x20, *b"NAX0", FormatKind::Nax0),
        (0x100, *b"HEAD", FormatKind::Xci),
        (0x100, *b"DISF", FormatKind::Save),
        (0x150, *b"PK21", FormatKind::Pk21),
    ] {
        if kind == FormatKind::Unknown && magic_at(offset)? == Some(expected) {
            kind = detected;
        }
    }
    if kind == FormatKind::Unknown && len >= 0x50 {
        let mut hdr = [0u8; 8];
        io::read_exact_at(reader, 0, &mut hdr)?;
        if u64::from_le_bytes(hdr) == 0x50 {
            kind = FormatKind::RomFs;
        }
    }
    reader.seek(SeekFrom::Start(orig))?;
    Ok(kind)
}

pub fn detect_format_with_path<R: Read + Seek>(
    reader: &mut R,
    path: &Path,
) -> stdio::Result<FormatKind> {
    let kind = detect_format(reader)?;
    if kind != FormatKind::Unknown {
        return Ok(kind);
    }
    let ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase);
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
