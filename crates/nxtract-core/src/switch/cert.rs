use std::fs;
use std::path::Path;

use crate::switch::ticket::TicketSigType;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertKeyType {
    Rsa4096 = 0,
    Rsa2048 = 1,
    Ecdsa = 2,
}

impl CertKeyType {
    fn from_u32(v: u32) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Rsa4096),
            1 => Ok(Self::Rsa2048),
            2 => Ok(Self::Ecdsa),
            other => Err(format!("Unsupported ES certificate key type: {other}")),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Rsa4096 => "RSA-4096",
            Self::Rsa2048 => "RSA-2048",
            Self::Ecdsa => "ECDSA",
        }
    }

    /// Size of the public-key + trailing padding body after the `0x88`-byte cert header.
    fn body_size(self) -> usize {
        match self {
            Self::Rsa4096 => 0x200 + 0x04 + 0x34,
            Self::Rsa2048 => 0x100 + 0x04 + 0x34,
            Self::Ecdsa => 0x3C + 0x3C,
        }
    }
}

/// Parsed Nintendo Switch ES certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub sig_type: TicketSigType,
    pub issuer: String,
    pub key_type: CertKeyType,
    pub name: String,
    pub expiration: u32,
    pub total_size: usize,
}

fn read_cstr_slice(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

/// Parse one or more concatenated ES certificates from a `.cert` blob.
pub fn parse_cert_chain(data: &[u8]) -> Result<Vec<Certificate>, String> {
    if data.is_empty() {
        return Err("Empty certificate chain".to_string());
    }
    let mut certs = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        let rem = &data[pos..];
        if rem.len() < 4 {
            return Err(format!(
                "Truncated certificate at offset 0x{pos:X} ({} trailing bytes)",
                rem.len()
            ));
        }
        let sig_type = TicketSigType::from_u32(u32::from_le_bytes(rem[0..4].try_into().unwrap()))?;
        let hdr_ofs = sig_type.data_offset();
        let meta_end = hdr_ofs
            .checked_add(0x88)
            .ok_or_else(|| "Certificate header offset overflow".to_string())?;
        if rem.len() < meta_end {
            return Err(format!("Truncated certificate header at offset 0x{pos:X}"));
        }

        let body = &rem[hdr_ofs..];
        let issuer = read_cstr_slice(&body[0x00..0x40]);
        let key_type =
            CertKeyType::from_u32(u32::from_le_bytes(body[0x40..0x44].try_into().unwrap()))?;
        let name = read_cstr_slice(&body[0x44..0x84]);
        let expiration = u32::from_le_bytes(body[0x84..0x88].try_into().unwrap());

        let total_size = meta_end
            .checked_add(key_type.body_size())
            .ok_or_else(|| "Certificate size overflow".to_string())?;
        if rem.len() < total_size {
            return Err(format!(
                "Truncated certificate body for {name:?} at offset 0x{pos:X}: need 0x{total_size:X} bytes, got 0x{:X}",
                rem.len()
            ));
        }

        certs.push(Certificate {
            sig_type,
            issuer,
            key_type,
            name,
            expiration,
            total_size,
        });
        pos += total_size;
    }

    Ok(certs)
}

pub fn parse_cert_chain_file(path: &Path) -> Result<Vec<Certificate>, String> {
    let data = fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    parse_cert_chain(&data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_cert(sig_type: u32, issuer: &str, key_type: u32, name: &str) -> Vec<u8> {
        let st = TicketSigType::from_u32(sig_type).unwrap();
        let kt = CertKeyType::from_u32(key_type).unwrap();
        let base = st.data_offset();
        let mut out = vec![0u8; base + 0x88 + kt.body_size()];
        out[0..4].copy_from_slice(&sig_type.to_le_bytes());
        out[base..base + issuer.len()].copy_from_slice(issuer.as_bytes());
        out[base + 0x40..base + 0x44].copy_from_slice(&key_type.to_le_bytes());
        out[base + 0x44..base + 0x44 + name.len()].copy_from_slice(name.as_bytes());
        out
    }

    #[test]
    fn test_parse_cert_chain() {
        let mut blob = build_cert(0x01_0003, "Root", 1, "CA00000003");
        blob.extend_from_slice(&build_cert(0x01_0004, "Root-CA00000003", 1, "XS00000020"));
        let certs = parse_cert_chain(&blob).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].name, "CA00000003");
        assert_eq!(certs[1].issuer, "Root-CA00000003");
        assert_eq!(certs[1].name, "XS00000020");
    }
}
