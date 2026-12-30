use std::fs;
use std::path::Path;

use crate::switch::io::{BoolErr, StrErr, cstr, le_u32};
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
            _ => Err(format!("Unsupported ES cert key type: {v}")),
        }
    }
    pub fn label(self) -> &'static str {
        ["RSA-4096", "RSA-2048", "ECDSA"][self as usize]
    }
    fn body_size(self) -> usize {
        [0x238, 0x138, 0x78][self as usize]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub sig_type: TicketSigType,
    pub issuer: String,
    pub key_type: CertKeyType,
    pub name: String,
    pub expiration: u32,
    pub total_size: usize,
}

pub fn parse_cert_chain(data: &[u8]) -> Result<Vec<Certificate>, String> {
    (!data.is_empty()).or_err("Empty certificate chain")?;
    let (mut certs, mut pos) = (Vec::new(), 0usize);
    while pos < data.len() {
        let rem = &data[pos..];
        (rem.len() >= 4).or_err("Truncated certificate")?;
        let sig_type = TicketSigType::from_u32(le_u32(rem, 0))?;
        let hdr_ofs = sig_type.data_offset();
        let meta_end = hdr_ofs.checked_add(0x88).ctx("Cert offset overflow")?;
        (rem.len() >= meta_end).or_err("Truncated cert header")?;
        let body = &rem[hdr_ofs..];
        let key_type = CertKeyType::from_u32(le_u32(body, 0x40))?;
        let total_size = meta_end
            .checked_add(key_type.body_size())
            .ctx("Cert size overflow")?;
        (rem.len() >= total_size).or_err("Truncated cert body")?;
        certs.push(Certificate {
            sig_type,
            issuer: cstr(&body[0..0x40]),
            key_type,
            name: cstr(&body[0x44..0x84]),
            expiration: le_u32(body, 0x84),
            total_size,
        });
        pos += total_size;
    }
    Ok(certs)
}

pub fn parse_cert_chain_file(path: &Path) -> Result<Vec<Certificate>, String> {
    parse_cert_chain(&fs::read(path).ctx("read cert")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(st: u32, iss: &str, kt: u32, nm: &str) -> Vec<u8> {
        let (s, k) = (
            TicketSigType::from_u32(st).unwrap(),
            CertKeyType::from_u32(kt).unwrap(),
        );
        let b = s.data_offset();
        let mut o = vec![0u8; b + 0x88 + k.body_size()];
        o[..4].copy_from_slice(&st.to_le_bytes());
        o[b..b + iss.len()].copy_from_slice(iss.as_bytes());
        o[b + 0x40..b + 0x44].copy_from_slice(&kt.to_le_bytes());
        o[b + 0x44..b + 0x44 + nm.len()].copy_from_slice(nm.as_bytes());
        o
    }

    #[test]
    fn test_parse_cert_chain() {
        let blob = [
            mk(0x01_0003, "Root", 1, "CA00000003"),
            mk(0x01_0004, "Root-CA00000003", 1, "XS00000020"),
        ]
        .concat();
        let c = parse_cert_chain(&blob).unwrap();
        assert_eq!(
            (
                c.len(),
                c[0].name.as_str(),
                c[1].issuer.as_str(),
                c[1].name.as_str()
            ),
            (2, "CA00000003", "Root-CA00000003", "XS00000020")
        );
    }
}
