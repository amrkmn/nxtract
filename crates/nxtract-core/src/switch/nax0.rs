use std::fmt;
use std::io::{Read, Seek, SeekFrom};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::switch::crypto::{aes_ecb_decrypt_block, decrypt_xts_switch};
use crate::switch::io::{BoolErr, StrErr, le_u64, read_exact_at, stream_len};

type HmacSha256 = Hmac<Sha256>;

pub const NAX0_MAGIC: &[u8; 4] = b"NAX0";
pub const NAX0_HEADER_SIZE: usize = 0x4000;
pub const NAX0_SECTOR_SIZE: usize = 0x4000;

#[derive(Clone)]
pub struct Nax0Header {
    pub hmac: [u8; 32],
    encrypted_keys: [u8; 32],
    pub content_size: u64,
}

impl fmt::Debug for Nax0Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Nax0Header")
            .field("content_size", &self.content_size)
            .field("encrypted_keys", &"<redacted>")
            .finish()
    }
}

fn hmac256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC key");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

impl Nax0Header {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        (data.len() >= 0x60).or_err("Truncated NAX0 header")?;
        (&data[0x20..0x24] == NAX0_MAGIC).or_err("Invalid NAX0 magic")?;
        Ok(Self {
            hmac: data[0..0x20].try_into().unwrap(),
            encrypted_keys: data[0x28..0x48].try_into().unwrap(),
            content_size: le_u64(data, 0x48),
        })
    }

    pub fn decrypt_xts_key(
        &self,
        sd_key: &[u8; 32],
        sd_path: &str,
        raw_hdr: &[u8; 0x40],
    ) -> Result<[u8; 32], String> {
        let kek: [u8; 16] = hmac256(&sd_key[..16], sd_path.as_bytes())[..16]
            .try_into()
            .unwrap();
        let mut xts = self.encrypted_keys;
        aes_ecb_decrypt_block(&kek, (&mut xts[..16]).try_into().unwrap());
        aes_ecb_decrypt_block(&kek, (&mut xts[16..]).try_into().unwrap());
        let mut check = *raw_hdr;
        check[0x08..0x28].copy_from_slice(&xts);
        (hmac256(&sd_key[16..], &check) == self.hmac).or_err("NAX0 header HMAC mismatch")?;
        Ok(xts)
    }
}

pub fn decrypt_nax0_payload<R: Read + Seek, W: std::io::Write>(
    reader: &mut R,
    hdr: &Nax0Header,
    xts_key: &[u8; 32],
    writer: &mut W,
) -> Result<u64, String> {
    let total = stream_len(reader).ctx("NAX0 len")?;
    let end = (NAX0_HEADER_SIZE as u64)
        .checked_add(hdr.content_size)
        .ctx("NAX0 overflow")?;
    (end <= total).or_err("NAX0 content_size exceeds file")?;
    reader
        .seek(SeekFrom::Start(NAX0_HEADER_SIZE as u64))
        .ctx("seek NAX0")?;
    let (mut remaining, mut sector, mut written) = (hdr.content_size, 0u64, 0u64);
    let mut buf = vec![0u8; NAX0_SECTOR_SIZE];
    while remaining > 0 {
        let to_write = (NAX0_SECTOR_SIZE as u64).min(remaining) as usize;
        let read_len = to_write
            .next_multiple_of(16)
            .min((total - NAX0_HEADER_SIZE as u64 - written) as usize);
        buf.fill(0);
        read_exact_at(
            reader,
            NAX0_HEADER_SIZE as u64 + sector * NAX0_SECTOR_SIZE as u64,
            &mut buf[..read_len],
        )
        .ctx("read NAX0")?;
        decrypt_xts_switch(xts_key, sector, NAX0_SECTOR_SIZE, &mut buf)?;
        writer.write_all(&buf[..to_write]).ctx("write NAX0")?;
        remaining -= to_write as u64;
        written += to_write as u64;
        sector += 1;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::switch::crypto::{aes_ecb_encrypt_block, encrypt_xts_switch};
    use std::io::Cursor;

    #[test]
    fn test_nax0_header_verify_and_decrypt_payload() {
        let (sd_key, sd_path, xts, pl) = (
            [0x5Au8; 32],
            "/registered/00000001/test.nca",
            [0x33u8; 32],
            b"decrypted-sd-card-nca-payload",
        );
        let kek: [u8; 16] = hmac256(&sd_key[..16], sd_path.as_bytes())[..16]
            .try_into()
            .unwrap();
        let mut ek = xts;
        aes_ecb_encrypt_block(&kek, (&mut ek[..16]).try_into().unwrap());
        aes_ecb_encrypt_block(&kek, (&mut ek[16..]).try_into().unwrap());
        let mut raw = vec![0u8; NAX0_HEADER_SIZE + NAX0_SECTOR_SIZE];
        raw[0x20..0x24].copy_from_slice(NAX0_MAGIC);
        raw[0x28..0x48].copy_from_slice(&xts);
        raw[0x48..0x50].copy_from_slice(&(pl.len() as u64).to_le_bytes());
        let mac = hmac256(&sd_key[16..], &raw[0x20..0x60]);
        raw[..0x20].copy_from_slice(&mac);
        raw[0x28..0x48].copy_from_slice(&ek);
        raw[NAX0_HEADER_SIZE..NAX0_HEADER_SIZE + pl.len()].copy_from_slice(pl);
        encrypt_xts_switch(&xts, 0, NAX0_SECTOR_SIZE, &mut raw[NAX0_HEADER_SIZE..]).unwrap();

        let h = Nax0Header::parse(&raw).unwrap();
        let dk = h
            .decrypt_xts_key(&sd_key, sd_path, raw[0x20..0x60].try_into().unwrap())
            .unwrap();
        assert_eq!(dk, xts);
        let mut out = Vec::new();
        assert_eq!(
            decrypt_nax0_payload(&mut Cursor::new(raw), &h, &dk, &mut out).unwrap(),
            pl.len() as u64
        );
        assert_eq!(out, pl);
    }
}
