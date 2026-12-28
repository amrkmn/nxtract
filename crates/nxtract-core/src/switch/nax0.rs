use std::fmt;
use std::io::{Read, Seek, SeekFrom};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::switch::crypto::{aes_ecb_decrypt_block, decrypt_xts_switch};
use crate::switch::io::{read_exact_at, stream_len};

type HmacSha256 = Hmac<Sha256>;

pub const NAX0_MAGIC: &[u8; 4] = b"NAX0";
pub const NAX0_HEADER_SIZE: usize = 0x4000;
pub const NAX0_SECTOR_SIZE: usize = 0x4000;

/// Parsed Nintendo Switch SD-card `NAX0` header.
///
/// `Debug` redacts encrypted key material.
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

impl Nax0Header {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < 0x60 {
            return Err(format!("Truncated NAX0 header ({} bytes)", data.len()));
        }
        if &data[0x20..0x24] != NAX0_MAGIC {
            return Err(format!(
                "Invalid NAX0 magic at 0x20: expected NAX0, got {:?}",
                String::from_utf8_lossy(&data[0x20..0x24])
            ));
        }
        let mut hmac = [0u8; 32];
        hmac.copy_from_slice(&data[0x00..0x20]);
        let mut encrypted_keys = [0u8; 32];
        encrypted_keys.copy_from_slice(&data[0x28..0x48]);
        let content_size = u64::from_le_bytes(data[0x48..0x50].try_into().unwrap());
        Ok(Self {
            hmac,
            encrypted_keys,
            content_size,
        })
    }

    /// Derive the 32-byte NAX0 AES-128-XTS content key from the SD card specific key
    /// (`sd_card_nca_key` or `sd_card_save_key`, 32 bytes) and the SD-relative path
    /// (e.g. `"/registered/000000AB/..."`), and verify the header HMAC-SHA256.
    pub fn decrypt_xts_key(
        &self,
        sd_card_key: &[u8; 32],
        sd_relative_path: &str,
        raw_header_0x20_0x60: &[u8; 0x40],
    ) -> Result<[u8; 32], String> {
        // Step 1: Derive 16-byte KEK = HMAC-SHA256(key = sd_card_key[0..16], msg = sd_relative_path)[0..16]
        let mut path_mac =
            <HmacSha256 as Mac>::new_from_slice(&sd_card_key[0..16]).expect("HMAC key");
        path_mac.update(sd_relative_path.as_bytes());
        let path_digest = path_mac.finalize().into_bytes();
        let kek: [u8; 16] = path_digest[0..16].try_into().unwrap();

        // Step 2: Decrypt the two 16-byte XTS keys with AES-128-ECB.
        let mut k0: [u8; 16] = self.encrypted_keys[0..16].try_into().unwrap();
        let mut k1: [u8; 16] = self.encrypted_keys[16..32].try_into().unwrap();
        aes_ecb_decrypt_block(&kek, &mut k0);
        aes_ecb_decrypt_block(&kek, &mut k1);

        // Step 3: Verify header HMAC-SHA256 over bytes 0x20..0x60 (with decrypted keys in 0x28..0x48).
        let mut check_buf = *raw_header_0x20_0x60;
        check_buf[0x08..0x18].copy_from_slice(&k0);
        check_buf[0x18..0x28].copy_from_slice(&k1);
        let mut verify_mac =
            <HmacSha256 as Mac>::new_from_slice(&sd_card_key[16..32]).expect("HMAC key");
        verify_mac.update(&check_buf);
        let expected_hmac: [u8; 32] = verify_mac.finalize().into_bytes().into();
        if expected_hmac != self.hmac {
            return Err(
                "NAX0 header HMAC verification failed — check sd_seed / sd_card_key and SD path"
                    .to_string(),
            );
        }

        let mut xts_key = [0u8; 32];
        xts_key[0..16].copy_from_slice(&k0);
        xts_key[16..32].copy_from_slice(&k1);
        Ok(xts_key)
    }
}

/// Decrypt an entire NAX0 stream's payload into a destination writer using `xts_key`.
pub fn decrypt_nax0_payload<R: Read + Seek, W: std::io::Write>(
    reader: &mut R,
    header: &Nax0Header,
    xts_key: &[u8; 32],
    writer: &mut W,
) -> Result<u64, String> {
    let total_len =
        stream_len(reader).map_err(|e| format!("Failed to determine NAX0 size: {e}"))?;
    let payload_end = (NAX0_HEADER_SIZE as u64)
        .checked_add(header.content_size)
        .ok_or_else(|| "NAX0 content size overflow".to_string())?;
    if payload_end > total_len {
        return Err(format!(
            "NAX0 content_size (0x{:X}) exceeds file length (0x{total_len:X})",
            header.content_size
        ));
    }

    reader
        .seek(SeekFrom::Start(NAX0_HEADER_SIZE as u64))
        .map_err(|e| format!("Failed to seek to NAX0 payload: {e}"))?;

    let mut remaining = header.content_size;
    let mut sector = 0u64;
    let mut buf = vec![0u8; NAX0_SECTOR_SIZE];
    let mut written = 0u64;
    while remaining > 0 {
        let to_write = (NAX0_SECTOR_SIZE as u64).min(remaining) as usize;
        let to_read = to_write.next_multiple_of(16);
        let read_len = to_read.min((total_len - (NAX0_HEADER_SIZE as u64) - written) as usize);
        buf.fill(0);
        read_exact_at(
            reader,
            (NAX0_HEADER_SIZE as u64) + sector * (NAX0_SECTOR_SIZE as u64),
            &mut buf[..read_len],
        )
        .map_err(|e| format!("Failed to read NAX0 sector {sector}: {e}"))?;
        decrypt_xts_switch(xts_key, sector, NAX0_SECTOR_SIZE, &mut buf)?;
        writer
            .write_all(&buf[..to_write])
            .map_err(|e| format!("Failed to write decrypted NAX0 sector {sector}: {e}"))?;
        remaining -= to_write as u64;
        written += to_write as u64;
        sector += 1;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use crate::switch::crypto::{aes_ecb_encrypt_block, encrypt_xts_switch};

    use super::*;

    #[test]
    fn test_nax0_header_verify_and_decrypt_payload() {
        let sd_key = [0x5Au8; 32];
        let sd_path = "/registered/00000001/test.nca";
        let plain_xts = [0x33u8; 32];
        let payload = b"decrypted-sd-card-nca-payload";

        let mut path_mac = <HmacSha256 as Mac>::new_from_slice(&sd_key[0..16]).unwrap();
        path_mac.update(sd_path.as_bytes());
        let kek: [u8; 16] = path_mac.finalize().into_bytes()[0..16].try_into().unwrap();

        let mut enc_k0: [u8; 16] = plain_xts[0..16].try_into().unwrap();
        let mut enc_k1: [u8; 16] = plain_xts[16..32].try_into().unwrap();
        aes_ecb_encrypt_block(&kek, &mut enc_k0);
        aes_ecb_encrypt_block(&kek, &mut enc_k1);

        let mut raw = vec![0u8; NAX0_HEADER_SIZE + NAX0_SECTOR_SIZE];
        raw[0x20..0x24].copy_from_slice(NAX0_MAGIC);
        raw[0x28..0x38].copy_from_slice(&plain_xts[0..16]);
        raw[0x38..0x48].copy_from_slice(&plain_xts[16..32]);
        raw[0x48..0x50].copy_from_slice(&(payload.len() as u64).to_le_bytes());

        let mut hdr_mac = <HmacSha256 as Mac>::new_from_slice(&sd_key[16..32]).unwrap();
        hdr_mac.update(&raw[0x20..0x60]);
        let hmac_bytes: [u8; 32] = hdr_mac.finalize().into_bytes().into();

        // Store HMAC and encrypted keys.
        raw[0x00..0x20].copy_from_slice(&hmac_bytes);
        raw[0x28..0x38].copy_from_slice(&enc_k0);
        raw[0x38..0x48].copy_from_slice(&enc_k1);

        // Encrypt payload sector 0.
        raw[NAX0_HEADER_SIZE..NAX0_HEADER_SIZE + payload.len()].copy_from_slice(payload);
        encrypt_xts_switch(
            &plain_xts,
            0,
            NAX0_SECTOR_SIZE,
            &mut raw[NAX0_HEADER_SIZE..NAX0_HEADER_SIZE + NAX0_SECTOR_SIZE],
        )
        .unwrap();

        let hdr = Nax0Header::parse(&raw).unwrap();
        let hdr_slice: [u8; 0x40] = raw[0x20..0x60].try_into().unwrap();
        let derived_key = hdr.decrypt_xts_key(&sd_key, sd_path, &hdr_slice).unwrap();
        assert_eq!(derived_key, plain_xts);

        let mut out = Vec::new();
        let n = decrypt_nax0_payload(&mut Cursor::new(raw), &hdr, &derived_key, &mut out).unwrap();
        assert_eq!(n, payload.len() as u64);
        assert_eq!(out, payload);
    }
}
