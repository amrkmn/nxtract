use std::io::{self, Read, Seek, SeekFrom};

use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use ctr::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use sha2::{Digest, Sha256};

type Aes128Ctr = ctr::Ctr128BE<Aes128>;

const HASH_CHUNK_SIZE: usize = 256 * 1024;

/// Decrypt a single 16-byte block with AES-128-ECB in place.
pub fn aes_ecb_decrypt_block(key: &[u8; 16], block: &mut [u8; 16]) {
    let cipher = Aes128::new_from_slice(key).expect("AES-128 key is 16 bytes");
    cipher.decrypt_block(block.into());
}

/// Encrypt a single 16-byte block with AES-128-ECB in place.
pub fn aes_ecb_encrypt_block(key: &[u8; 16], block: &mut [u8; 16]) {
    let cipher = Aes128::new_from_slice(key).expect("AES-128 key is 16 bytes");
    cipher.encrypt_block(block.into());
}

/// Multiply a 16-byte XTS tweak by `x` in GF(2^128) with reduction polynomial `0x87`.
#[inline]
fn gf128_mul_x(tweak: &mut [u8; 16]) {
    let mut carry = 0u8;
    for byte in tweak.iter_mut() {
        let next_carry = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next_carry;
    }
    if carry != 0 {
        tweak[0] ^= 0x87;
    }
}

/// Decrypt `buf` in place using Nintendo Switch AES-128-XTS.
///
/// Nintendo Switch XTS uses a **big-endian** initial tweak (`(sector as u128).to_be_bytes()`)
/// rather than IEEE P1619's little-endian tweak. `key[0..16]` is the data key and
/// `key[16..32]` is the tweak key.
pub fn decrypt_xts_switch(
    key: &[u8; 32],
    start_sector: u64,
    sector_size: usize,
    buf: &mut [u8],
) -> Result<(), String> {
    xts_switch_transform(key, start_sector, sector_size, buf, false)
}

/// Encrypt `buf` in place using Nintendo Switch AES-128-XTS (big-endian initial tweak).
pub fn encrypt_xts_switch(
    key: &[u8; 32],
    start_sector: u64,
    sector_size: usize,
    buf: &mut [u8],
) -> Result<(), String> {
    xts_switch_transform(key, start_sector, sector_size, buf, true)
}

fn xts_switch_transform(
    key: &[u8; 32],
    start_sector: u64,
    sector_size: usize,
    buf: &mut [u8],
    encrypt: bool,
) -> Result<(), String> {
    if sector_size == 0 || !sector_size.is_multiple_of(16) {
        return Err(format!(
            "Invalid XTS sector size {sector_size} (must be a non-zero multiple of 16)"
        ));
    }
    if !buf.len().is_multiple_of(sector_size) {
        return Err(format!(
            "XTS buffer length {} is not a multiple of sector size {sector_size}",
            buf.len()
        ));
    }

    let data_cipher = Aes128::new_from_slice(&key[0..16]).expect("AES-128 data key");
    let tweak_cipher = Aes128::new_from_slice(&key[16..32]).expect("AES-128 tweak key");

    for (idx, sector_buf) in buf.chunks_exact_mut(sector_size).enumerate() {
        let sector = start_sector
            .checked_add(idx as u64)
            .ok_or_else(|| "XTS sector index overflow".to_string())?;
        // CRITICAL: Switch XTS encodes the initial sector index in big-endian.
        let mut tweak = u128::from(sector).to_be_bytes();
        tweak_cipher.encrypt_block((&mut tweak).into());

        let (blocks, _) = sector_buf.as_chunks_mut::<16>();
        for block in blocks {
            for i in 0..16 {
                block[i] ^= tweak[i];
            }
            if encrypt {
                data_cipher.encrypt_block(block.into());
            } else {
                data_cipher.decrypt_block(block.into());
            }
            for i in 0..16 {
                block[i] ^= tweak[i];
            }
            gf128_mul_x(&mut tweak);
        }
    }

    Ok(())
}

/// Apply Switch AES-128-CTR keystream to `buf` at byte offset `offset`.
///
/// Counter layout:
/// - bytes `0..8`: `upper_ctr`
/// - bytes `8..16`: `(offset >> 4).to_be_bytes()`
///
/// Supports arbitrary non-16-byte-aligned `offset` and `buf.len()`.
pub fn aes_ctr_apply(key: &[u8; 16], upper_ctr: [u8; 8], offset: u64, buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    let mut iv = [0u8; 16];
    iv[0..8].copy_from_slice(&upper_ctr);
    let mut cipher = Aes128Ctr::new(key.into(), &iv.into());
    cipher.seek(offset);
    cipher.apply_keystream(buf);
}

/// Apply Switch BKTR AES-128-CTR-EX keystream to `buf` at physical byte offset `offset`.
///
/// Overrides counter bytes `4..8` with `ctr_val.to_be_bytes()` while keeping
/// bytes `0..4` from `upper_ctr[0..4]` and bytes `8..16` from `(offset >> 4).to_be_bytes()`.
pub fn aes_ctr_ex_apply(
    key: &[u8; 16],
    upper_ctr: [u8; 8],
    ctr_val: u32,
    offset: u64,
    buf: &mut [u8],
) {
    let mut ex_upper = [0u8; 8];
    ex_upper[0..4].copy_from_slice(&upper_ctr[0..4]);
    ex_upper[4..8].copy_from_slice(&ctr_val.to_be_bytes());
    aes_ctr_apply(key, ex_upper, offset, buf);
}

/// Decrypt a single 16-byte block with BKTR AES-128-CTR-EX at physical byte offset `offset`.
pub fn aes_ctr_ex_decrypt_block(
    key: &[u8; 16],
    upper_ctr: [u8; 8],
    ctr_val: u32,
    offset: u64,
    block: &mut [u8; 16],
) {
    aes_ctr_ex_apply(key, upper_ctr, ctr_val, offset, block);
}

/// Streaming `Read + Seek` wrapper decrypting Switch AES-128-CTR data on the fly.
///
/// Supports arbitrary unaligned reads and seeks. The CTR byte offset at stream
/// position `pos` is `ctr_base_offset + pos`.
pub struct AesCtrReader<R> {
    inner: R,
    key: [u8; 16],
    upper_ctr: [u8; 8],
    ctr_base_offset: u64,
    pos: u64,
}

impl<R: Read + Seek> AesCtrReader<R> {
    /// Wrap `inner` (positioned at offset 0 of the encrypted section) with AES-128-CTR.
    pub fn new(
        mut inner: R,
        key: [u8; 16],
        upper_ctr: [u8; 8],
        ctr_base_offset: u64,
    ) -> io::Result<Self> {
        let pos = inner.stream_position()?;
        Ok(Self {
            inner,
            key,
            upper_ctr,
            ctr_base_offset,
            pos,
        })
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read + Seek> Read for AesCtrReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            let ctr_offset = self.ctr_base_offset.checked_add(self.pos).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "AES-CTR offset overflow")
            })?;
            aes_ctr_apply(&self.key, self.upper_ctr, ctr_offset, &mut buf[..n]);
            self.pos = self.pos.saturating_add(n as u64);
        }
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for AesCtrReader<R> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let new_pos = self.inner.seek(style)?;
        self.pos = new_pos;
        Ok(new_pos)
    }
}

/// Compute the SHA-256 digest of a byte slice.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Compute the SHA-256 digest of exactly `len` bytes from `reader`.
pub fn sha256_reader<R: Read>(reader: &mut R, len: u64) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut remaining = len;
    let mut buf = vec![0u8; HASH_CHUNK_SIZE.min(len as usize).max(1)];
    while remaining > 0 {
        let to_read = (buf.len() as u64).min(remaining) as usize;
        reader.read_exact(&mut buf[..to_read])?;
        hasher.update(&buf[..to_read]);
        remaining -= to_read as u64;
    }
    Ok(hasher.finalize().into())
}

/// Verify that the next `len` bytes from `reader` match `expected` SHA-256.
pub fn verify_sha256_reader<R: Read>(
    reader: &mut R,
    len: u64,
    expected: &[u8; 32],
) -> io::Result<bool> {
    let actual = sha256_reader(reader, len)?;
    Ok(&actual == expected)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn test_aes_ecb_roundtrip() {
        let key = [0x11u8; 16];
        let original = *b"0123456789ABCDEF";
        let mut block = original;
        aes_ecb_encrypt_block(&key, &mut block);
        assert_ne!(block, original);
        aes_ecb_decrypt_block(&key, &mut block);
        assert_eq!(block, original);
    }

    #[test]
    fn test_xts_switch_be_tweak_and_roundtrip() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let plain: Vec<u8> = (0..0x400).map(|i| (i * 7 + 3) as u8).collect();
        let mut data = plain.clone();

        encrypt_xts_switch(&key, 1, 0x200, &mut data).unwrap();
        assert_ne!(data, plain);

        // Verify sector 1 ciphertext matches manual BE-tweak calculation for first block.
        let data_cipher = Aes128::new_from_slice(&key[0..16]).unwrap();
        let tweak_cipher = Aes128::new_from_slice(&key[16..32]).unwrap();
        let mut expected_tweak = 1u128.to_be_bytes();
        tweak_cipher.encrypt_block((&mut expected_tweak).into());
        let mut expected_block = [0u8; 16];
        for i in 0..16 {
            expected_block[i] = plain[i] ^ expected_tweak[i];
        }
        data_cipher.encrypt_block((&mut expected_block).into());
        for i in 0..16 {
            expected_block[i] ^= expected_tweak[i];
        }
        assert_eq!(&data[0..16], &expected_block);

        // Decrypting with wrong sector must not recover plaintext.
        let mut wrong = data.clone();
        decrypt_xts_switch(&key, 0, 0x200, &mut wrong).unwrap();
        assert_ne!(wrong, plain);

        // Decrypting with matching start sector recovers exact plaintext.
        decrypt_xts_switch(&key, 1, 0x200, &mut data).unwrap();
        assert_eq!(data, plain);
    }

    #[test]
    fn test_aes_ctr_reader_unaligned_reads_and_seeks() {
        let key = [0xA5u8; 16];
        let upper_ctr = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let base_offset = 0x4000u64;
        let plain: Vec<u8> = (0..123).map(|i| (i * 13 + 5) as u8).collect();

        let mut encrypted = plain.clone();
        aes_ctr_apply(&key, upper_ctr, base_offset, &mut encrypted);
        assert_ne!(encrypted, plain);

        let mut reader =
            AesCtrReader::new(Cursor::new(encrypted), key, upper_ctr, base_offset).unwrap();

        // Read in odd unaligned chunks: 7 bytes, then seek to 19, read 37 bytes, then read rest.
        let mut chunk1 = [0u8; 7];
        reader.read_exact(&mut chunk1).unwrap();
        assert_eq!(&chunk1, &plain[0..7]);

        reader.seek(SeekFrom::Start(19)).unwrap();
        let mut chunk2 = [0u8; 37];
        reader.read_exact(&mut chunk2).unwrap();
        assert_eq!(&chunk2, &plain[19..56]);

        reader.seek(SeekFrom::End(-11)).unwrap();
        let mut tail = Vec::new();
        reader.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, plain[plain.len() - 11..]);
    }

    #[test]
    fn test_aes_ctr_ex_overrides_bytes_4_to_8() {
        let key = [0x3Cu8; 16];
        let upper = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
        let ctr_val = 0x0000_0007u32;
        let offset = 0x1020u64;

        let mut via_ex = [0x55u8; 16];
        aes_ctr_ex_decrypt_block(&key, upper, ctr_val, offset, &mut via_ex);

        let mut expected = [0x55u8; 16];
        let mut manual_upper = [0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00, 0x00, 0x07];
        manual_upper[4..8].copy_from_slice(&ctr_val.to_be_bytes());
        aes_ctr_apply(&key, manual_upper, offset, &mut expected);

        assert_eq!(via_ex, expected);
    }

    #[test]
    fn test_verify_sha256_reader() {
        let payload = b"hello switch crypto";
        let digest = sha256_bytes(payload);
        assert!(
            verify_sha256_reader(&mut Cursor::new(payload), payload.len() as u64, &digest).unwrap()
        );

        let mut bad = digest;
        bad[0] ^= 0xFF;
        assert!(
            !verify_sha256_reader(&mut Cursor::new(payload), payload.len() as u64, &bad).unwrap()
        );
    }
}
