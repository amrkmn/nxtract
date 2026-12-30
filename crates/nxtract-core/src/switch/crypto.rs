use std::io::{self, Read, Seek, SeekFrom};

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use ctr::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use sha2::{Digest, Sha256};

use crate::switch::io::{BoolErr, StrErr};

type Aes128Ctr = ctr::Ctr128BE<Aes128>;

pub fn aes_ecb_decrypt_block(key: &[u8; 16], block: &mut [u8; 16]) {
    Aes128::new_from_slice(key)
        .unwrap()
        .decrypt_block(block.into());
}

pub fn aes_ecb_encrypt_block(key: &[u8; 16], block: &mut [u8; 16]) {
    Aes128::new_from_slice(key)
        .unwrap()
        .encrypt_block(block.into());
}

#[inline]
fn gf128_mul_x(t: &mut [u8; 16]) {
    let mut carry = 0u8;
    for b in t.iter_mut() {
        let next = *b >> 7;
        *b = (*b << 1) | carry;
        carry = next;
    }
    if carry != 0 {
        t[0] ^= 0x87;
    }
}

pub fn decrypt_xts_switch(
    key: &[u8; 32],
    start: u64,
    sec_sz: usize,
    buf: &mut [u8],
) -> Result<(), String> {
    xts_switch(key, start, sec_sz, buf, false)
}

pub fn encrypt_xts_switch(
    key: &[u8; 32],
    start: u64,
    sec_sz: usize,
    buf: &mut [u8],
) -> Result<(), String> {
    xts_switch(key, start, sec_sz, buf, true)
}

fn xts_switch(
    key: &[u8; 32],
    start: u64,
    sector_size: usize,
    buf: &mut [u8],
    encrypt: bool,
) -> Result<(), String> {
    (sector_size > 0 && sector_size.is_multiple_of(16) && buf.len().is_multiple_of(sector_size))
        .or_err("Invalid XTS alignment")?;
    let (data_cipher, tweak_cipher) = (
        Aes128::new_from_slice(&key[..16]).unwrap(),
        Aes128::new_from_slice(&key[16..]).unwrap(),
    );
    for (idx, sector_buf) in buf.chunks_exact_mut(sector_size).enumerate() {
        let mut tweak =
            u128::from(start.checked_add(idx as u64).ctx("XTS sector overflow")?).to_be_bytes();
        tweak_cipher.encrypt_block((&mut tweak).into());
        for block in sector_buf.as_chunks_mut::<16>().0 {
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

pub fn aes_ctr_apply(key: &[u8; 16], upper: [u8; 8], offset: u64, buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(&upper);
    let mut cipher = Aes128Ctr::new(key.into(), &iv.into());
    cipher.seek(offset);
    cipher.apply_keystream(buf);
}

pub fn aes_ctr_ex_apply(key: &[u8; 16], upper: [u8; 8], ctr_val: u32, offset: u64, buf: &mut [u8]) {
    let mut ex = [0u8; 8];
    ex[..4].copy_from_slice(&upper[..4]);
    ex[4..8].copy_from_slice(&ctr_val.to_be_bytes());
    aes_ctr_apply(key, ex, offset, buf);
}

pub fn aes_ctr_ex_decrypt_block(
    key: &[u8; 16],
    upper: [u8; 8],
    ctr_val: u32,
    offset: u64,
    blk: &mut [u8; 16],
) {
    aes_ctr_ex_apply(key, upper, ctr_val, offset, blk);
}

pub struct AesCtrReader<R> {
    inner: R,
    key: [u8; 16],
    upper_ctr: [u8; 8],
    ctr_base_offset: u64,
    pos: u64,
}

impl<R: Read + Seek> AesCtrReader<R> {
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
            let off = self
                .ctr_base_offset
                .checked_add(self.pos)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "CTR overflow"))?;
            aes_ctr_apply(&self.key, self.upper_ctr, off, &mut buf[..n]);
            self.pos = self.pos.saturating_add(n as u64);
        }
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for AesCtrReader<R> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        self.pos = self.inner.seek(style)?;
        Ok(self.pos)
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha256_reader<R: Read>(reader: &mut R, mut remaining: u64) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; (256 * 1024).min(remaining as usize).max(1)];
    while remaining > 0 {
        let chunk_len = (buf.len() as u64).min(remaining) as usize;
        reader.read_exact(&mut buf[..chunk_len])?;
        hasher.update(&buf[..chunk_len]);
        remaining -= chunk_len as u64;
    }
    Ok(hasher.finalize().into())
}

pub fn verify_sha256_reader<R: Read>(r: &mut R, len: u64, expected: &[u8; 32]) -> io::Result<bool> {
    Ok(&sha256_reader(r, len)? == expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_ecb_xts_ctr_and_sha256() {
        let (k16, orig) = ([0x11u8; 16], *b"0123456789ABCDEF");
        let mut blk = orig;
        aes_ecb_encrypt_block(&k16, &mut blk);
        assert_ne!(blk, orig);
        aes_ecb_decrypt_block(&k16, &mut blk);
        assert_eq!(blk, orig);

        let key32: [u8; 32] = std::array::from_fn(|i| i as u8);
        let plain: Vec<u8> = (0..0x400).map(|i| (i * 7 + 3) as u8).collect();
        let mut enc = plain.clone();
        encrypt_xts_switch(&key32, 1, 0x200, &mut enc).unwrap();
        assert_ne!(enc, plain);
        let mut wrong = enc.clone();
        decrypt_xts_switch(&key32, 0, 0x200, &mut wrong).unwrap();
        assert_ne!(wrong, plain);
        decrypt_xts_switch(&key32, 1, 0x200, &mut enc).unwrap();
        assert_eq!(enc, plain);

        let (ck, uc, base) = ([0xA5u8; 16], [1, 2, 3, 4, 5, 6, 7, 8], 0x4000u64);
        let p2: Vec<u8> = (0..123).map(|i| (i * 13 + 5) as u8).collect();
        let mut e2 = p2.clone();
        aes_ctr_apply(&ck, uc, base, &mut e2);
        let mut r = AesCtrReader::new(Cursor::new(e2), ck, uc, base).unwrap();
        let (mut c1, mut c2, mut tail) = ([0u8; 7], [0u8; 37], Vec::new());
        r.read_exact(&mut c1).unwrap();
        r.seek(SeekFrom::Start(19)).unwrap();
        r.read_exact(&mut c2).unwrap();
        r.seek(SeekFrom::End(-11)).unwrap();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(
            (&c1[..], &c2[..], &tail[..]),
            (&p2[..7], &p2[19..56], &p2[p2.len() - 11..])
        );

        let (mut ex, mut man) = ([0x55u8; 16], [0x55u8; 16]);
        aes_ctr_ex_decrypt_block(
            &[0x3C; 16],
            [0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4],
            7,
            0x1020,
            &mut ex,
        );
        aes_ctr_apply(
            &[0x3C; 16],
            [0xAA, 0xBB, 0xCC, 0xDD, 0, 0, 0, 7],
            0x1020,
            &mut man,
        );
        assert_eq!(ex, man);

        let mut dg = sha256_bytes(b"hello switch crypto");
        assert!(verify_sha256_reader(&mut Cursor::new(b"hello switch crypto"), 19, &dg).unwrap());
        dg[0] ^= 0xFF;
        assert!(!verify_sha256_reader(&mut Cursor::new(b"hello switch crypto"), 19, &dg).unwrap());
    }
}
