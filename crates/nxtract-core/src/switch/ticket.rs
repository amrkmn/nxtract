use std::collections::HashMap;
use std::fmt;

use crate::switch::crypto::aes_ecb_decrypt_block;
use crate::switch::io::{BoolErr, cstr, hex_lower, le_u16, le_u32, le_u64};
use crate::switch::keys::KeySet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketSigType {
    Rsa4096Sha1 = 0x01_0000,
    Rsa2048Sha1 = 0x01_0001,
    EcdsaSha1 = 0x01_0002,
    Rsa4096Sha256 = 0x01_0003,
    Rsa2048Sha256 = 0x01_0004,
    EcdsaSha256 = 0x01_0005,
}

impl TicketSigType {
    pub fn from_u32(v: u32) -> Result<Self, String> {
        match v {
            0x01_0000 => Ok(Self::Rsa4096Sha1),
            0x01_0001 => Ok(Self::Rsa2048Sha1),
            0x01_0002 => Ok(Self::EcdsaSha1),
            0x01_0003 => Ok(Self::Rsa4096Sha256),
            0x01_0004 => Ok(Self::Rsa2048Sha256),
            0x01_0005 => Ok(Self::EcdsaSha256),
            _ => Err(format!("Unsupported ES ticket sig type: 0x{v:08X}")),
        }
    }

    pub fn data_offset(self) -> usize {
        match self {
            Self::Rsa4096Sha1 | Self::Rsa4096Sha256 => 0x240,
            Self::Rsa2048Sha1 | Self::Rsa2048Sha256 => 0x140,
            Self::EcdsaSha1 | Self::EcdsaSha256 => 0x80,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TitleKeyType {
    Common = 0,
    Personalized = 1,
}

impl TitleKeyType {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Common),
            1 => Ok(Self::Personalized),
            _ => Err(format!("Unsupported title_key_type: {v}")),
        }
    }
}

#[derive(Clone)]
pub struct Ticket {
    pub sig_type: TicketSigType,
    pub issuer: String,
    title_key_block: [u8; 0x100],
    pub format_version: u8,
    pub title_key_type: TitleKeyType,
    pub ticket_version: u16,
    pub license_type: u8,
    pub master_key_revision: u8,
    pub property_mask: u16,
    pub ticket_id: u64,
    pub device_id: u64,
    pub rights_id: [u8; 16],
    pub account_id: u32,
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("sig_type", &self.sig_type)
            .field("issuer", &self.issuer)
            .field("title_key_block", &"<redacted>")
            .field("format_version", &self.format_version)
            .field("title_key_type", &self.title_key_type)
            .field("master_key_revision", &self.master_key_revision)
            .field("rights_id", &self.rights_id_hex())
            .finish()
    }
}

impl Ticket {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        (data.len() >= 4).or_err("Truncated ticket")?;
        let sig_type = TicketSigType::from_u32(le_u32(data, 0))?;
        let base = sig_type.data_offset();
        (data.len() >= base + 0x174).or_err("Truncated ticket body")?;
        let body = &data[base..];
        Ok(Self {
            sig_type,
            issuer: cstr(&body[..0x40]),
            title_key_block: body[0x40..0x140].try_into().unwrap(),
            format_version: body[0x140],
            title_key_type: TitleKeyType::from_u8(body[0x141])?,
            ticket_version: le_u16(body, 0x142),
            license_type: body[0x144],
            master_key_revision: body[0x145],
            property_mask: le_u16(body, 0x146),
            ticket_id: le_u64(body, 0x150),
            device_id: le_u64(body, 0x158),
            rights_id: body[0x160..0x170].try_into().unwrap(),
            account_id: le_u32(body, 0x170),
        })
    }

    pub fn rights_id_hex(&self) -> String {
        hex_lower(&self.rights_id)
    }

    pub fn decrypt_title_key(&self, keys: &KeySet) -> Result<[u8; 16], String> {
        if self.title_key_type == TitleKeyType::Personalized {
            return Err(format!(
                "Ticket {} is personalized (provide title.keys or common ticket).",
                self.rights_id_hex()
            ));
        }
        let idx = self.master_key_revision.saturating_sub(1);
        let kek = keys.titlekek(idx).ok_or_else(|| {
            format!(
                "Missing titlekek_{idx:02x} (Key Generation {}) for {}. Update prod.keys.",
                u32::from(idx) + 1,
                self.rights_id_hex()
            )
        })?;
        let mut blk: [u8; 16] = self.title_key_block[..16].try_into().unwrap();
        aes_ecb_decrypt_block(kek, &mut blk);
        Ok(blk)
    }

    #[cfg(feature = "personalized-tickets")]
    pub fn decrypt_personalized_title_key(
        &self,
        pk: &rsa::RsaPrivateKey,
    ) -> Result<[u8; 16], String> {
        (self.title_key_type == TitleKeyType::Personalized).or_err("Ticket is not personalized")?;
        let dec = pk
            .decrypt(rsa::Oaep::new::<sha2::Sha256>(), &self.title_key_block)
            .map_err(|e| format!("RSA-OAEP: {e}"))?;
        (dec.len() >= 16).or_err("Decrypted personalized title key too short")?;
        Ok(dec[..16].try_into().unwrap())
    }
}

#[derive(Clone, Default)]
pub struct TitleKeyStore {
    keys: HashMap<[u8; 16], [u8; 16]>,
}

impl fmt::Debug for TitleKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TitleKeyStore")
            .field("entries", &self.keys.len())
            .finish()
    }
}

impl TitleKeyStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_keyset(keys: &KeySet) -> Self {
        Self {
            keys: keys.title_keys.clone(),
        }
    }
    pub fn insert_decrypted(&mut self, rights_id: [u8; 16], title_key: [u8; 16]) {
        self.keys.insert(rights_id, title_key);
    }
    pub fn add_ticket_bytes(&mut self, data: &[u8], keys: &KeySet) -> Result<Ticket, String> {
        let tik = Ticket::parse(data)?;
        self.keys
            .insert(tik.rights_id, tik.decrypt_title_key(keys)?);
        Ok(tik)
    }
    pub fn get(&self, rights_id: &[u8; 16]) -> Option<&[u8; 16]> {
        self.keys.get(rights_id)
    }
    pub fn len(&self) -> usize {
        self.keys.len()
    }
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::switch::crypto::aes_ecb_encrypt_block;

    fn mk_tik(sig: u32, tk_type: u8, rev: u8, rid: [u8; 16], etk: [u8; 16]) -> Vec<u8> {
        let base = TicketSigType::from_u32(sig).unwrap().data_offset();
        let mut b = vec![0u8; base + 0x180];
        b[..4].copy_from_slice(&sig.to_le_bytes());
        b[base..base + 9].copy_from_slice(b"Root-CA00");
        b[base + 0x40..base + 0x50].copy_from_slice(&etk);
        b[base + 0x140] = 2;
        b[base + 0x141] = tk_type;
        b[base + 0x145] = rev;
        b[base + 0x160..base + 0x170].copy_from_slice(&rid);
        b
    }

    #[test]
    fn test_tickets_and_errors() {
        let (kek, ptk, rid) = (
            [0x42u8; 16],
            [
                0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            ],
            [0xAAu8; 16],
        );
        let mut etk = ptk;
        aes_ecb_encrypt_block(&kek, &mut etk);
        let mut ks = KeySet::default();
        ks.titlekeks.insert(0x12, kek);
        for sig in 0x01_0000..=0x01_0005 {
            let mut st = TitleKeyStore::new();
            let t = st
                .add_ticket_bytes(&mk_tik(sig, 0, 0x13, rid, etk), &ks)
                .unwrap();
            assert_eq!(
                (t.issuer.as_str(), t.master_key_revision, st.get(&rid)),
                ("Root-CA00", 0x13, Some(&ptk))
            );
            let dbg = format!("{t:?}");
            assert!(dbg.contains("<redacted>") && !dbg.contains("11223344"));
        }
        assert!(
            Ticket::parse(&mk_tik(0x01_0004, 1, 0, [0xBB; 16], [0; 16]))
                .unwrap()
                .decrypt_title_key(&KeySet::default())
                .unwrap_err()
                .contains("personalized")
        );
        let e2 = Ticket::parse(&mk_tik(0x01_0004, 0, 0x16, [0xBB; 16], [0; 16]))
            .unwrap()
            .decrypt_title_key(&KeySet::default())
            .unwrap_err();
        assert!(e2.contains("titlekek_15") && e2.contains("Key Generation 22"));
    }
}
