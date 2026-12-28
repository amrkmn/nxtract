use std::collections::HashMap;
use std::fmt;

use crate::switch::crypto::aes_ecb_decrypt_block;
use crate::switch::keys::KeySet;

/// ES signature types supported by Nintendo Switch v2 tickets.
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
            other => Err(format!(
                "Unsupported ES ticket signature type: 0x{other:08X}"
            )),
        }
    }

    /// Byte offset where `ticket_data` begins (after signature type, signature, and padding).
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
            other => Err(format!("Unsupported ticket title_key_type: {other}")),
        }
    }
}

/// Parsed Nintendo Switch ES v2 ticket (`.tik`).
///
/// `Debug` is manually implemented to redact `title_key_block`.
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
            .field("rights_id", &hex_lower(&self.rights_id))
            .finish()
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

impl Ticket {
    /// Parse an ES v2 ticket from raw bytes.
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < 4 {
            return Err(format!("Truncated ticket ({} bytes)", data.len()));
        }
        let sig_type = TicketSigType::from_u32(u32::from_le_bytes(data[0..4].try_into().unwrap()))?;
        let base = sig_type.data_offset();
        let min_len = base + 0x174;
        if data.len() < min_len {
            return Err(format!(
                "Truncated ticket: need at least 0x{min_len:X} bytes for {:?}, got 0x{:X}",
                sig_type,
                data.len()
            ));
        }

        let td = &data[base..];
        let issuer_raw = &td[0x00..0x40];
        let issuer_end = issuer_raw.iter().position(|&b| b == 0).unwrap_or(0x40);
        let issuer = String::from_utf8_lossy(&issuer_raw[..issuer_end]).into_owned();

        let mut title_key_block = [0u8; 0x100];
        title_key_block.copy_from_slice(&td[0x40..0x140]);

        let format_version = td[0x140];
        let title_key_type = TitleKeyType::from_u8(td[0x141])?;
        let ticket_version = u16::from_le_bytes(td[0x142..0x144].try_into().unwrap());
        let license_type = td[0x144];
        let master_key_revision = td[0x145];
        let property_mask = u16::from_le_bytes(td[0x146..0x148].try_into().unwrap());
        let ticket_id = u64::from_le_bytes(td[0x150..0x158].try_into().unwrap());
        let device_id = u64::from_le_bytes(td[0x158..0x160].try_into().unwrap());
        let mut rights_id = [0u8; 16];
        rights_id.copy_from_slice(&td[0x160..0x170]);
        let account_id = u32::from_le_bytes(td[0x170..0x174].try_into().unwrap());

        Ok(Self {
            sig_type,
            issuer,
            title_key_block,
            format_version,
            title_key_type,
            ticket_version,
            license_type,
            master_key_revision,
            property_mask,
            ticket_id,
            device_id,
            rights_id,
            account_id,
        })
    }

    pub fn rights_id_hex(&self) -> String {
        hex_lower(&self.rights_id)
    }

    /// Decrypt the 16-byte title key for a common ticket using `titlekek_{rev:02x}`.
    pub fn decrypt_title_key(&self, keys: &KeySet) -> Result<[u8; 16], String> {
        match self.title_key_type {
            TitleKeyType::Personalized => Err(format!(
                "Ticket for rights_id {} is personalized (console-specific RSA-OAEP). \
                 Personalized ticket decryption is not enabled in this build; provide a decrypted \
                 entry in title.keys or use a common ticket.",
                self.rights_id_hex()
            )),
            TitleKeyType::Common => {
                let key_idx = self.master_key_revision.saturating_sub(1);
                let titlekek = keys.titlekek(key_idx).ok_or_else(|| {
                    let keygen = u32::from(key_idx) + 1;
                    format!(
                        "Missing titlekek_{key_idx:02x} (Key Generation {keygen} / master_key_{key_idx:02x}) \
                         to decrypt ticket for rights_id {}. Update your prod.keys.",
                        self.rights_id_hex()
                    )
                })?;
                let mut block: [u8; 16] = self.title_key_block[0..16].try_into().unwrap();
                aes_ecb_decrypt_block(titlekek, &mut block);
                Ok(block)
            }
        }
    }

    /// Decrypt a personalized ticket's `title_key_block` using RSA-OAEP-SHA256 with a
    /// console-specific `eticket_rsa_keypair` private key (requires the optional
    /// `personalized-tickets` Cargo feature).
    #[cfg(feature = "personalized-tickets")]
    pub fn decrypt_personalized_title_key(
        &self,
        private_key: &rsa::RsaPrivateKey,
    ) -> Result<[u8; 16], String> {
        if self.title_key_type != TitleKeyType::Personalized {
            return Err("Ticket is not personalized; use decrypt_title_key instead.".to_string());
        }
        let padding = rsa::Oaep::new::<sha2::Sha256>();
        let decrypted = private_key
            .decrypt(padding, &self.title_key_block)
            .map_err(|e| format!("RSA-OAEP personalized ticket decryption failed: {e}"))?;
        if decrypted.len() < 16 {
            return Err(format!(
                "Decrypted personalized title key too short ({} bytes)",
                decrypted.len()
            ));
        }
        Ok(decrypted[0..16].try_into().unwrap())
    }
}

/// Decrypted title-key lookup table merging container `.tik` files and `title.keys` fallback.
///
/// `Debug` redacts all key material.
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

    /// Seed the store with any decrypted title keys already loaded in `KeySet::title_keys`.
    pub fn from_keyset(keys: &KeySet) -> Self {
        Self {
            keys: keys.title_keys.clone(),
        }
    }

    pub fn insert_decrypted(&mut self, rights_id: [u8; 16], title_key: [u8; 16]) {
        self.keys.insert(rights_id, title_key);
    }

    /// Parse and decrypt a `.tik` blob and insert its decrypted title key.
    pub fn add_ticket_bytes(&mut self, data: &[u8], keys: &KeySet) -> Result<Ticket, String> {
        let ticket = Ticket::parse(data)?;
        let decrypted = ticket.decrypt_title_key(keys)?;
        self.keys.insert(ticket.rights_id, decrypted);
        Ok(ticket)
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
    use crate::switch::crypto::aes_ecb_encrypt_block;

    use super::*;

    fn build_synthetic_ticket(
        sig_type: u32,
        title_key_type: u8,
        master_key_rev: u8,
        rights_id: [u8; 16],
        encrypted_title_key: [u8; 16],
    ) -> Vec<u8> {
        let parsed_sig = TicketSigType::from_u32(sig_type).unwrap();
        let base = parsed_sig.data_offset();
        let mut buf = vec![0u8; base + 0x180];
        buf[0..4].copy_from_slice(&sig_type.to_le_bytes());
        buf[base..base + 9].copy_from_slice(b"Root-CA00");
        buf[base + 0x40..base + 0x50].copy_from_slice(&encrypted_title_key);
        buf[base + 0x140] = 2; // format_version
        buf[base + 0x141] = title_key_type;
        buf[base + 0x145] = master_key_rev;
        buf[base + 0x160..base + 0x170].copy_from_slice(&rights_id);
        buf
    }

    #[test]
    fn test_all_six_signature_types_and_common_decrypt() {
        let titlekek = [0x42u8; 16];
        let plain_tk = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 9, 10, 11, 12, 13, 14, 15, 16,
        ];
        let mut enc_tk = plain_tk;
        aes_ecb_encrypt_block(&titlekek, &mut enc_tk);

        let mut ks = KeySet::default();
        // master_key_revision 0x13 (KeyGen 19) maps to 0-based titlekek_12.
        ks.titlekeks.insert(0x12, titlekek);

        let rights_id = [0xAAu8; 16];
        for sig_type in [
            0x01_0000u32,
            0x01_0001,
            0x01_0002,
            0x01_0003,
            0x01_0004,
            0x01_0005,
        ] {
            let raw = build_synthetic_ticket(sig_type, 0, 0x13, rights_id, enc_tk);
            let mut store = TitleKeyStore::new();
            let tik = store.add_ticket_bytes(&raw, &ks).unwrap();
            assert_eq!(tik.issuer, "Root-CA00");
            assert_eq!(tik.master_key_revision, 0x13);
            assert_eq!(store.get(&rights_id), Some(&plain_tk));

            // Debug must redact title_key_block
            let dbg = format!("{tik:?}");
            assert!(dbg.contains("<redacted>"));
            assert!(!dbg.contains("11223344"));
        }
    }

    #[test]
    fn test_personalized_ticket_and_missing_titlekek_errors() {
        let rights_id = [0xBBu8; 16];
        let pers = build_synthetic_ticket(0x01_0004, 1, 0x00, rights_id, [0u8; 16]);
        let tik = Ticket::parse(&pers).unwrap();
        let err = tik.decrypt_title_key(&KeySet::default()).unwrap_err();
        assert!(err.contains("personalized"), "got: {err}");

        let common = build_synthetic_ticket(0x01_0004, 0, 0x16, rights_id, [0u8; 16]);
        let tik2 = Ticket::parse(&common).unwrap();
        let err2 = tik2.decrypt_title_key(&KeySet::default()).unwrap_err();
        assert!(err2.contains("titlekek_15"), "got: {err2}");
        assert!(err2.contains("Key Generation 22"), "got: {err2}");
    }
}
