use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::path::Path;

use crate::switch::crypto::aes_ecb_decrypt_block;

/// Key-area encryption key type selected by NCA header byte `0x207`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAreaKeyType {
    Application = 0,
    Ocean = 1,
    System = 2,
}

impl KeyAreaKeyType {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Application),
            1 => Ok(Self::Ocean),
            2 => Ok(Self::System),
            other => Err(format!(
                "Unknown NCA key area encryption key index: {other}"
            )),
        }
    }

    pub fn key_name(self, idx: u8) -> String {
        match self {
            Self::Application => format!("key_area_key_application_{idx:02x}"),
            Self::Ocean => format!("key_area_key_ocean_{idx:02x}"),
            Self::System => format!("key_area_key_system_{idx:02x}"),
        }
    }
}

/// Nintendo Switch keyset parsed from `prod.keys` / `dev.keys` and optional `title.keys`.
///
/// `Debug` is manually implemented to redact all secret key bytes.
#[derive(Clone, Default)]
pub struct KeySet {
    pub header_key: Option<[u8; 32]>,
    pub header_kek_source: Option<[u8; 16]>,
    pub header_key_source: Option<[u8; 32]>,
    pub aes_kek_generation_source: Option<[u8; 16]>,
    pub aes_key_generation_source: Option<[u8; 16]>,
    pub titlekek_source: Option<[u8; 16]>,
    pub key_area_key_application_source: Option<[u8; 16]>,
    pub key_area_key_ocean_source: Option<[u8; 16]>,
    pub key_area_key_system_source: Option<[u8; 16]>,
    pub sd_seed: Option<[u8; 16]>,
    pub sd_card_kek_source: Option<[u8; 16]>,
    pub sd_card_nca_key_source: Option<[u8; 32]>,
    pub sd_card_save_key_source: Option<[u8; 32]>,
    pub master_keys: BTreeMap<u8, [u8; 16]>,
    pub titlekeks: BTreeMap<u8, [u8; 16]>,
    pub key_area_key_application: BTreeMap<u8, [u8; 16]>,
    pub key_area_key_ocean: BTreeMap<u8, [u8; 16]>,
    pub key_area_key_system: BTreeMap<u8, [u8; 16]>,
    pub title_keys: HashMap<[u8; 16], [u8; 16]>,
}

impl fmt::Debug for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySet")
            .field("has_header_key", &self.header_key.is_some())
            .field("master_keys_count", &self.master_keys.len())
            .field("titlekeks_count", &self.titlekeks.len())
            .field(
                "key_area_key_application_count",
                &self.key_area_key_application.len(),
            )
            .field("key_area_key_ocean_count", &self.key_area_key_ocean.len())
            .field("key_area_key_system_count", &self.key_area_key_system.len())
            .field("title_keys_count", &self.title_keys.len())
            .field("max_key_generation", &self.max_key_generation())
            .finish()
    }
}

fn decode_hex_array<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_u8(s: &str) -> Option<u8> {
    if s.len() != 2 {
        return None;
    }
    u8::from_str_radix(s, 16).ok()
}

/// Nintendo Switch `generate_aes_kek` + `generate_aes_key`:
/// 1. `tmp = AES-128-ECB-Decrypt(master_key, aes_kek_generation_source)`
/// 2. `kek = AES-128-ECB-Decrypt(tmp, kek_source)`
/// 3. `out = AES-128-ECB-Decrypt(kek, aes_key_generation_source)`
fn derive_aes_kek(
    kek_source: &[u8; 16],
    master_key: &[u8; 16],
    aes_kek_gen_source: &[u8; 16],
    aes_key_gen_source: &[u8; 16],
) -> [u8; 16] {
    let mut tmp = *aes_kek_gen_source;
    aes_ecb_decrypt_block(master_key, &mut tmp);

    let mut kek = *kek_source;
    aes_ecb_decrypt_block(&tmp, &mut kek);

    let mut out = *aes_key_gen_source;
    aes_ecb_decrypt_block(&kek, &mut out);
    out
}

impl KeySet {
    /// Load a keyset from a `prod.keys` or `dev.keys` file, deriving missing keys.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read keyset file {}: {e}", path.display()))?;
        let mut ks = Self::parse_str(&raw);

        // Automatically load sibling `title.keys` if present alongside `prod.keys`.
        if let Some(parent) = path.parent() {
            let sibling = parent.join("title.keys");
            if sibling.is_file() {
                let _ = ks.load_title_keys_file(&sibling);
            }
        }
        Ok(ks)
    }

    /// Parse keyset entries from INI-style `name = <hex>` text and derive missing keys.
    pub fn parse_str(raw: &str) -> Self {
        let mut ks = Self::default();
        ks.merge_keys_str(raw);
        ks.derive_keys();
        ks
    }

    /// Merge `prod.keys` / `dev.keys` INI lines into this keyset (without clearing existing keys).
    pub fn merge_keys_str(&mut self, raw: &str) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let Some((name_raw, val_raw)) = trimmed.split_once('=') else {
                continue;
            };
            let name = name_raw.trim().to_ascii_lowercase();
            let val = val_raw.trim();

            match name.as_str() {
                "header_key" => {
                    if let Some(k) = decode_hex_array::<32>(val) {
                        self.header_key = Some(k);
                    }
                }
                "header_kek_source" => {
                    if let Some(k) = decode_hex_array::<16>(val) {
                        self.header_kek_source = Some(k);
                    }
                }
                "header_key_source" => {
                    if let Some(k) = decode_hex_array::<32>(val) {
                        self.header_key_source = Some(k);
                    }
                }
                "aes_kek_generation_source" => {
                    if let Some(k) = decode_hex_array::<16>(val) {
                        self.aes_kek_generation_source = Some(k);
                    }
                }
                "aes_key_generation_source" => {
                    if let Some(k) = decode_hex_array::<16>(val) {
                        self.aes_key_generation_source = Some(k);
                    }
                }
                "titlekek_source" => {
                    if let Some(k) = decode_hex_array::<16>(val) {
                        self.titlekek_source = Some(k);
                    }
                }
                "key_area_key_application_source" => {
                    if let Some(k) = decode_hex_array::<16>(val) {
                        self.key_area_key_application_source = Some(k);
                    }
                }
                "key_area_key_ocean_source" => {
                    if let Some(k) = decode_hex_array::<16>(val) {
                        self.key_area_key_ocean_source = Some(k);
                    }
                }
                "key_area_key_system_source" => {
                    if let Some(k) = decode_hex_array::<16>(val) {
                        self.key_area_key_system_source = Some(k);
                    }
                }
                "sd_seed" => {
                    if let Some(k) = decode_hex_array::<16>(val) {
                        self.sd_seed = Some(k);
                    }
                }
                "sd_card_kek_source" => {
                    if let Some(k) = decode_hex_array::<16>(val) {
                        self.sd_card_kek_source = Some(k);
                    }
                }
                "sd_card_nca_key_source" => {
                    if let Some(k) = decode_hex_array::<32>(val) {
                        self.sd_card_nca_key_source = Some(k);
                    }
                }
                "sd_card_save_key_source" => {
                    if let Some(k) = decode_hex_array::<32>(val) {
                        self.sd_card_save_key_source = Some(k);
                    }
                }
                _ => {
                    if let Some(hex) = name.strip_prefix("master_key_") {
                        if let (Some(idx), Some(k)) =
                            (parse_hex_u8(hex), decode_hex_array::<16>(val))
                        {
                            self.master_keys.insert(idx, k);
                        }
                    } else if let Some(hex) = name.strip_prefix("titlekek_") {
                        if let (Some(idx), Some(k)) =
                            (parse_hex_u8(hex), decode_hex_array::<16>(val))
                        {
                            self.titlekeks.insert(idx, k);
                        }
                    } else if let Some(hex) = name.strip_prefix("key_area_key_application_") {
                        if let (Some(idx), Some(k)) =
                            (parse_hex_u8(hex), decode_hex_array::<16>(val))
                        {
                            self.key_area_key_application.insert(idx, k);
                        }
                    } else if let Some(hex) = name.strip_prefix("key_area_key_ocean_") {
                        if let (Some(idx), Some(k)) =
                            (parse_hex_u8(hex), decode_hex_array::<16>(val))
                        {
                            self.key_area_key_ocean.insert(idx, k);
                        }
                    } else if let Some(hex) = name.strip_prefix("key_area_key_system_")
                        && let (Some(idx), Some(k)) =
                            (parse_hex_u8(hex), decode_hex_array::<16>(val))
                    {
                        self.key_area_key_system.insert(idx, k);
                    }
                }
            }
        }
    }

    /// Load a `title.keys` file (`<32-hex rights_id> = <32-hex title_key>`).
    pub fn load_title_keys_file(&mut self, path: &Path) -> Result<usize, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read title.keys file {}: {e}", path.display()))?;
        Ok(self.merge_title_keys_str(&raw))
    }

    /// Parse `title.keys` INI lines (`<rights_id_hex> = <title_key_hex>`).
    pub fn merge_title_keys_str(&mut self, raw: &str) -> usize {
        let mut added = 0usize;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let Some((rights_raw, key_raw)) = trimmed.split_once('=') else {
                continue;
            };
            if let (Some(rights_id), Some(title_key)) = (
                decode_hex_array::<16>(rights_raw.trim()),
                decode_hex_array::<16>(key_raw.trim()),
            ) {
                self.title_keys.insert(rights_id, title_key);
                added += 1;
            }
        }
        added
    }

    /// Derive any missing `titlekek_XX`, `key_area_key_*_XX`, and `header_key`
    /// from `master_key_XX` and the corresponding `*_source` keys.
    pub fn derive_keys(&mut self) {
        if let Some(titlekek_src) = self.titlekek_source {
            for (&idx, master_key) in &self.master_keys {
                self.titlekeks.entry(idx).or_insert_with(|| {
                    let mut out = titlekek_src;
                    aes_ecb_decrypt_block(master_key, &mut out);
                    out
                });
            }
        }

        if let (Some(kek_gen), Some(key_gen)) = (
            self.aes_kek_generation_source,
            self.aes_key_generation_source,
        ) {
            if let Some(app_src) = self.key_area_key_application_source {
                for (&idx, master_key) in &self.master_keys {
                    self.key_area_key_application.entry(idx).or_insert_with(|| {
                        derive_aes_kek(&app_src, master_key, &kek_gen, &key_gen)
                    });
                }
            }
            if let Some(ocean_src) = self.key_area_key_ocean_source {
                for (&idx, master_key) in &self.master_keys {
                    self.key_area_key_ocean.entry(idx).or_insert_with(|| {
                        derive_aes_kek(&ocean_src, master_key, &kek_gen, &key_gen)
                    });
                }
            }
            if let Some(sys_src) = self.key_area_key_system_source {
                for (&idx, master_key) in &self.master_keys {
                    self.key_area_key_system.entry(idx).or_insert_with(|| {
                        derive_aes_kek(&sys_src, master_key, &kek_gen, &key_gen)
                    });
                }
            }

            if self.header_key.is_none()
                && let (Some(header_kek_src), Some(header_key_src), Some(mk0)) = (
                    self.header_kek_source,
                    self.header_key_source,
                    self.master_keys.get(&0),
                )
            {
                let header_kek = derive_aes_kek(&header_kek_src, mk0, &kek_gen, &key_gen);
                let mut hk = header_key_src;
                let mut lo: [u8; 16] = hk[0..16].try_into().unwrap();
                let mut hi: [u8; 16] = hk[16..32].try_into().unwrap();
                aes_ecb_decrypt_block(&header_kek, &mut lo);
                aes_ecb_decrypt_block(&header_kek, &mut hi);
                hk[0..16].copy_from_slice(&lo);
                hk[16..32].copy_from_slice(&hi);
                self.header_key = Some(hk);
            }
        }
    }

    pub fn key_area_key(&self, kind: KeyAreaKeyType, idx: u8) -> Option<&[u8; 16]> {
        match kind {
            KeyAreaKeyType::Application => self.key_area_key_application.get(&idx),
            KeyAreaKeyType::Ocean => self.key_area_key_ocean.get(&idx),
            KeyAreaKeyType::System => self.key_area_key_system.get(&idx),
        }
    }

    pub fn titlekek(&self, idx: u8) -> Option<&[u8; 16]> {
        self.titlekeks.get(&idx)
    }

    /// Return the highest supported Key Generation (`max_master_or_kaek_idx + 1`),
    /// matching `extractor::parse_max_key_generation_from_keys_str`.
    pub fn max_key_generation(&self) -> Option<u32> {
        let max_master = self.master_keys.keys().next_back().copied();
        let max_app = self.key_area_key_application.keys().next_back().copied();
        let max_idx = match (max_master, max_app) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        max_idx.map(|idx| u32::from(idx) + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keyset_parse_derivation_and_redacted_debug() {
        let raw = "\
# comment line
; semicolon comment
master_key_00 = 000102030405060708090a0b0c0d0e0f
master_key_12 = 101112131415161718191a1b1c1d1e1f
titlekek_source = f0e0d0c0b0a090807060504030201000
aes_kek_generation_source = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
aes_key_generation_source = bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
key_area_key_application_source = cccccccccccccccccccccccccccccccc
key_area_key_ocean_source = dddddddddddddddddddddddddddddddd
key_area_key_system_source = eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
header_kek_source = 11111111111111111111111111111111
header_key_source = 2222222222222222222222222222222233333333333333333333333333333333
";
        let mut ks = KeySet::parse_str(raw);
        assert_eq!(ks.max_key_generation(), Some(0x13)); // 0x12 + 1 = 19
        assert!(ks.header_key.is_some());
        assert!(ks.titlekek(0x00).is_some());
        assert!(ks.titlekek(0x12).is_some());
        assert!(ks.key_area_key(KeyAreaKeyType::Application, 0x12).is_some());
        assert!(ks.key_area_key(KeyAreaKeyType::Ocean, 0x00).is_some());
        assert!(ks.key_area_key(KeyAreaKeyType::System, 0x12).is_some());

        let added = ks.merge_title_keys_str(
            "01000000000100000000000000000001 = 99887766554433221100ffeeddccbbaa\n",
        );
        assert_eq!(added, 1);
        assert_eq!(ks.title_keys.len(), 1);

        // Debug output MUST NEVER contain raw hex key bytes.
        let dbg = format!("{ks:?}");
        assert!(!dbg.contains("00010203"));
        assert!(!dbg.contains("10111213"));
        assert!(!dbg.contains("99887766"));
        assert!(dbg.contains("master_keys_count: 2"));
        assert!(dbg.contains("max_key_generation: Some(19)"));
    }

    #[test]
    fn test_explicit_keys_not_overwritten_by_derivation() {
        let raw = "\
master_key_00 = 000102030405060708090a0b0c0d0e0f
titlekek_source = f0e0d0c0b0a090807060504030201000
titlekek_00 = 1234567890abcdef1234567890abcdef
";
        let ks = KeySet::parse_str(raw);
        assert_eq!(
            ks.titlekek(0x00).unwrap(),
            &[
                0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab,
                0xcd, 0xef
            ]
        );
    }
}
