use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::path::Path;

use crate::switch::crypto::aes_ecb_decrypt_block;
use crate::switch::io::StrErr;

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
            _ => Err(format!("Unknown NCA key area key index: {v}")),
        }
    }
    pub fn key_name(self, idx: u8) -> String {
        let kind = ["application", "ocean", "system"][self as usize];
        format!("key_area_key_{kind}_{idx:02x}")
    }
}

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

fn hex_arr<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let nibble = |ch: u8| match ch {
        b'0'..=b'9' => Some(ch - b'0'),
        b'a'..=b'f' => Some(ch - b'a' + 10),
        b'A'..=b'F' => Some(ch - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = (nibble(bytes[i * 2])? << 4) | nibble(bytes[i * 2 + 1])?;
    }
    Some(out)
}

fn derive_aes_kek(
    src: &[u8; 16],
    master_key: &[u8; 16],
    kek_gen: &[u8; 16],
    key_gen: &[u8; 16],
) -> [u8; 16] {
    let (mut tmp, mut kek, mut out) = (*kek_gen, *src, *key_gen);
    aes_ecb_decrypt_block(master_key, &mut tmp);
    aes_ecb_decrypt_block(&tmp, &mut kek);
    aes_ecb_decrypt_block(&kek, &mut out);
    out
}

fn ini_pairs(raw: &str) -> impl Iterator<Item = (&str, &str)> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', ';']))
        .filter_map(|line| line.split_once('='))
        .map(|(key, val)| (key.trim(), val.trim()))
}

impl KeySet {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let mut keyset = Self::parse_str(&fs::read_to_string(path).ctx("read keyset")?);
        if let Some(title_keys) = path
            .parent()
            .map(|dir| dir.join("title.keys"))
            .filter(|file| file.is_file())
        {
            let _ = keyset.load_title_keys_file(&title_keys);
        }
        Ok(keyset)
    }

    pub fn parse_str(raw: &str) -> Self {
        let mut keyset = Self::default();
        keyset.merge_keys_str(raw);
        keyset.derive_keys();
        keyset
    }

    pub fn merge_keys_str(&mut self, raw: &str) {
        let set16 = |dst: &mut Option<[u8; 16]>, val| {
            if let Some(key) = hex_arr(val) {
                *dst = Some(key);
            }
        };
        let set32 = |dst: &mut Option<[u8; 32]>, val| {
            if let Some(key) = hex_arr(val) {
                *dst = Some(key);
            }
        };
        let put_indexed = |map: &mut BTreeMap<u8, [u8; 16]>, hex_idx: &str, val| {
            if hex_idx.len() == 2
                && let (Ok(idx), Some(key)) = (u8::from_str_radix(hex_idx, 16), hex_arr(val))
            {
                map.insert(idx, key);
            }
        };
        for (raw_name, val) in ini_pairs(raw) {
            let name = raw_name.to_ascii_lowercase();
            match name.as_str() {
                "header_key" => set32(&mut self.header_key, val),
                "header_kek_source" => set16(&mut self.header_kek_source, val),
                "header_key_source" => set32(&mut self.header_key_source, val),
                "aes_kek_generation_source" => set16(&mut self.aes_kek_generation_source, val),
                "aes_key_generation_source" => set16(&mut self.aes_key_generation_source, val),
                "titlekek_source" => set16(&mut self.titlekek_source, val),
                "key_area_key_application_source" => {
                    set16(&mut self.key_area_key_application_source, val)
                }
                "key_area_key_ocean_source" => set16(&mut self.key_area_key_ocean_source, val),
                "key_area_key_system_source" => set16(&mut self.key_area_key_system_source, val),
                "sd_seed" => set16(&mut self.sd_seed, val),
                "sd_card_kek_source" => set16(&mut self.sd_card_kek_source, val),
                "sd_card_nca_key_source" => set32(&mut self.sd_card_nca_key_source, val),
                "sd_card_save_key_source" => set32(&mut self.sd_card_save_key_source, val),
                _ => {
                    if let Some(hex_idx) = name.strip_prefix("master_key_") {
                        put_indexed(&mut self.master_keys, hex_idx, val);
                    } else if let Some(hex_idx) = name.strip_prefix("titlekek_") {
                        put_indexed(&mut self.titlekeks, hex_idx, val);
                    } else if let Some(hex_idx) = name.strip_prefix("key_area_key_application_") {
                        put_indexed(&mut self.key_area_key_application, hex_idx, val);
                    } else if let Some(hex_idx) = name.strip_prefix("key_area_key_ocean_") {
                        put_indexed(&mut self.key_area_key_ocean, hex_idx, val);
                    } else if let Some(hex_idx) = name.strip_prefix("key_area_key_system_") {
                        put_indexed(&mut self.key_area_key_system, hex_idx, val);
                    }
                }
            }
        }
    }

    pub fn load_title_keys_file(&mut self, path: &Path) -> Result<usize, String> {
        Ok(self.merge_title_keys_str(&fs::read_to_string(path).ctx("read title.keys")?))
    }

    pub fn merge_title_keys_str(&mut self, raw: &str) -> usize {
        let mut added = 0;
        for (rights_hex, key_hex) in ini_pairs(raw) {
            if let (Some(rights_id), Some(title_key)) = (hex_arr(rights_hex), hex_arr(key_hex)) {
                self.title_keys.insert(rights_id, title_key);
                added += 1;
            }
        }
        added
    }

    pub fn derive_keys(&mut self) {
        if let Some(src) = self.titlekek_source {
            for (&idx, master_key) in &self.master_keys {
                self.titlekeks.entry(idx).or_insert_with(|| {
                    let mut out = src;
                    aes_ecb_decrypt_block(master_key, &mut out);
                    out
                });
            }
        }
        if let (Some(kek_gen), Some(key_gen)) = (
            self.aes_kek_generation_source,
            self.aes_key_generation_source,
        ) {
            for (src_opt, dst_map) in [
                (
                    self.key_area_key_application_source,
                    &mut self.key_area_key_application,
                ),
                (self.key_area_key_ocean_source, &mut self.key_area_key_ocean),
                (
                    self.key_area_key_system_source,
                    &mut self.key_area_key_system,
                ),
            ] {
                if let Some(src) = src_opt {
                    for (&idx, master_key) in &self.master_keys {
                        dst_map.entry(idx).or_insert_with(|| {
                            derive_aes_kek(&src, master_key, &kek_gen, &key_gen)
                        });
                    }
                }
            }
            if self.header_key.is_none()
                && let (Some(kek_src), Some(mut header_key), Some(master_0)) = (
                    self.header_kek_source,
                    self.header_key_source,
                    self.master_keys.get(&0),
                )
            {
                let header_kek = derive_aes_kek(&kek_src, master_0, &kek_gen, &key_gen);
                aes_ecb_decrypt_block(&header_kek, (&mut header_key[..16]).try_into().unwrap());
                aes_ecb_decrypt_block(&header_kek, (&mut header_key[16..]).try_into().unwrap());
                self.header_key = Some(header_key);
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

    pub fn max_key_generation(&self) -> Option<u32> {
        let a = self.master_keys.keys().next_back().copied();
        let b = self.key_area_key_application.keys().next_back().copied();
        match (a, b) {
            (Some(x), Some(y)) => Some(x.max(y)),
            _ => a.or(b),
        }
        .map(|i| u32::from(i) + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keyset_parse_derivation_and_override() {
        let raw = "\
# comment\n; semi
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
        assert_eq!(ks.max_key_generation(), Some(19));
        assert!(ks.header_key.is_some() && ks.titlekek(0).is_some() && ks.titlekek(0x12).is_some());
        assert!(ks.key_area_key(KeyAreaKeyType::Application, 0x12).is_some());
        assert!(ks.key_area_key(KeyAreaKeyType::Ocean, 0).is_some());
        assert!(ks.key_area_key(KeyAreaKeyType::System, 0x12).is_some());
        assert_eq!(
            ks.merge_title_keys_str(
                "01000000000100000000000000000001 = 99887766554433221100ffeeddccbbaa\n"
            ),
            1
        );
        let dbg = format!("{ks:?}");
        assert!(
            !dbg.contains("00010203")
                && !dbg.contains("99887766")
                && dbg.contains("master_keys_count: 2")
                && dbg.contains("max_key_generation: Some(19)")
        );

        let ks2 = KeySet::parse_str(
            "master_key_00 = 000102030405060708090a0b0c0d0e0f\ntitlekek_source = f0e0d0c0b0a090807060504030201000\ntitlekek_00 = 1234567890abcdef1234567890abcdef\n",
        );
        assert_eq!(
            ks2.titlekek(0).unwrap(),
            &[
                0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab,
                0xcd, 0xef
            ]
        );
    }
}
