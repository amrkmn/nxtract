use std::fs;
use std::io::Read;
use std::path::Path;

use flate2::read::{DeflateDecoder, ZlibDecoder};

use crate::switch::io::{BoolErr, StrErr, cstr, le_u16, le_u32, le_u64};

pub const NACP_SIZE: usize = 0x4000;
const LANG_ENTRY_SZ: usize = 0x300;
const MAX_DECOMP: u64 = 32 * LANG_ENTRY_SZ as u64;

pub const NACP_LANGUAGES: [&str; 16] = [
    "AmericanEnglish",
    "BritishEnglish",
    "Japanese",
    "French",
    "German",
    "LatinAmericanSpanish",
    "Spanish",
    "Italian",
    "Dutch",
    "CanadianFrench",
    "Portuguese",
    "Russian",
    "Korean",
    "TraditionalChinese",
    "SimplifiedChinese",
    "BrazilianPortuguese",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NacpTitle {
    pub language: &'static str,
    pub name: String,
    pub publisher: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nacp {
    pub titles: Vec<NacpTitle>,
    pub supported_language_flag: u32,
    pub display_version: String,
    pub add_on_content_base_id: u64,
    pub save_data_owner_id: u64,
    pub user_account_save_data_size: u64,
    pub user_account_save_data_journal_size: u64,
    pub presence_group_id: u64,
    pub product_code: String,
}

fn parse_titles(buf: &[u8]) -> Vec<NacpTitle> {
    NACP_LANGUAGES
        .iter()
        .enumerate()
        .filter_map(|(idx, &language)| {
            let base = idx * LANG_ENTRY_SZ;
            let entry = buf.get(base..base + LANG_ENTRY_SZ)?;
            let (name, publisher) = (
                cstr(&entry[..0x200]).trim().to_string(),
                cstr(&entry[0x200..]).trim().to_string(),
            );
            (!name.is_empty() || !publisher.is_empty()).then_some(NacpTitle {
                language,
                name,
                publisher,
            })
        })
        .collect()
}

fn decompress_fmt1(sec: &[u8]) -> Option<Vec<u8>> {
    let payload = sec.get(2..2 + le_u16(sec, 0) as usize)?;
    let mut out = Vec::new();
    if DeflateDecoder::new(payload)
        .take(MAX_DECOMP)
        .read_to_end(&mut out)
        .is_ok()
        && !out.is_empty()
    {
        return Some(out);
    }
    out.clear();
    (ZlibDecoder::new(payload)
        .take(MAX_DECOMP)
        .read_to_end(&mut out)
        .is_ok()
        && !out.is_empty())
    .then_some(out)
}

impl Nacp {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        (data.len() >= NACP_SIZE).or_err("Truncated NACP")?;
        let titles = match data[0x3215] {
            0 => parse_titles(&data[..0x3000]),
            1 => decompress_fmt1(&data[..0x3000])
                .map(|raw| parse_titles(&raw))
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        Ok(Self {
            titles,
            supported_language_flag: le_u32(data, 0x302C),
            display_version: cstr(&data[0x3060..0x3070]).trim().to_string(),
            add_on_content_base_id: le_u64(data, 0x3070),
            save_data_owner_id: le_u64(data, 0x3078),
            user_account_save_data_size: le_u64(data, 0x3080),
            user_account_save_data_journal_size: le_u64(data, 0x3088),
            presence_group_id: le_u64(data, 0x30B0),
            product_code: cstr(&data[0x30F0..0x30F8]).trim().to_string(),
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        Self::parse(&fs::read(path).ctx("read NACP")?)
    }

    pub fn primary_title(&self) -> Option<(&str, &str)> {
        ["AmericanEnglish", "BritishEnglish"]
            .iter()
            .find_map(|&lang| {
                self.titles
                    .iter()
                    .find(|title| title.language == lang && !title.name.is_empty())
            })
            .or_else(|| self.titles.iter().find(|title| !title.name.is_empty()))
            .map(|title| (title.name.as_str(), title.publisher.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::Write;

    #[test]
    fn test_nacp_parse_raw_and_compressed() {
        let mut raw = vec![0u8; NACP_SIZE];
        raw[0..10].copy_from_slice(b"Test Title");
        raw[0x200..0x209].copy_from_slice(b"Test Corp");
        raw[2 * LANG_ENTRY_SZ..2 * LANG_ENTRY_SZ + 4].copy_from_slice(b"Test");
        raw[0x3060..0x3065].copy_from_slice(b"1.2.3");
        raw[0x3078..0x3080].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());
        let n = Nacp::parse(&raw).unwrap();
        assert_eq!(n.primary_title(), Some(("Test Title", "Test Corp")));
        assert_eq!(
            (
                n.display_version.as_str(),
                n.save_data_owner_id,
                n.titles.len()
            ),
            ("1.2.3", 0x0100_0000_0001_0000, 2)
        );

        let mut unc = vec![0u8; 16 * LANG_ENTRY_SZ];
        unc[..39].copy_from_slice(b"The Legend of Zelda: Breath of the Wild");
        unc[0x200..0x208].copy_from_slice(b"Nintendo");
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&unc).unwrap();
        let comp = enc.finish().unwrap();
        let mut raw2 = vec![0u8; NACP_SIZE];
        raw2[..2].copy_from_slice(&(comp.len() as u16).to_le_bytes());
        raw2[2..2 + comp.len()].copy_from_slice(&comp);
        raw2[0x3060..0x3065].copy_from_slice(b"1.9.0");
        raw2[0x3215] = 1;
        let n2 = Nacp::parse(&raw2).unwrap();
        assert_eq!(
            n2.primary_title(),
            Some(("The Legend of Zelda: Breath of the Wild", "Nintendo"))
        );
        assert_eq!(n2.display_version, "1.9.0");
    }
}
