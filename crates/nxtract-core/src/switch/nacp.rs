use std::fs;
use std::io::Read;
use std::path::Path;

use flate2::read::{DeflateDecoder, ZlibDecoder};

pub const NACP_SIZE: usize = 0x4000;
const LANG_COUNT: usize = 16;
const LANG_ENTRY_SIZE: usize = 0x300;
const TITLES_DATA_FORMAT_OFFSET: usize = 0x3215;
const TITLES_SECTION_SIZE: usize = 0x3000;
const MAX_DECOMPRESSED_TITLES_SIZE: usize = 32 * LANG_ENTRY_SIZE;

pub const NACP_LANGUAGES: [&str; LANG_COUNT] = [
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

/// Parsed Nintendo Switch `control.nacp` (`0x4000` bytes).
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

fn read_nul_utf8(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

fn parse_title_entries(buf: &[u8]) -> Vec<NacpTitle> {
    let mut titles = Vec::new();
    for (i, &lang) in NACP_LANGUAGES.iter().enumerate() {
        let base = i * LANG_ENTRY_SIZE;
        if base + LANG_ENTRY_SIZE > buf.len() {
            break;
        }
        let name = read_nul_utf8(&buf[base..base + 0x200]);
        let publisher = read_nul_utf8(&buf[base + 0x200..base + 0x300]);
        if !name.is_empty() || !publisher.is_empty() {
            titles.push(NacpTitle {
                language: lang,
                name,
                publisher,
            });
        }
    }
    titles
}

fn decompress_format1_titles(section: &[u8]) -> Option<Vec<u8>> {
    if section.len() < 2 {
        return None;
    }
    let data_size = u16::from_le_bytes(section[0..2].try_into().ok()?) as usize;
    let payload = section.get(2..2 + data_size)?;

    let mut out = Vec::new();
    let mut raw = DeflateDecoder::new(payload).take(MAX_DECOMPRESSED_TITLES_SIZE as u64);
    if raw.read_to_end(&mut out).is_ok() && !out.is_empty() {
        return Some(out);
    }

    out.clear();
    let mut zlib = ZlibDecoder::new(payload).take(MAX_DECOMPRESSED_TITLES_SIZE as u64);
    if zlib.read_to_end(&mut out).is_ok() && !out.is_empty() {
        return Some(out);
    }
    None
}

impl Nacp {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < NACP_SIZE {
            return Err(format!(
                "Truncated NACP: expected 0x{NACP_SIZE:X} bytes, got 0x{:X}",
                data.len()
            ));
        }

        let titles_data_format = data[TITLES_DATA_FORMAT_OFFSET];
        let titles = match titles_data_format {
            0 => parse_title_entries(&data[..TITLES_SECTION_SIZE]),
            1 => decompress_format1_titles(&data[..TITLES_SECTION_SIZE])
                .map(|buf| parse_title_entries(&buf))
                .unwrap_or_default(),
            _ => Vec::new(),
        };

        let supported_language_flag = u32::from_le_bytes(data[0x302C..0x3030].try_into().unwrap());
        let display_version = read_nul_utf8(&data[0x3060..0x3070]);
        let add_on_content_base_id = u64::from_le_bytes(data[0x3070..0x3078].try_into().unwrap());
        let save_data_owner_id = u64::from_le_bytes(data[0x3078..0x3080].try_into().unwrap());
        let user_account_save_data_size =
            u64::from_le_bytes(data[0x3080..0x3088].try_into().unwrap());
        let user_account_save_data_journal_size =
            u64::from_le_bytes(data[0x3088..0x3090].try_into().unwrap());
        let presence_group_id = u64::from_le_bytes(data[0x30B0..0x30B8].try_into().unwrap());
        let product_code = read_nul_utf8(&data[0x30F0..0x30F8]);

        Ok(Self {
            titles,
            supported_language_flag,
            display_version,
            add_on_content_base_id,
            save_data_owner_id,
            user_account_save_data_size,
            user_account_save_data_journal_size,
            presence_group_id,
            product_code,
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let data = fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        Self::parse(&data)
    }

    /// Preferred display `(name, publisher)` (AmericanEnglish → BritishEnglish → first non-empty).
    pub fn primary_title(&self) -> Option<(&str, &str)> {
        self.titles
            .iter()
            .find(|t| t.language == "AmericanEnglish" && !t.name.is_empty())
            .or_else(|| {
                self.titles
                    .iter()
                    .find(|t| t.language == "BritishEnglish" && !t.name.is_empty())
            })
            .or_else(|| self.titles.iter().find(|t| !t.name.is_empty()))
            .map(|t| (t.name.as_str(), t.publisher.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nacp_parse_and_primary_title() {
        let mut raw = vec![0u8; NACP_SIZE];
        // AmericanEnglish (index 0)
        raw[0..10].copy_from_slice(b"Test Title");
        raw[0x200..0x209].copy_from_slice(b"Test Corp");
        // Japanese (index 2)
        let jp = 2 * LANG_ENTRY_SIZE;
        raw[jp..jp + 4].copy_from_slice(b"Test");
        raw[0x3060..0x3065].copy_from_slice(b"1.2.3");
        raw[0x3078..0x3080].copy_from_slice(&0x0100_0000_0001_0000u64.to_le_bytes());

        let nacp = Nacp::parse(&raw).unwrap();
        assert_eq!(nacp.primary_title(), Some(("Test Title", "Test Corp")));
        assert_eq!(nacp.display_version, "1.2.3");
        assert_eq!(nacp.save_data_owner_id, 0x0100_0000_0001_0000);
        assert_eq!(nacp.titles.len(), 2);
    }

    #[test]
    fn test_nacp_parse_format1_compressed_titles() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        let mut uncompressed = vec![0u8; LANG_COUNT * LANG_ENTRY_SIZE];
        let title = b"The Legend of Zelda: Breath of the Wild";
        let publisher = b"Nintendo";
        uncompressed[..title.len()].copy_from_slice(title);
        uncompressed[0x200..0x200 + publisher.len()].copy_from_slice(publisher);

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&uncompressed).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut raw = vec![0u8; NACP_SIZE];
        raw[0..2].copy_from_slice(&(compressed.len() as u16).to_le_bytes());
        raw[2..2 + compressed.len()].copy_from_slice(&compressed);
        raw[0x3060..0x3065].copy_from_slice(b"1.9.0");
        raw[TITLES_DATA_FORMAT_OFFSET] = 1;

        let nacp = Nacp::parse(&raw).unwrap();
        assert_eq!(
            nacp.primary_title(),
            Some(("The Legend of Zelda: Breath of the Wild", "Nintendo"))
        );
        assert_eq!(nacp.display_version, "1.9.0");
    }
}
