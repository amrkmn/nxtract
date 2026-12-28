use std::fs;
use std::path::Path;

pub const NACP_SIZE: usize = 0x4000;
const LANG_COUNT: usize = 16;
const LANG_ENTRY_SIZE: usize = 0x300;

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

impl Nacp {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < NACP_SIZE {
            return Err(format!(
                "Truncated NACP: expected 0x{NACP_SIZE:X} bytes, got 0x{:X}",
                data.len()
            ));
        }

        let mut titles = Vec::new();
        for (i, &lang) in NACP_LANGUAGES.iter().enumerate() {
            let base = i * LANG_ENTRY_SIZE;
            let name = read_nul_utf8(&data[base..base + 0x200]);
            let publisher = read_nul_utf8(&data[base + 0x200..base + 0x300]);
            if !name.is_empty() || !publisher.is_empty() {
                titles.push(NacpTitle {
                    language: lang,
                    name,
                    publisher,
                });
            }
        }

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
}
