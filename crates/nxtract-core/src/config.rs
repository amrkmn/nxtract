use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemePref {
    Light,
    Dark,
}

impl ThemePref {
    pub fn label(self) -> &'static str {
        match self {
            Self::Light => "Theme: Light",
            Self::Dark => "Theme: Dark",
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::Light => Self::Dark,
            Self::Dark => Self::Light,
        }
    }
}

fn deserialize_theme_pref<'de, D>(deserializer: D) -> Result<Option<ThemePref>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Option<String> = Option::deserialize(deserializer)?;
    Ok(match raw.as_deref() {
        Some("light") => Some(ThemePref::Light),
        Some("dark") => Some(ThemePref::Dark),
        _ => None,
    })
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub keys_path: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_theme_pref"
    )]
    pub theme: Option<ThemePref>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_output: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub last_inputs: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub cli_path_notice_dismissed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_cli_path: Option<String>,
}

/// Returns the active config.json path:
/// - Portable mode: `<exe_dir>/config.json` if it already exists next to the executable.
/// - Otherwise standard OS config directory:
///   - Linux:   `$XDG_CONFIG_HOME/nxtract/config.json` (`~/.config/nxtract/config.json`)
///   - macOS:   `~/Library/Application Support/nxtract/config.json`
///   - Windows: `%APPDATA%\nxtract\config.json`
pub fn config_path() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let portable = dir.join("config.json");
        if portable.is_file() {
            return Some(portable);
        }
    }
    dirs::config_dir().map(|dir| dir.join("nxtract").join("config.json"))
}

pub fn load_config() -> AppConfig {
    if let Some(path) = config_path()
        && path.is_file()
    {
        return load_config_from(&path);
    }
    // Migrate seamlessly from legacy nsp-unpacker config if present.
    if let Some(legacy) = dirs::config_dir().map(|dir| dir.join("nsp-unpacker").join("config.json"))
        && legacy.is_file()
    {
        return load_config_from(&legacy);
    }
    AppConfig::default()
}

pub fn load_config_from(path: &Path) -> AppConfig {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_config(config: &AppConfig) {
    if let Some(path) = config_path() {
        let _ = save_config_to(&path, config);
    }
}

pub fn save_config_to(path: &Path, config: &AppConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create config directory {}: {e}",
                parent.display()
            )
        })?;
    }
    let json = serde_json::to_string_pretty(config)
        .map_err(|e| format!("Failed to serialize config: {e}"))?;
    fs::write(path, json).map_err(|e| format!("Failed to write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nxtract").join("config.json");
        let cfg = AppConfig {
            keys_path: Some("/home/user/.switch/prod.keys".to_string()),
            theme: Some(ThemePref::Dark),
            last_output: Some("/home/user/Games/Out".to_string()),
            last_inputs: vec!["/home/user/Games/base.nsp".to_string()],
            cli_path_notice_dismissed: true,
            managed_cli_path: Some("/home/user/.local/bin/nxtract-cli".to_string()),
        };
        save_config_to(&path, &cfg).unwrap();
        let loaded = load_config_from(&path);
        assert_eq!(loaded, cfg);
    }

    #[test]
    fn test_legacy_config_with_nstool_path_and_system_theme_loads_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.json");
        fs::write(
            &path,
            r#"{"nstool_path": "/usr/local/bin/nstool", "keys_path": "/tmp/prod.keys", "theme": "system"}"#,
        )
        .unwrap();
        let loaded = load_config_from(&path);
        assert_eq!(loaded.keys_path.as_deref(), Some("/tmp/prod.keys"));
        assert_eq!(loaded.theme, None);
    }

    #[test]
    fn test_missing_or_invalid_config_returns_default() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing.json");
        assert_eq!(load_config_from(&missing), AppConfig::default());

        let broken = tmp.path().join("broken.json");
        fs::write(&broken, "{ not valid json").unwrap();
        assert_eq!(load_config_from(&broken), AppConfig::default());
    }
}
