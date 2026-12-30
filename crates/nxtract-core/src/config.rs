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

fn deserialize_theme_pref<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ThemePref>, D::Error> {
    Ok(match Option::<String>::deserialize(d)?.as_deref() {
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

pub fn config_path() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let portable = dir.join("config.json");
        if portable.is_file() {
            return Some(portable);
        }
    }
    dirs::config_dir().map(|d| d.join("nxtract").join("config.json"))
}

pub fn load_config() -> AppConfig {
    if let Some(p) = config_path()
        && p.is_file()
    {
        return load_config_from(&p);
    }
    if let Some(legacy) = dirs::config_dir().map(|d| d.join("nsp-unpacker").join("config.json"))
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
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create {}: {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(config)
        .map_err(|e| format!("Failed to serialize config: {e}"))?;
    fs::write(path, json).map_err(|e| format!("Failed to write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_roundtrip_legacy_and_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nxtract").join("config.json");
        let cfg = AppConfig {
            keys_path: Some("/home/user/.switch/prod.keys".into()),
            theme: Some(ThemePref::Dark),
            last_output: Some("/home/user/Games/Out".into()),
            last_inputs: vec!["/home/user/Games/base.nsp".into()],
            cli_path_notice_dismissed: true,
            managed_cli_path: Some("/home/user/.local/bin/nxtract-cli".into()),
        };
        save_config_to(&path, &cfg).unwrap();
        assert_eq!(load_config_from(&path), cfg);

        let legacy = tmp.path().join("legacy.json");
        fs::write(
            &legacy,
            r#"{"nstool_path":"/bin/nstool","keys_path":"/tmp/prod.keys","theme":"system"}"#,
        )
        .unwrap();
        let loaded = load_config_from(&legacy);
        assert_eq!(
            (loaded.keys_path.as_deref(), loaded.theme),
            (Some("/tmp/prod.keys"), None)
        );

        assert_eq!(
            load_config_from(&tmp.path().join("missing.json")),
            AppConfig::default()
        );
        let broken = tmp.path().join("broken.json");
        fs::write(&broken, "{ bad").unwrap();
        assert_eq!(load_config_from(&broken), AppConfig::default());
    }
}
