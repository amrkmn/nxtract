use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use gpui_kit::*;
use nxtract_core::extractor::{is_nup_path, is_nx_path};
use nxtract_core::nup::{NupContainer, NupPackageKind};
use nxtract_core::nx::{NxArchive, NxSnapshotKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NspKind {
    Base,
    Update,
    Dlc,
    Nup,
    Nx,
    Unknown,
}

impl NspKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Base => "Base",
            Self::Update => "Update",
            Self::Dlc => "DLC",
            Self::Nup => "NUP",
            Self::Nx => "NX",
            Self::Unknown => "NSP",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NupEntrySummary {
    pub title_name: Option<String>,
    pub version_label: String,
    pub package_count: usize,
}

#[derive(Debug, Clone)]
pub enum CachedArchiveSummary {
    Loading,
    Loaded(Option<NupEntrySummary>),
}

pub fn inspect_nup_summary(path: &Path) -> Option<NupEntrySummary> {
    let container = NupContainer::open(path).ok()?;
    let pkgs = container.packages();
    let primary = pkgs
        .iter()
        .find(|p| p.launch_program())
        .or_else(|| pkgs.iter().find(|p| p.kind == NupPackageKind::Base))
        .or_else(|| pkgs.first())?;
    let title_name = primary.metadata.title_name.clone();
    let newest_update = pkgs
        .iter()
        .filter(|p| p.kind == NupPackageKind::Update)
        .max_by_key(|p| p.version);
    let version_pkg = newest_update.unwrap_or(primary);
    let version_label = if let Some(ref dv) = version_pkg.metadata.display_version {
        if dv.starts_with('v') || dv.starts_with('V') {
            dv.clone()
        } else {
            format!("v{dv}")
        }
    } else if newest_update.is_some() {
        format_title_version(version_pkg.version)
    } else if let Some(ref dv) = primary.metadata.display_version {
        if dv.starts_with('v') || dv.starts_with('V') {
            dv.clone()
        } else {
            format!("v{dv}")
        }
    } else {
        format_title_version(primary.version)
    };
    Some(NupEntrySummary {
        title_name,
        version_label,
        package_count: pkgs.len(),
    })
}

pub fn inspect_nx_summary(path: &Path) -> Option<NupEntrySummary> {
    let archive = NxArchive::open(path).ok()?;
    let title_name = archive.applications().first().and_then(|a| a.title.clone());
    let snaps = archive.snapshots();
    let newest_update = snaps
        .iter()
        .filter(|s| s.kind.is_update())
        .max_by_key(|s| s.numeric_version);
    let primary = newest_update
        .or_else(|| snaps.iter().find(|s| s.kind == NxSnapshotKind::Base))
        .or_else(|| snaps.first())?;
    let version_label = if let Some(ref dv) = primary.display_version {
        if dv.starts_with('v') || dv.starts_with('V') {
            dv.clone()
        } else {
            format!("v{dv}")
        }
    } else {
        format_title_version(primary.numeric_version)
    };
    Some(NupEntrySummary {
        title_name,
        version_label,
        package_count: snaps.len(),
    })
}

#[derive(Debug, Clone)]
pub struct NspEntryMeta {
    pub path: PathBuf,
    pub display_name: String,
    pub file_name: String,
    pub kind: NspKind,
    pub base_group: Option<u64>,
    pub version_num: Option<u32>,
    pub version_label: String,
    pub size_bytes: u64,
    pub is_skipped_update: bool,
    pub is_newest_update: bool,
    pub nup_package_count: Option<usize>,
    pub is_inspecting: bool,
}

pub fn analyze_nsp_entries(
    paths: &[PathBuf],
    nup_cache: &HashMap<PathBuf, CachedArchiveSummary>,
) -> Vec<NspEntryMeta> {
    let mut entries: Vec<NspEntryMeta> = paths
        .iter()
        .map(|p| parse_nsp_entry(p, nup_cache))
        .collect();

    // Find newest update per base_group (or globally if base_group is None)
    let mut newest_update: HashMap<Option<u64>, (u32, usize)> = HashMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.kind == NspKind::Update {
            let ver = entry.version_num.unwrap_or(0);
            match newest_update.get(&entry.base_group) {
                Some(&(best_ver, _)) if best_ver >= ver => {}
                _ => {
                    newest_update.insert(entry.base_group, (ver, idx));
                }
            }
        }
    }

    for (idx, entry) in entries.iter_mut().enumerate() {
        if entry.kind == NspKind::Update
            && let Some(&(_, best_idx)) = newest_update.get(&entry.base_group)
        {
            if best_idx == idx {
                entry.is_newest_update = true;
            } else {
                entry.is_skipped_update = true;
            }
        }
    }

    entries
}

fn parse_nsp_entry(
    path: &Path,
    nup_cache: &HashMap<PathBuf, CachedArchiveSummary>,
) -> NspEntryMeta {
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| file_name.clone());

    let size_bytes = fs::metadata(path).map(|m| m.len()).unwrap_or(0);

    if is_nup_path(path) || is_nx_path(path) {
        let is_nx = is_nx_path(path);
        let (is_inspecting, summary) = match nup_cache.get(path) {
            Some(CachedArchiveSummary::Loading) => (true, None),
            Some(CachedArchiveSummary::Loaded(s)) => (false, s.as_ref()),
            None => (false, None),
        };
        let display_name = summary
            .and_then(|s| s.title_name.clone())
            .unwrap_or_else(|| stem.clone());
        let version_label = summary
            .map(|s| s.version_label.clone())
            .unwrap_or_else(|| "—".to_string());
        let nup_package_count = summary.map(|s| s.package_count);
        return NspEntryMeta {
            path: path.to_path_buf(),
            display_name,
            file_name,
            kind: if is_nx { NspKind::Nx } else { NspKind::Nup },
            base_group: None,
            version_num: None,
            version_label,
            size_bytes,
            is_skipped_update: false,
            is_newest_update: false,
            nup_package_count,
            is_inspecting,
        };
    }

    let mut title_id: Option<u64> = None;
    let mut version_num: Option<u32> = None;
    let mut version_label = String::new();
    let mut name_parts: Vec<&str> = Vec::new();

    // Scan bracketed tokens like [010012A0B0C00000] and [v131072] or [v1.2.1]
    let mut rest = stem.as_str();
    while let Some(open) = rest.find('[') {
        let before = rest[..open].trim();
        if !before.is_empty() {
            name_parts.push(before);
        }
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find(']') {
            let token = after_open[..close].trim();
            if title_id.is_none()
                && token.len() == 16
                && token.bytes().all(|b| b.is_ascii_hexdigit())
            {
                title_id = u64::from_str_radix(token, 16).ok();
            } else if version_num.is_none()
                && let Some(v_raw) = token.strip_prefix('v').or_else(|| token.strip_prefix('V'))
            {
                if let Ok(n) = v_raw.parse::<u32>() {
                    version_num = Some(n);
                    version_label = format_title_version(n);
                } else if !v_raw.is_empty()
                    && v_raw.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                {
                    version_label = format!("v{v_raw}");
                }
            }
            rest = &after_open[close + 1..];
        } else {
            break;
        }
    }
    let tail = rest.trim();
    if !tail.is_empty() && name_parts.is_empty() {
        name_parts.push(tail);
    }

    let display_name = if name_parts.is_empty() {
        stem.clone()
    } else {
        name_parts.join(" ").trim().to_string()
    };

    let lower = stem.to_ascii_lowercase();
    let (kind, base_group) = if let Some(tid) = title_id {
        let low = tid & 0x0FFF;
        let group = tid & !0x0FFF;
        if low == 0x000 {
            (NspKind::Base, Some(group))
        } else if low == 0x800 {
            (NspKind::Update, Some(group))
        } else {
            (NspKind::Dlc, Some(group))
        }
    } else if lower.contains("upd") || lower.contains("update") || lower.contains("patch") {
        (NspKind::Update, None)
    } else if lower.contains("dlc") {
        (NspKind::Dlc, None)
    } else {
        (NspKind::Unknown, None)
    };

    if version_label.is_empty() {
        if kind == NspKind::Base || kind == NspKind::Dlc {
            version_label = "v0".to_string();
        } else {
            version_label = "—".to_string();
        }
    }

    NspEntryMeta {
        path: path.to_path_buf(),
        display_name,
        file_name,
        kind,
        base_group,
        version_num,
        version_label,
        size_bytes,
        is_skipped_update: false,
        is_newest_update: false,
        nup_package_count: None,
        is_inspecting: false,
    }
}

pub fn format_title_version(v: u32) -> String {
    if v == 0 {
        "v0".to_string()
    } else if v % 65536 == 0 {
        format!("v1.{}.0", v / 65536)
    } else {
        format!("v{v}")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "—".to_string();
    }
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.0} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_duration_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs} s")
    } else {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{mins} min")
        } else {
            format!("{mins} min {rem} s")
        }
    }
}

pub fn format_display_dir(path: &Path) -> String {
    let dir = path.parent().unwrap_or(path);
    #[cfg(not(windows))]
    if let Some(home) = dirs::home_dir()
        && let Ok(rel) = dir.strip_prefix(&home)
    {
        if rel.as_os_str().is_empty() {
            return "~".to_string();
        }
        return format!("~/{}", rel.display());
    }
    dir.display().to_string()
}

pub fn wrappable_path(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    for ch in text.chars() {
        out.push(ch);
        if matches!(ch, '/' | '\\' | ']' | '_') {
            out.push('\u{200B}');
        }
    }
    out
}

pub fn open_in_file_manager(path: &Path) {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(path).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(path).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("explorer").arg(path).spawn();
    }
}

#[derive(Clone, Copy)]
pub struct UiPalette {
    pub bg: Rgba,
    pub chrome_bg: Rgba,
    pub card_bg: Rgba,
    pub row_active_bg: Rgba,
    pub btn_bg: Rgba,
    pub btn_hover: Rgba,
    pub log_bg: Rgba,
    pub border: Rgba,
    pub divider: Rgba,
    pub input_border: Rgba,
    pub dashed_border: Rgba,
    pub step_bg: Rgba,
    pub track_bg: Rgba,
    pub text: Rgba,
    pub text_secondary: Rgba,
    pub text_muted: Rgba,
    pub accent: Rgba,
    pub accent_hover: Rgba,
    pub accent_fg: Rgba,
    pub progress: Rgba,
    pub base_bg: Rgba,
    pub base_fg: Rgba,
    pub update_bg: Rgba,
    pub update_fg: Rgba,
    pub dlc_bg: Rgba,
    pub dlc_fg: Rgba,
    pub neutral_badge_bg: Rgba,
    pub neutral_badge_fg: Rgba,
    pub success: Rgba,
    pub success_card_bg: Rgba,
    pub success_card_border: Rgba,
    pub success_circle_bg: Rgba,
    pub success_sub: Rgba,
    pub error: Rgba,
    pub error_card_bg: Rgba,
    pub error_card_border: Rgba,
    pub error_circle_bg: Rgba,
    pub error_divider: Rgba,
    pub error_body: Rgba,
    pub error_sub: Rgba,
    pub warn: Rgba,
}

impl UiPalette {
    pub fn for_mode(is_dark: bool) -> Self {
        if is_dark {
            Self {
                bg: rgb(0x0f1012),
                chrome_bg: rgb(0x121316),
                card_bg: rgb(0x141518),
                row_active_bg: rgb(0x181a1e),
                btn_bg: rgb(0x1b1d22),
                btn_hover: rgb(0x262930),
                log_bg: rgb(0x0b0c0d),
                border: rgb(0x26282d),
                divider: rgb(0x22242a),
                input_border: rgb(0x2a2d34),
                dashed_border: rgb(0x343741),
                step_bg: rgb(0x262930),
                track_bg: rgb(0x262930),
                text: rgb(0xe8e9ec),
                text_secondary: rgb(0xc9ccd3),
                text_muted: rgb(0x9aa0ab),
                accent: rgb(0x3b82f6),
                accent_hover: rgb(0x5294ff),
                accent_fg: rgb(0xffffff),
                progress: rgb(0x60a5fa),
                base_bg: rgb(0x1c2840),
                base_fg: rgb(0x8db8ff),
                update_bg: rgb(0x3a2d12),
                update_fg: rgb(0xf0b957),
                dlc_bg: rgb(0x2f2142),
                dlc_fg: rgb(0xc9a2ff),
                neutral_badge_bg: rgb(0x23262e),
                neutral_badge_fg: rgb(0xc9ccd3),
                success: rgb(0x6fd39b),
                success_card_bg: rgb(0x111b16),
                success_card_border: rgb(0x1f4a33),
                success_circle_bg: rgb(0x12301f),
                success_sub: rgb(0xa9b8af),
                error: rgb(0xff8a80),
                error_card_bg: rgb(0x1f1214),
                error_card_border: rgb(0x5a2a2e),
                error_circle_bg: rgb(0x3d1a1e),
                error_divider: rgb(0x4a2428),
                error_body: rgb(0xf1d9d6),
                error_sub: rgb(0xe0b8b4),
                warn: rgb(0xf0b957),
            }
        } else {
            Self {
                bg: rgb(0xf5f6f8),
                chrome_bg: rgb(0xffffff),
                card_bg: rgb(0xffffff),
                row_active_bg: rgb(0xf0f2f6),
                btn_bg: rgb(0xf3f4f7),
                btn_hover: rgb(0xe6e8ee),
                log_bg: rgb(0xf8f9fb),
                border: rgb(0xdde1e8),
                divider: rgb(0xe6e9ef),
                input_border: rgb(0xd0d5df),
                dashed_border: rgb(0xc2c8d4),
                step_bg: rgb(0xe8ebf1),
                track_bg: rgb(0xe4e7ee),
                text: rgb(0x14161a),
                text_secondary: rgb(0x3a404c),
                text_muted: rgb(0x636b78),
                accent: rgb(0x2563eb),
                accent_hover: rgb(0x1d4ed8),
                accent_fg: rgb(0xffffff),
                progress: rgb(0x2563eb),
                base_bg: rgb(0xe5efff),
                base_fg: rgb(0x1d5bbf),
                update_bg: rgb(0xfef3dc),
                update_fg: rgb(0x9a6507),
                dlc_bg: rgb(0xf2e9fe),
                dlc_fg: rgb(0x6e36b5),
                neutral_badge_bg: rgb(0xebedf2),
                neutral_badge_fg: rgb(0x4a505c),
                success: rgb(0x1c8a52),
                success_card_bg: rgb(0xedf9f2),
                success_card_border: rgb(0xb7e4cb),
                success_circle_bg: rgb(0xd4f2e1),
                success_sub: rgb(0x346b4d),
                error: rgb(0xc9352b),
                error_card_bg: rgb(0xfdf1f0),
                error_card_border: rgb(0xf2c2be),
                error_circle_bg: rgb(0xf9dad7),
                error_divider: rgb(0xf0c9c6),
                error_body: rgb(0x5c1a16),
                error_sub: rgb(0x82322c),
                warn: rgb(0xb37408),
            }
        }
    }
}

pub const APP_ICON_PREFIX: &str = "desktop-icon-";
const APP_ICON_SVG: &str = include_str!("../assets/linux/nxtract.svg");

pub fn app_icon_asset(logical_px: f32, scale_factor: f32) -> SharedString {
    let px_size = (logical_px * scale_factor).round().max(16.0) as u32;
    format!("{APP_ICON_PREFIX}{px_size}.svg").into()
}

// Crisp monochrome vector icons rendered natively by GPUI's `svg()` element
// at exact physical device pixels (zero bitmap downscale aliasing).
pub const ICON_PLUS: &str = "app-icons/plus.svg";
pub const ICON_CLIPBOARD: &str = "app-icons/clipboard.svg";
pub const ICON_FILE: &str = "app-icons/file.svg";
pub const ICON_X: &str = "app-icons/x.svg";
pub const ICON_DOWNLOAD: &str = "app-icons/download.svg";
pub const ICON_CHECK: &str = "app-icons/check.svg";
pub const ICON_CHECK_CIRCLE: &str = "app-icons/check-circle.svg";
pub const ICON_X_CIRCLE: &str = "app-icons/x-circle.svg";
pub const ICON_MINUS_CIRCLE: &str = "app-icons/minus-circle.svg";
pub const ICON_CIRCLE: &str = "app-icons/circle.svg";
pub const ICON_LOADER: &str = "app-icons/loader.svg";
pub const ICON_FOLDER: &str = "app-icons/folder.svg";
pub const ICON_COPY: &str = "app-icons/copy.svg";
pub const ICON_ARROW_RIGHT: &str = "app-icons/arrow-right.svg";
pub const ICON_INFO: &str = "app-icons/info.svg";
pub const ICON_ALERT: &str = "app-icons/alert.svg";

pub struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if let Some(px_str) = path
            .strip_prefix(APP_ICON_PREFIX)
            .and_then(|s| s.strip_suffix(".svg"))
            && let Ok(px_size) = px_str.parse::<u32>()
        {
            let clamped = px_size.clamp(16, 512);
            let sized = APP_ICON_SVG.replacen(
                r#"width="256" height="256""#,
                &format!(r#"width="{clamped}" height="{clamped}""#),
                1,
            );
            return Ok(Some(Cow::Owned(sized.into_bytes())));
        }
        let svg_bytes: Option<&'static [u8]> = match path {
            ICON_PLUS => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>"##,
            ),
            ICON_CLIPBOARD => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="8" y="3" width="8" height="4" rx="1"/><path d="M16 5h2a2 2 0 0 1 2 2v13a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h2"/></svg>"##,
            ),
            ICON_FILE => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/></svg>"##,
            ),
            ICON_X => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>"##,
            ),
            ICON_DOWNLOAD => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v12M6 11l6 6 6-6M5 20h14"/></svg>"##,
            ),
            ICON_CHECK => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12l5 5L20 7"/></svg>"##,
            ),
            ICON_CHECK_CIRCLE => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 12.5l3 3 5-6"/></svg>"##,
            ),
            ICON_X_CIRCLE => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M9 9l6 6M15 9l-6 6"/></svg>"##,
            ),
            ICON_MINUS_CIRCLE => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M8 12h8"/></svg>"##,
            ),
            ICON_CIRCLE => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/></svg>"##,
            ),
            ICON_LOADER => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><path d="M12 3a9 9 0 1 1-6.36 2.64"/></svg>"##,
            ),
            ICON_FOLDER => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>"##,
            ),
            ICON_COPY => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></svg>"##,
            ),
            ICON_ARROW_RIGHT => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>"##,
            ),
            ICON_INFO => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></svg>"##,
            ),
            ICON_ALERT => Some(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/></svg>"##,
            ),
            _ => None,
        };
        if let Some(bytes) = svg_bytes {
            return Ok(Some(Cow::Borrowed(bytes)));
        }
        gpui_kit::assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        gpui_kit::assets::Assets.list(path)
    }
}

pub fn icon_svg(path: &'static str, size_px: f32, color: Rgba) -> Svg {
    svg()
        .path(path)
        .size(px(size_px))
        .text_color(color)
        .flex_shrink_0()
}
