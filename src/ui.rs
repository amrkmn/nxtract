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
        ["Base", "Update", "DLC", "NUP", "NX", "NSP"][self as usize]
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

fn format_display_version(display_ver: Option<&str>, fallback_ver: u32) -> String {
    match display_ver {
        Some(ver) if ver.starts_with(['v', 'V']) => ver.to_string(),
        Some(ver) => format!("v{ver}"),
        None => format_title_version(fallback_ver),
    }
}

pub fn inspect_nup_summary(path: &Path) -> Option<NupEntrySummary> {
    let container = NupContainer::open(path).ok()?;
    let packages = container.packages();
    let primary = packages
        .iter()
        .find(|pkg| pkg.launch_program())
        .or_else(|| packages.iter().find(|pkg| pkg.kind == NupPackageKind::Base))
        .or_else(|| packages.first())?;
    let newest_update = packages
        .iter()
        .filter(|pkg| pkg.kind == NupPackageKind::Update)
        .max_by_key(|pkg| pkg.version);
    let version_pkg = newest_update.unwrap_or(primary);
    let display_ver = version_pkg.metadata.display_version.as_deref().or_else(|| {
        newest_update
            .is_none()
            .then_some(primary.metadata.display_version.as_deref())
            .flatten()
    });
    Some(NupEntrySummary {
        title_name: primary.metadata.title_name.clone(),
        version_label: format_display_version(display_ver, version_pkg.version),
        package_count: packages.len(),
    })
}

pub fn inspect_nx_summary(path: &Path) -> Option<NupEntrySummary> {
    let archive = NxArchive::open(path).ok()?;
    let snapshots = archive.snapshots();
    let primary = snapshots
        .iter()
        .filter(|snap| snap.kind.is_update())
        .max_by_key(|snap| snap.numeric_version)
        .or_else(|| {
            snapshots
                .iter()
                .find(|snap| snap.kind == NxSnapshotKind::Base)
        })
        .or_else(|| snapshots.first())?;
    Some(NupEntrySummary {
        title_name: archive
            .applications()
            .first()
            .and_then(|app| app.title.clone()),
        version_label: format_display_version(
            primary.display_version.as_deref(),
            primary.numeric_version,
        ),
        package_count: snapshots.len(),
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
    cache: &HashMap<PathBuf, CachedArchiveSummary>,
) -> Vec<NspEntryMeta> {
    let mut entries: Vec<NspEntryMeta> = paths.iter().map(|p| parse_nsp_entry(p, cache)).collect();
    let mut newest: HashMap<Option<u64>, (u32, usize)> = HashMap::new();
    for (idx, e) in entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.kind == NspKind::Update)
    {
        let ver = e.version_num.unwrap_or(0);
        if !matches!(newest.get(&e.base_group), Some(&(best, _)) if best >= ver) {
            newest.insert(e.base_group, (ver, idx));
        }
    }
    for (idx, e) in entries
        .iter_mut()
        .enumerate()
        .filter(|(_, e)| e.kind == NspKind::Update)
    {
        if let Some(&(_, best)) = newest.get(&e.base_group) {
            e.is_newest_update = best == idx;
            e.is_skipped_update = best != idx;
        }
    }
    entries
}

fn parse_nsp_entry(path: &Path, cache: &HashMap<PathBuf, CachedArchiveSummary>) -> NspEntryMeta {
    let file_name = path.file_name().map_or_else(
        || path.display().to_string(),
        |s| s.to_string_lossy().into_owned(),
    );
    let stem = path
        .file_stem()
        .map_or_else(|| file_name.clone(), |s| s.to_string_lossy().into_owned());
    let size_bytes = fs::metadata(path).map_or(0, |m| m.len());

    if is_nup_path(path) || is_nx_path(path) {
        let (is_inspecting, summary) = match cache.get(path) {
            Some(CachedArchiveSummary::Loading) => (true, None),
            Some(CachedArchiveSummary::Loaded(loaded)) => (false, loaded.as_ref()),
            None => (false, None),
        };
        return NspEntryMeta {
            path: path.to_path_buf(),
            display_name: summary
                .and_then(|info| info.title_name.clone())
                .unwrap_or(stem),
            file_name,
            kind: if is_nx_path(path) {
                NspKind::Nx
            } else {
                NspKind::Nup
            },
            base_group: None,
            version_num: None,
            version_label: summary.map_or_else(|| "—".into(), |info| info.version_label.clone()),
            size_bytes,
            is_skipped_update: false,
            is_newest_update: false,
            nup_package_count: summary.map(|info| info.package_count),
            is_inspecting,
        };
    }

    let (mut title_id, mut version_num, mut version_label, mut parts) =
        (None, None, String::new(), Vec::new());
    let mut rest = stem.as_str();
    while let Some(open) = rest.find('[') {
        let before = rest[..open].trim();
        if !before.is_empty() {
            parts.push(before);
        }
        let Some(close) = rest[open + 1..].find(']') else {
            break;
        };
        let token = rest[open + 1..open + 1 + close].trim();
        if title_id.is_none() && token.len() == 16 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
            title_id = u64::from_str_radix(token, 16).ok();
        } else if version_num.is_none()
            && let Some(ver_raw) = token.strip_prefix(['v', 'V'])
        {
            if let Ok(ver) = ver_raw.parse::<u32>() {
                version_num = Some(ver);
                version_label = format_title_version(ver);
            } else if !ver_raw.is_empty()
                && ver_raw.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            {
                version_label = format!("v{ver_raw}");
            }
        }
        rest = &rest[open + 2 + close..];
    }
    if parts.is_empty() && !rest.trim().is_empty() {
        parts.push(rest.trim());
    }
    let display_name = if parts.is_empty() {
        stem.clone()
    } else {
        parts.join(" ").trim().into()
    };
    let lower_stem = stem.to_ascii_lowercase();
    let (kind, base_group) = if let Some(tid) = title_id {
        let kind = match tid & 0x0FFF {
            0x000 => NspKind::Base,
            0x800 => NspKind::Update,
            _ => NspKind::Dlc,
        };
        (kind, Some(tid & !0x0FFF))
    } else if lower_stem.contains("upd")
        || lower_stem.contains("update")
        || lower_stem.contains("patch")
    {
        (NspKind::Update, None)
    } else if lower_stem.contains("dlc") {
        (NspKind::Dlc, None)
    } else {
        (NspKind::Unknown, None)
    };
    if version_label.is_empty() {
        version_label = if matches!(kind, NspKind::Base | NspKind::Dlc) {
            "v0"
        } else {
            "—"
        }
        .into();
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

pub fn format_title_version(version: u32) -> String {
    if version == 0 {
        "v0".into()
    } else if version % 65536 == 0 {
        format!("v1.{}.0", version / 65536)
    } else {
        format!("v{version}")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "—".into();
    }
    let bytes_f = bytes as f64;
    if bytes_f >= 1073741824.0 {
        format!("{:.1} GB", bytes_f / 1073741824.0)
    } else if bytes_f >= 1048576.0 {
        format!("{:.0} MB", bytes_f / 1048576.0)
    } else if bytes_f >= 1024.0 {
        format!("{:.0} KB", bytes_f / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_duration_secs(secs: u64) -> String {
    match (secs / 60, secs % 60) {
        (0, rem_secs) => format!("{rem_secs} s"),
        (mins, 0) => format!("{mins} min"),
        (mins, rem_secs) => format!("{mins} min {rem_secs} s"),
    }
}

pub fn format_display_dir(path: &Path) -> String {
    let dir = path.parent().unwrap_or(path);
    #[cfg(not(windows))]
    if let Some(home) = dirs::home_dir()
        && let Ok(rel) = dir.strip_prefix(&home)
    {
        return if rel.as_os_str().is_empty() {
            "~".into()
        } else {
            format!("~/{}", rel.display())
        };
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
    let cmd = "xdg-open";
    #[cfg(target_os = "macos")]
    let cmd = "open";
    #[cfg(target_os = "windows")]
    let cmd = "explorer";
    let _ = Command::new(cmd).arg(path).spawn();
}

macro_rules! define_palette {
    ($($f:ident: ($d:expr, $l:expr)),* $(,)?) => {
        #[derive(Clone, Copy)]
        pub struct UiPalette { $(pub $f: Rgba),* }
        impl UiPalette {
            pub fn for_mode(dark: bool) -> Self {
                Self { $($f: rgb(if dark { $d } else { $l })),* }
            }
        }
    };
}

define_palette!(
    bg: (0x0f1012, 0xf5f6f8),
    chrome_bg: (0x121316, 0xffffff),
    card_bg: (0x141518, 0xffffff),
    row_active_bg: (0x181a1e, 0xf0f2f6),
    btn_bg: (0x1b1d22, 0xf3f4f7),
    btn_hover: (0x262930, 0xe6e8ee),
    log_bg: (0x0b0c0d, 0xf8f9fb),
    border: (0x26282d, 0xdde1e8),
    divider: (0x22242a, 0xe6e9ef),
    input_border: (0x2a2d34, 0xd0d5df),
    dashed_border: (0x343741, 0xc2c8d4),
    step_bg: (0x262930, 0xe8ebf1),
    track_bg: (0x262930, 0xe4e7ee),
    text: (0xe8e9ec, 0x14161a),
    text_secondary: (0xc9ccd3, 0x3a404c),
    text_muted: (0x9aa0ab, 0x636b78),
    accent: (0x3b82f6, 0x2563eb),
    accent_hover: (0x5294ff, 0x1d4ed8),
    accent_fg: (0xffffff, 0xffffff),
    progress: (0x60a5fa, 0x2563eb),
    base_bg: (0x1c2840, 0xe5efff),
    base_fg: (0x8db8ff, 0x1d5bbf),
    update_bg: (0x3a2d12, 0xfef3dc),
    update_fg: (0xf0b957, 0x9a6507),
    dlc_bg: (0x2f2142, 0xf2e9fe),
    dlc_fg: (0xc9a2ff, 0x6e36b5),
    neutral_badge_bg: (0x23262e, 0xebedf2),
    neutral_badge_fg: (0xc9ccd3, 0x4a505c),
    success: (0x6fd39b, 0x1c8a52),
    success_card_bg: (0x111b16, 0xedf9f2),
    success_card_border: (0x1f4a33, 0xb7e4cb),
    success_circle_bg: (0x12301f, 0xd4f2e1),
    success_sub: (0xa9b8af, 0x346b4d),
    error: (0xff8a80, 0xc9352b),
    error_card_bg: (0x1f1214, 0xfdf1f0),
    error_card_border: (0x5a2a2e, 0xf2c2be),
    error_circle_bg: (0x3d1a1e, 0xf9dad7),
    error_divider: (0x4a2428, 0xf0c9c6),
    error_body: (0xf1d9d6, 0x5c1a16),
    error_sub: (0xe0b8b4, 0x82322c),
    warn: (0xf0b957, 0xb37408),
);

pub const APP_ICON_PREFIX: &str = "desktop-icon-";
const APP_ICON_SVG: &str = include_str!("../assets/linux/nxtract.svg");

pub fn app_icon_asset(logical_px: f32, scale_factor: f32) -> SharedString {
    format!(
        "{APP_ICON_PREFIX}{}.svg",
        (logical_px * scale_factor).round().max(16.0) as u32
    )
    .into()
}

macro_rules! define_icons {
    ($($name:ident = $path:literal => $svg:literal),* $(,)?) => {
        $(pub const $name: &str = $path;)*
        fn lookup_icon(path: &str) -> Option<&'static [u8]> {
            match path { $($path => Some($svg),)* _ => None }
        }
    };
}

define_icons!(
    ICON_PLUS = "app-icons/plus.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>"##,
    ICON_CLIPBOARD = "app-icons/clipboard.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="8" y="3" width="8" height="4" rx="1"/><path d="M16 5h2a2 2 0 0 1 2 2v13a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h2"/></svg>"##,
    ICON_FILE = "app-icons/file.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/></svg>"##,
    ICON_X = "app-icons/x.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>"##,
    ICON_DOWNLOAD = "app-icons/download.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v12M6 11l6 6 6-6M5 20h14"/></svg>"##,
    ICON_CHECK = "app-icons/check.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12l5 5L20 7"/></svg>"##,
    ICON_CHECK_CIRCLE = "app-icons/check-circle.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 12.5l3 3 5-6"/></svg>"##,
    ICON_X_CIRCLE = "app-icons/x-circle.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M9 9l6 6M15 9l-6 6"/></svg>"##,
    ICON_MINUS_CIRCLE = "app-icons/minus-circle.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M8 12h8"/></svg>"##,
    ICON_CIRCLE = "app-icons/circle.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/></svg>"##,
    ICON_LOADER = "app-icons/loader.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><path d="M12 3a9 9 0 1 1-6.36 2.64"/></svg>"##,
    ICON_FOLDER = "app-icons/folder.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>"##,
    ICON_COPY = "app-icons/copy.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></svg>"##,
    ICON_ARROW_RIGHT = "app-icons/arrow-right.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>"##,
    ICON_INFO = "app-icons/info.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></svg>"##,
    ICON_ALERT = "app-icons/alert.svg" => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/></svg>"##,
);

pub struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if let Some(requested_px) = path
            .strip_prefix(APP_ICON_PREFIX)
            .and_then(|rest| rest.strip_suffix(".svg"))
            .and_then(|digits| digits.parse::<u32>().ok())
        {
            let clamped = requested_px.clamp(16, 512);
            let sized = APP_ICON_SVG.replacen(
                r#"width="256" height="256""#,
                &format!(r#"width="{clamped}" height="{clamped}""#),
                1,
            );
            return Ok(Some(Cow::Owned(sized.into_bytes())));
        }
        if let Some(bytes) = lookup_icon(path) {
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
