#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ui_helpers;

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, IconName, InteractiveElementExt as _, StyledExt as _,
    Theme, ThemeMode, TitleBar,
    WindowExt as _,
    button::{Button, ButtonVariants as _},
    dialog::{DialogDescription, DialogFooter},
    h_flex,
    input::{Input, InputState, Textarea, TextareaState},
    label::Label,
    scroll::ScrollableElement as _,
    tooltip::Tooltip,
    v_flex, window_corner_radii,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use nxtract_core::config::{AppConfig, ThemePref, load_config, save_config};
use nxtract_core::extractor::{
    APP_NAME, APP_VERSION, Extractor, InputBatchKind, NSTOOL_CREDIT, ProgressEvent, RealRunner,
    ResumeStatus, check_resumable, classify_inputs, detect_nstool, detect_prod_keys,
    expand_user_path, is_nup_path, is_switch_package_path, parse_nsp_paths,
};

use ui_helpers::{
    AppAssets, ICON_ALERT, ICON_ARROW_RIGHT, ICON_CHECK, ICON_CHECK_CIRCLE, ICON_CIRCLE,
    ICON_CLIPBOARD, ICON_COPY, ICON_DOWNLOAD, ICON_FILE, ICON_FOLDER, ICON_INFO, ICON_LOADER,
    ICON_MINUS_CIRCLE, ICON_PLUS, ICON_X, ICON_X_CIRCLE, NspEntryMeta, NspKind, NupEntrySummary,
    UiPalette, analyze_nsp_entries, app_icon_asset, format_bytes, format_display_dir,
    format_duration_secs, icon_svg, inspect_nup_summary, open_in_file_manager, wrappable_path,
};

const OWN_LICENSE: &str = include_str!("../LICENSE");
const NSTOOL_LICENSE: &str = include_str!("../licenses/NSTool-MIT.txt");
const GEIST_LICENSE: &str = include_str!("../licenses/Geist-OFL.txt");

const UI_FONT_FAMILY: &str = "Geist";
const MONO_FONT_FAMILY: &str = "Geist Mono";

fn load_embedded_fonts(cx: &App) {
    let fonts = vec![
        Cow::Borrowed(include_bytes!("../assets/fonts/Geist-Regular.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/Geist-Medium.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/Geist-SemiBold.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/Geist-Bold.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/GeistMono-Regular.ttf").as_slice()),
    ];
    let _ = cx.text_system().add_fonts(fonts);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppScreen {
    Ready,
    Extracting,
    Finished,
    Failed,
}

#[derive(Clone)]
struct OutputItem {
    title: String,
    subtitle: String,
    path: PathBuf,
    is_dlc: bool,
}

enum WorkerMessage {
    Log(String),
    Progress(ProgressEvent),
    Done(PathBuf),
    Error(String),
}

struct UnpackerApp {
    screen: AppScreen,
    tool_input: Entity<InputState>,
    keys_input: Entity<InputState>,
    output_input: Entity<InputState>,
    auto_output_path: Option<String>,
    nsp_paths: Vec<PathBuf>,
    nup_cache: HashMap<PathBuf, Option<NupEntrySummary>>,
    last_run_entries: Vec<NspEntryMeta>,
    log_lines: Vec<String>,
    log_buffer: String,
    log_scroll_handle: ScrollHandle,
    log_auto_follow: bool,
    log_copied: bool,
    theme_pref: ThemePref,
    running: bool,
    cancelled: Arc<AtomicBool>,
    indeterminate: bool,
    progress_value: f32,
    percent_text: String,
    stage_title: String,
    stage_detail: String,
    current_stage: usize, // 0: Unpack & metadata, 1: ExeFS, 2: RomFS, 3: DLC & cleanup
    active_unpack_index: Option<usize>,
    failed_stage: Option<usize>,
    run_started: Option<Instant>,
    elapsed_secs: u64,
    last_output_dir: Option<PathBuf>,
    output_items: Vec<OutputItem>,
    last_error: String,
    pending_session: Option<(String, Vec<String>)>,
    show_resume_banner: bool,
}

impl Drop for UnpackerApp {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

fn build_file_tooltip(
    file_name: String,
    dir_display: String,
    pal: UiPalette,
    window: &mut Window,
    cx: &mut App,
) -> AnyView {
    let wrapped_file = wrappable_path(&file_name);
    let wrapped_dir = wrappable_path(&dir_display);
    Tooltip::element(move |_, _| {
        v_flex()
            .max_w(px(460.0))
            .gap(px(3.0))
            .py(px(2.0))
            .child(
                div()
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .font_semibold()
                    .text_color(pal.text)
                    .child(wrapped_file.clone()),
            )
            .child(
                div()
                    .font_family(MONO_FONT_FAMILY)
                    .text_size(px(11.0))
                    .line_height(px(15.0))
                    .text_color(pal.text_muted)
                    .child(wrapped_dir.clone()),
            )
    })
    .build(window, cx)
}

fn build_path_tooltip(
    label: &'static str,
    path_display: String,
    pal: UiPalette,
    window: &mut Window,
    cx: &mut App,
) -> AnyView {
    let wrapped = wrappable_path(&path_display);
    Tooltip::element(move |_, _| {
        v_flex()
            .max_w(px(460.0))
            .gap(px(3.0))
            .py(px(2.0))
            .child(
                div()
                    .text_size(px(11.0))
                    .font_semibold()
                    .text_color(pal.text_muted)
                    .child(label),
            )
            .child(
                div()
                    .font_family(MONO_FONT_FAMILY)
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text)
                    .child(wrapped.clone()),
            )
    })
    .build(window, cx)
}

fn clickable_button(id: impl Into<ElementId>, disabled: bool) -> Button {
    let btn = Button::new(id).disabled(disabled);
    if disabled { btn } else { btn.cursor_pointer() }
}

fn open_notice_dialog(
    window: &mut Window,
    cx: &mut App,
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
) {
    let title: SharedString = title.into();
    let description: SharedString = description.into();
    window.open_dialog(cx, move |dialog, _, _| {
        dialog
            .title(title.clone())
            .overlay(true)
            .overlay_closable(true)
            .close_button(false)
            .child(DialogDescription::new().child(description.clone()))
            .footer(
                DialogFooter::new().child(
                    clickable_button("notice-ok", false)
                        .label("OK")
                        .primary()
                        .on_click(|_, window, cx| {
                            window.close_dialog(cx);
                        }),
                ),
            )
    });
}

fn apply_theme_pref(pref: ThemePref, window: &mut Window, cx: &mut App) {
    match pref {
        ThemePref::Light => Theme::change(ThemeMode::Light, Some(window), cx),
        ThemePref::Dark => Theme::change(ThemeMode::Dark, Some(window), cx),
    }
    Theme::update(cx, |theme| {
        theme.font_family = UI_FONT_FAMILY.into();
        theme.mono_font_family = MONO_FONT_FAMILY.into();
        theme.window_radius = px(10.0);
        let is_dark = theme.mode.is_dark();
        let pal = UiPalette::for_mode(is_dark);
        theme.colors.background = pal.bg.into();
        theme.colors.foreground = pal.text.into();
        theme.colors.muted_foreground = pal.text_muted.into();
        theme.colors.border = pal.input_border.into();
        theme.colors.input = pal.input_border.into();
        theme.colors.secondary = pal.btn_bg.into();
        theme.colors.secondary_hover = pal.btn_hover.into();
        theme.colors.primary = pal.accent.into();
        theme.colors.primary_hover = pal.accent_hover.into();
        theme.colors.primary_foreground = pal.accent_fg.into();
        theme.colors.title_bar = pal.chrome_bg.into();
        theme.colors.title_bar_border = pal.divider.into();
        let alpha = if is_dark { 0.68 } else { 0.45 };
        theme.colors.overlay = hsla(0.0, 0.0, 0.0, alpha);
    });
}

fn format_count(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        let rem = s.len() - i;
        if i > 0 && rem % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn detect_stage_from_log(line: &str) -> Option<usize> {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.starts_with("Extracting DLC ")
        || trimmed.starts_with("DLC ")
        || trimmed.starts_with("Done.")
    {
        Some(3)
    } else if trimmed.contains(": RomFS")
        || lower.starts_with("[romfs]")
        || trimmed.starts_with("Extracting Update ")
    {
        Some(2)
    } else if trimmed.contains(": ExeFS")
        || lower.starts_with("[exefs]")
        || trimmed.starts_with("Extracting game ")
        || trimmed.starts_with("Extracting Base ")
    {
        Some(1)
    } else if trimmed.starts_with("Extracting NSP ")
        || trimmed.starts_with("Extracting Switch ")
        || trimmed.starts_with("Decompressing NCZ")
        || trimmed.starts_with("Reading title metadata")
        || trimmed.starts_with("Opened ")
        || trimmed.starts_with("[NUP]")
        || trimmed.contains("] Unpacking ")
        || trimmed.contains("] Extracting ")
        || trimmed.contains("] Skipping already unpacked ")
    {
        Some(0)
    } else {
        None
    }
}

fn detect_stage_from_progress(stage: &str, current: &str) -> Option<usize> {
    let trimmed = stage.trim();
    let current_lower = current.trim().to_ascii_lowercase();
    if trimmed.starts_with("Finishing ")
        || trimmed == "Complete"
        || trimmed.starts_with("NUP - DLC")
    {
        Some(3)
    } else if trimmed == "RomFS"
        || trimmed.ends_with(": RomFS")
        || current_lower.starts_with("romfs/")
    {
        Some(2)
    } else if trimmed == "ExeFS"
        || trimmed.ends_with(": ExeFS")
        || current_lower.starts_with("exefs/")
    {
        Some(1)
    } else if trimmed.starts_with("NSP ")
        || trimmed.starts_with("NSZ ")
        || trimmed.starts_with("XCI ")
        || trimmed.starts_with("XCZ ")
        || trimmed.starts_with("PKG ")
        || trimmed.starts_with("Counting files: NSP ")
        || trimmed.starts_with("Counting files: NSZ ")
        || trimmed.starts_with("Counting files: XCI ")
        || trimmed.starts_with("Counting files: XCZ ")
        || trimmed.starts_with("Counting files: PKG ")
        || trimmed.starts_with("Decompressing NCZ")
        || trimmed.starts_with("Reading metadata")
        || trimmed.starts_with("Reading NUP TOC")
    {
        Some(0)
    } else {
        None
    }
}

fn parse_unpack_index(text: &str) -> Option<usize> {
    // Matches "[3/4] Unpacking ..." or "NSP/NSZ/XCI/XCZ 3/4 - ..."
    if let Some(rest) = text.trim().strip_prefix('[') {
        let slash = rest.find('/')?;
        let n: usize = rest[..slash].parse().ok()?;
        return n.checked_sub(1);
    }
    let trimmed = text.trim();
    let stripped = trimmed.strip_prefix("Counting files: ").unwrap_or(trimmed);
    let after_prefix = stripped
        .strip_prefix("NSP ")
        .or_else(|| stripped.strip_prefix("NSZ "))
        .or_else(|| stripped.strip_prefix("XCI "))
        .or_else(|| stripped.strip_prefix("XCZ "))
        .or_else(|| stripped.strip_prefix("PKG "))?;
    let slash = after_prefix.find('/')?;
    let n: usize = after_prefix[..slash].parse().ok()?;
    n.checked_sub(1)
}

fn default_extract_dir(archive: &Path) -> PathBuf {
    let parent = archive.parent().unwrap_or_else(|| Path::new(""));
    let stem = archive
        .file_stem()
        .filter(|s| !s.is_empty())
        .or_else(|| archive.file_name())
        .unwrap_or_else(|| std::ffi::OsStr::new("extracted"));
    parent.join(stem)
}

fn discover_output_items(out_dir: &Path) -> Vec<OutputItem> {
    let mut items = Vec::new();
    let manifest_path = out_dir.join("extraction.json");
    if let Ok(raw) = fs::read_to_string(&manifest_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(arr) = val.as_array() {
                for entry in arr {
                    let kind = entry.get("kind").and_then(|v| v.as_str()).unwrap_or("game");
                    let tid = entry
                        .get("title_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Title");
                    let ver = entry.get("version").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let folder = entry.get("folder").and_then(|v| v.as_str());
                    if let Some(folder_str) = folder {
                        let is_dlc = kind == "dlc";
                        let subtitle = if is_dlc {
                            "DLC · kept separate".to_string()
                        } else if ver > 0 {
                            format!("Base + update {}", ui_helpers::format_title_version(ver))
                        } else {
                            "Base game".to_string()
                        };
                        items.push(OutputItem {
                            title: format!("Title {tid}"),
                            subtitle,
                            path: PathBuf::from(folder_str),
                            is_dlc,
                        });
                    }
                }
            }
        }
    }
    if items.is_empty() {
        // Check for standard NUP multi-package folders (base, updates, dlc, programs)
        let base_dir = out_dir.join("base");
        if base_dir.is_dir() {
            items.push(OutputItem {
                title: "Base game".to_string(),
                subtitle: "Extracted from NUP".to_string(),
                path: base_dir,
                is_dlc: false,
            });
        }
        let updates_dir = out_dir.join("updates");
        if updates_dir.is_dir() {
            items.push(OutputItem {
                title: "Updates".to_string(),
                subtitle: "Extracted from NUP".to_string(),
                path: updates_dir,
                is_dlc: false,
            });
        }
        let dlc_dir = out_dir.join("dlc");
        if dlc_dir.is_dir() {
            items.push(OutputItem {
                title: "DLC".to_string(),
                subtitle: "DLC · kept separate".to_string(),
                path: dlc_dir,
                is_dlc: true,
            });
        }
        let programs_dir = out_dir.join("programs");
        if programs_dir.is_dir() {
            items.push(OutputItem {
                title: "Additional programs".to_string(),
                subtitle: "Multi-program NUP".to_string(),
                path: programs_dir,
                is_dlc: false,
            });
        }
    }
    if items.is_empty() {
        items.push(OutputItem {
            title: out_dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Output folder".to_string()),
            subtitle: "Extracted game files".to_string(),
            path: out_dir.to_path_buf(),
            is_dlc: false,
        });
    }
    items
}

impl UnpackerApp {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let saved = load_config();
        let initial_theme = saved.theme.unwrap_or_else(|| {
            if ThemeMode::from(window.appearance()).is_dark() {
                ThemePref::Dark
            } else {
                ThemePref::Light
            }
        });
        apply_theme_pref(initial_theme, window, cx);

        let saved_tool = saved
            .nstool_path
            .as_deref()
            .map(expand_user_path)
            .filter(|p| p.is_file());
        let resolved_tool = saved_tool.or_else(detect_nstool);

        let saved_keys = saved
            .keys_path
            .as_deref()
            .map(expand_user_path)
            .filter(|p| p.is_file());
        let resolved_keys = saved_keys.or_else(|| detect_prod_keys(resolved_tool.as_deref()));

        let tool_default = resolved_tool
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let keys_default = resolved_keys
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let tool_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Path to nstool executable")
                .default_value(tool_default)
        });
        let keys_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Path to prod.keys")
                .default_value(keys_default)
        });
        let (restored_output, restored_inputs, pending_session) =
            if let Some(ref out_str) = saved.last_output {
                let out_path = expand_user_path(out_str);
                let in_paths: Vec<PathBuf> = saved
                    .last_inputs
                    .iter()
                    .map(|s| expand_user_path(s))
                    .collect();
                if check_resumable(&out_path, &in_paths) == ResumeStatus::Resumable {
                    (
                        out_str.clone(),
                        in_paths,
                        Some((out_str.clone(), saved.last_inputs.clone())),
                    )
                } else {
                    (String::new(), Vec::new(), None)
                }
            } else {
                (String::new(), Vec::new(), None)
            };

        let output_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Choose a new or empty output folder")
                .default_value(restored_output)
        });
        Self {
            screen: AppScreen::Ready,
            tool_input,
            keys_input,
            output_input,
            auto_output_path: None,
            nsp_paths: restored_inputs,
            nup_cache: HashMap::new(),
            last_run_entries: Vec::new(),
            log_lines: Vec::new(),
            log_buffer: String::new(),
            log_scroll_handle: ScrollHandle::new(),
            log_auto_follow: true,
            log_copied: false,
            theme_pref: initial_theme,
            running: false,
            cancelled: Arc::new(AtomicBool::new(false)),
            indeterminate: false,
            progress_value: 0.0,
            percent_text: "0%".to_string(),
            stage_title: "Preparing extraction…".to_string(),
            stage_detail: String::new(),
            current_stage: 0,
            active_unpack_index: None,
            failed_stage: None,
            run_started: None,
            elapsed_secs: 0,
            last_output_dir: None,
            output_items: Vec::new(),
            last_error: String::new(),
            show_resume_banner: pending_session.is_some(),
            pending_session,
        }
    }

    fn persist_config(&self, cx: &App) {
        let tool = self.tool_input.read(cx).value().trim().to_string();
        let keys = self.keys_input.read(cx).value().trim().to_string();
        let (last_output, last_inputs) = match &self.pending_session {
            Some((out, ins)) => (Some(out.clone()), ins.clone()),
            None => (None, Vec::new()),
        };
        save_config(&AppConfig {
            nstool_path: (!tool.is_empty()).then_some(tool),
            keys_path: (!keys.is_empty()).then_some(keys),
            theme: Some(self.theme_pref),
            last_output,
            last_inputs,
        });
    }

    fn browse_path(
        &mut self,
        target: Entity<InputState>,
        directory: bool,
        save_after: bool,
        prompt: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: !directory,
            directories: directory,
            multiple: false,
            prompt: Some(prompt.into()),
        });
        let window_handle = window.window_handle();
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = receiver.await {
                if let Some(path) = paths.into_iter().next() {
                    let text = path.to_string_lossy().into_owned();
                    let _ = window_handle.update(cx, |_, window, cx| {
                        target.update(cx, |state, cx| {
                            state.set_value(text, window, cx);
                        });
                        if save_after {
                            let _ = this.update(cx, |app, cx| {
                                app.persist_config(cx);
                                cx.notify();
                            });
                        } else {
                            let _ = this.update(cx, |_, cx| cx.notify());
                        }
                    });
                }
            }
        })
        .detach();
    }

    fn sync_default_output(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let current = self.output_input.read(cx).value().trim().to_string();
        let is_auto_or_empty = current.is_empty()
            || self
                .auto_output_path
                .as_deref()
                .map(|auto| auto == current)
                .unwrap_or(false);
        if !is_auto_or_empty {
            return;
        }
        let next = self
            .nsp_paths
            .first()
            .map(|p| default_extract_dir(p).to_string_lossy().into_owned())
            .unwrap_or_default();
        self.auto_output_path = (!next.is_empty()).then(|| next.clone());
        self.output_input.update(cx, |state, cx| {
            state.set_value(next, window, cx);
        });
    }

    fn handle_dropped_paths(
        &mut self,
        paths: &[PathBuf],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.running {
            return;
        }
        let mut expanded = Vec::new();
        for p in paths {
            if p.is_dir() {
                if let Ok(entries) = fs::read_dir(p) {
                    let mut sub_files: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|child| {
                            child.is_file() && (is_nup_path(child) || is_switch_package_path(child))
                        })
                        .collect();
                    sub_files.sort();
                    expanded.extend(sub_files);
                }
            } else {
                expanded.push(p.clone());
            }
        }
        if expanded.is_empty() {
            return;
        }
        if self.screen != AppScreen::Ready {
            self.screen = AppScreen::Ready;
        }
        self.push_nsp_paths(expanded, window, cx);
    }

    fn push_nsp_paths(
        &mut self,
        paths: impl IntoIterator<Item = PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut changed = false;
        for path in paths {
            if !self.nsp_paths.contains(&path) {
                if is_nup_path(&path) && !self.nup_cache.contains_key(&path) {
                    let summary = inspect_nup_summary(&path);
                    self.nup_cache.insert(path.clone(), summary);
                }
                self.nsp_paths.push(path);
                changed = true;
            }
        }
        if changed {
            self.sync_default_output(window, cx);
            cx.notify();
        }
    }

    fn remove_nsp_path(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if index < self.nsp_paths.len() {
            let removed = self.nsp_paths.remove(index);
            self.nup_cache.remove(&removed);
            self.sync_default_output(window, cx);
            cx.notify();
        }
    }

    fn add_nsp_files(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Select .nsp, .nsz, .xci, .xcz, or .nup files".into()),
        });
        let window_handle = window.window_handle();
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(selected))) = receiver.await {
                if selected.is_empty() {
                    return;
                }
                let _ = window_handle.update(cx, |_, window, cx| {
                    let _ = this.update(cx, |app, cx| {
                        app.push_nsp_paths(selected, window, cx);
                    });
                });
            }
        })
        .detach();
    }

    fn open_paste_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let paste_state = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("Paste .nsp, .nsz, .xci, .xcz, or .nup paths here, one per line (quoted paths are accepted)")
        });
        let app = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _, _| {
            let paste_for_ok = paste_state.clone();
            let app_for_ok = app.clone();
            let paste_for_btn = paste_state.clone();
            let app_for_btn = app.clone();
            dialog
                .title("Paste game file paths")
                .overlay(true)
                .overlay_closable(true)
                .close_button(false)
                .w(px(620.0))
                .child(Textarea::new(&paste_state).h(px(200.0)))
                .on_ok(move |_, window, cx| {
                    let raw = paste_for_ok.read(cx).value().to_string();
                    let parsed = parse_nsp_paths(&raw);
                    if let Some(app) = app_for_ok.upgrade() {
                        app.update(cx, |this, cx| {
                            this.push_nsp_paths(parsed, window, cx);
                        });
                    }
                    true
                })
                .footer(
                    DialogFooter::new()
                        .child(
                            clickable_button("paste-cancel", false)
                                .label("Cancel")
                                .on_click(|_, window, cx| {
                                    window.close_dialog(cx);
                                }),
                        )
                        .child(
                            clickable_button("paste-ok", false)
                                .label("Add")
                                .primary()
                                .on_click(move |_, window, cx| {
                                    let raw = paste_for_btn.read(cx).value().to_string();
                                    let parsed = parse_nsp_paths(&raw);
                                    if let Some(app) = app_for_btn.upgrade() {
                                        app.update(cx, |this, cx| {
                                            this.push_nsp_paths(parsed, window, cx);
                                        });
                                    }
                                    window.close_dialog(cx);
                                }),
                        ),
                )
        });
    }

    fn open_tools_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tool_input = self.tool_input.clone();
        let keys_input = self.keys_input.clone();
        let app_weak = cx.entity().downgrade();

        window.open_dialog(cx, move |dialog, _, _| {
            let tool_for_browse = tool_input.clone();
            let keys_for_browse = keys_input.clone();
            let app_for_tool = app_weak.clone();
            let app_for_keys = app_weak.clone();
            let app_for_auto = app_weak.clone();
            let app_for_done = app_weak.clone();
            let tool_for_auto = tool_input.clone();
            let keys_for_auto = keys_input.clone();

            dialog
                .title("Tools & keys")
                .overlay(true)
                .overlay_closable(true)
                .close_button(false)
                .w(px(620.0))
                .child(
                    v_flex()
                        .gap_3()
                        .child(
                            v_flex()
                                .gap_1()
                                .child(Label::new("NSTool executable").text_sm().font_medium())
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(div().flex_1().child(Input::new(&tool_input)))
                                        .child(
                                            clickable_button("dlg-browse-tool", false)
                                                .label("Browse…")
                                                .on_click(move |_, window, cx| {
                                                    if let Some(app) = app_for_tool.upgrade() {
                                                        app.update(cx, |this, cx| {
                                                            this.browse_path(
                                                                tool_for_browse.clone(),
                                                                false,
                                                                true,
                                                                "Select NSTool executable",
                                                                window,
                                                                cx,
                                                            );
                                                        });
                                                    }
                                                }),
                                        ),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(Label::new("prod.keys").text_sm().font_medium())
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(div().flex_1().child(Input::new(&keys_input)))
                                        .child(
                                            clickable_button("dlg-browse-keys", false)
                                                .label("Browse…")
                                                .on_click(move |_, window, cx| {
                                                    if let Some(app) = app_for_keys.upgrade() {
                                                        app.update(cx, |this, cx| {
                                                            this.browse_path(
                                                                keys_for_browse.clone(),
                                                                false,
                                                                true,
                                                                "Select prod.keys",
                                                                window,
                                                                cx,
                                                            );
                                                        });
                                                    }
                                                }),
                                        ),
                                ),
                        ),
                )
                .footer(
                    DialogFooter::new()
                        .child(
                            clickable_button("dlg-auto-detect", false)
                                .label("Auto-detect")
                                .on_click(move |_, window, cx| {
                                    let detected_tool = detect_nstool();
                                    let detected_keys = detect_prod_keys(detected_tool.as_deref());
                                    if let Some(t) = detected_tool {
                                        let s = t.to_string_lossy().into_owned();
                                        tool_for_auto
                                            .update(cx, |st, cx| st.set_value(s, window, cx));
                                    }
                                    if let Some(k) = detected_keys {
                                        let s = k.to_string_lossy().into_owned();
                                        keys_for_auto
                                            .update(cx, |st, cx| st.set_value(s, window, cx));
                                    }
                                    if let Some(app) = app_for_auto.upgrade() {
                                        app.update(cx, |this, cx| {
                                            this.persist_config(cx);
                                            cx.notify();
                                        });
                                    }
                                }),
                        )
                        .child(
                            clickable_button("dlg-tools-done", false)
                                .label("Done")
                                .primary()
                                .on_click(move |_, window, cx| {
                                    if let Some(app) = app_for_done.upgrade() {
                                        app.update(cx, |this, cx| {
                                            this.persist_config(cx);
                                            cx.notify();
                                        });
                                    }
                                    window.close_dialog(cx);
                                }),
                        ),
                )
        });
    }

    fn clear_paths(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.nsp_paths.is_empty() {
            self.nsp_paths.clear();
            self.nup_cache.clear();
            self.sync_default_output(window, cx);
            cx.notify();
        }
    }

    fn is_log_at_bottom(&self) -> bool {
        let max_y = self.log_scroll_handle.max_offset().y;
        let cur_y = -self.log_scroll_handle.offset().y;
        max_y <= px(1.0) || (max_y - cur_y) <= px(4.0)
    }

    fn push_log_line(&mut self, line: &str) {
        if let Some(idx) = parse_unpack_index(line) {
            self.active_unpack_index = Some(idx);
        }
        if let Some(stage) = detect_stage_from_log(line) {
            if stage >= self.current_stage {
                self.current_stage = stage;
            }
        }
        if !self.log_buffer.is_empty() {
            self.log_buffer.push('\n');
        }
        self.log_buffer.push_str(line);
        for part in line.split('\n') {
            self.log_lines.push(part.to_string());
        }
    }

    fn copy_log(&mut self, cx: &mut Context<Self>) {
        if !self.log_buffer.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(self.log_buffer.clone()));
            self.log_copied = true;
            cx.notify();
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(Duration::from_secs(2)).await;
                let _ = this.update(cx, |app, cx| {
                    app.log_copied = false;
                    cx.notify();
                });
            })
            .detach();
        }
    }

    fn apply_progress(&mut self, event: ProgressEvent) {
        if let Some(idx) = parse_unpack_index(&event.stage) {
            self.active_unpack_index = Some(idx);
        }
        if let Some(stage) = detect_stage_from_progress(&event.stage, &event.current) {
            if stage >= self.current_stage {
                self.current_stage = stage;
            }
        }

        let Some(total) = event.total else {
            self.indeterminate = true;
            self.progress_value = 0.0;
            self.percent_text = "…".to_string();
            self.stage_title = event.stage;
            self.stage_detail.clear();
            return;
        };

        self.indeterminate = false;
        let pct = event.percentage().unwrap_or(0.0);
        self.progress_value = pct as f32;
        self.percent_text = format!("{pct:.0}%");
        self.stage_title = event.stage;
        if event.current.is_empty() {
            self.stage_detail = format!(
                "{} of {} files",
                format_count(event.completed),
                format_count(total)
            );
        } else {
            let mib = (event.current_bytes as f64) / (1024.0 * 1024.0);
            self.stage_detail = format!(
                "{} of {} files · {} ({mib:.1} MiB)",
                format_count(event.completed),
                format_count(total),
                event.current
            );
        }
    }

    fn start_extraction(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let tool_raw = self.tool_input.read(cx).value().to_string();
        let keys_raw = self.keys_input.read(cx).value().to_string();
        let output_raw = self.output_input.read(cx).value().to_string();

        let batch_kind = classify_inputs(&self.nsp_paths);
        match batch_kind {
            InputBatchKind::Empty => {
                open_notice_dialog(
                    window,
                    cx,
                    "No game files",
                    "Add at least one .nsp, .nsz, .xci, .xcz, or .nup file before extracting.",
                );
                return;
            }
            InputBatchKind::Mixed => {
                open_notice_dialog(
                    window,
                    cx,
                    "Mixed file types",
                    "Cannot mix .nup files with .nsp/.nsz/.xci/.xcz files in the same extraction run. Extract them separately.",
                );
                return;
            }
            InputBatchKind::Unsupported => {
                open_notice_dialog(
                    window,
                    cx,
                    "Unsupported files",
                    "All inputs must be .nsp, .nsz, .xci, .xcz, or .nup files.",
                );
                return;
            }
            InputBatchKind::SwitchPackages | InputBatchKind::NupOnly => {}
        }

        let requires_nsp_tools = batch_kind == InputBatchKind::SwitchPackages;
        let mut missing = Vec::new();
        if requires_nsp_tools && tool_raw.trim().is_empty() {
            missing.push("NSTool executable");
        }
        if requires_nsp_tools && keys_raw.trim().is_empty() {
            missing.push("prod.keys");
        }
        if output_raw.trim().is_empty() {
            missing.push("an output folder");
        }
        if !missing.is_empty() {
            let (title, detail) = match missing.as_slice() {
                [only] => (
                    if *only == "an output folder" {
                        "Missing output folder"
                    } else {
                        "Missing path"
                    },
                    format!("Choose {only} before extracting."),
                ),
                [a, b] => ("Missing paths", format!("Choose {a} and {b} before extracting.")),
                _ => (
                    "Missing paths",
                    "Choose NSTool executable, prod.keys, and an output folder before extracting."
                        .to_string(),
                ),
            };
            open_notice_dialog(window, cx, title, detail);
            return;
        }

        let tool = expand_user_path(&tool_raw);
        let keys = expand_user_path(&keys_raw);
        let output = expand_user_path(&output_raw);
        let inputs = self.nsp_paths.clone();
        self.pending_session = if requires_nsp_tools {
            Some((
                output_raw.trim().to_string(),
                inputs
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect(),
            ))
        } else {
            None
        };
        self.persist_config(cx);

        self.last_run_entries = analyze_nsp_entries(&inputs, &self.nup_cache);
        self.screen = AppScreen::Extracting;
        self.running = true;
        self.cancelled.store(false, Ordering::SeqCst);
        self.indeterminate = true;
        self.progress_value = 0.0;
        self.percent_text = "…".to_string();
        self.stage_title = "Preparing extraction…".to_string();
        self.stage_detail.clear();
        self.current_stage = 0;
        self.active_unpack_index = Some(0);
        self.failed_stage = None;
        self.run_started = Some(Instant::now());
        self.elapsed_secs = 0;
        self.last_output_dir = Some(output.clone());
        self.output_items.clear();
        self.last_error.clear();
        self.show_resume_banner = false;
        self.log_lines.clear();
        self.log_buffer.clear();
        self.log_scroll_handle.set_offset(point(px(0.0), px(0.0)));
        self.log_auto_follow = true;
        cx.notify();

        let (tx, rx) = mpsc::channel::<WorkerMessage>();
        let cancelled = self.cancelled.clone();

        thread::spawn(move || {
            let log_tx = tx.clone();
            let prog_tx = tx.clone();
            let mut extractor = Extractor::new(
                tool,
                keys,
                output.clone(),
                cancelled,
                RealRunner,
                move |line| {
                    let _ = log_tx.send(WorkerMessage::Log(line));
                },
                move |event| {
                    let _ = prog_tx.send(WorkerMessage::Progress(event));
                },
            );
            match extractor.extract(&inputs) {
                Ok(()) => {
                    let _ = tx.send(WorkerMessage::Done(output));
                }
                Err(mut detail) => {
                    if let Some(work) = extractor.work {
                        detail.push_str(&format!("\nWorking files retained: {}", work.display()));
                    }
                    let _ = tx.send(WorkerMessage::Error(detail));
                }
            }
        });

        let window_handle = window.window_handle();
        cx.spawn(async move |this, cx| {
            let mut finished = false;
            while !finished {
                let mut batch = Vec::new();
                loop {
                    match rx.try_recv() {
                        Ok(msg) => batch.push(msg),
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            finished = true;
                            break;
                        }
                    }
                }

                if !batch.is_empty() {
                    let update_res = window_handle.update(cx, |_, _window, cx| {
                        let _ = this.update(cx, |app, cx| {
                            let mut log_dirty = false;
                            if app.log_scroll_handle.max_offset().y > px(1.0) {
                                app.log_auto_follow = app.is_log_at_bottom();
                            }
                            for msg in batch {
                                match msg {
                                    WorkerMessage::Log(line) => {
                                        app.push_log_line(&line);
                                        log_dirty = true;
                                    }
                                    WorkerMessage::Progress(event) => app.apply_progress(event),
                                    WorkerMessage::Done(out_dir) => {
                                        app.running = false;
                                        app.indeterminate = false;
                                        app.progress_value = 100.0;
                                        app.percent_text = "100%".to_string();
                                        app.current_stage = 3;
                                        app.elapsed_secs = app
                                            .run_started
                                            .map(|t| t.elapsed().as_secs())
                                            .unwrap_or(0);
                                        app.output_items = discover_output_items(&out_dir);
                                        app.last_output_dir = Some(out_dir);
                                        app.pending_session = None;
                                        app.persist_config(cx);
                                        app.screen = AppScreen::Finished;
                                        finished = true;
                                        let done_msg = format!(
                                            "Done in {}",
                                            format_duration_secs(app.elapsed_secs)
                                        );
                                        app.push_log_line(&done_msg);
                                        log_dirty = true;
                                    }
                                    WorkerMessage::Error(detail) => {
                                        app.running = false;
                                        app.indeterminate = false;
                                        app.elapsed_secs = app
                                            .run_started
                                            .map(|t| t.elapsed().as_secs())
                                            .unwrap_or(0);
                                        app.failed_stage = Some(app.current_stage);
                                        app.last_error = detail.clone();
                                        app.screen = AppScreen::Failed;
                                        finished = true;
                                        app.push_log_line(&detail);
                                        log_dirty = true;
                                    }
                                }
                            }
                            if log_dirty && app.log_auto_follow {
                                app.log_scroll_handle.scroll_to_bottom();
                            }
                            cx.notify();
                        });
                    });
                    if update_res.is_err() {
                        break;
                    }
                }

                if !finished {
                    cx.background_executor()
                        .timer(Duration::from_millis(50))
                        .await;
                }
            }
        })
        .detach();
    }

    fn cancel_extraction(&mut self, cx: &mut Context<Self>) {
        if self.running {
            self.cancelled.store(true, Ordering::SeqCst);
            self.stage_title = "Cancelling…".to_string();
            cx.notify();
        }
    }

    fn discard_resume_session(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.show_resume_banner = false;
        self.pending_session = None;
        self.nsp_paths.clear();
        self.nup_cache.clear();
        self.last_run_entries.clear();
        self.auto_output_path = None;
        self.output_input.update(cx, |state, cx| {
            state.set_value(String::new(), window, cx);
        });
        self.persist_config(cx);
        cx.notify();
    }

    fn reset_to_ready(&mut self, clear_files: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.screen = AppScreen::Ready;
        self.failed_stage = None;
        self.last_error.clear();
        if clear_files {
            self.nsp_paths.clear();
            self.nup_cache.clear();
            self.last_run_entries.clear();
            self.log_lines.clear();
            self.log_buffer.clear();
            self.log_scroll_handle.set_offset(point(px(0.0), px(0.0)));
        self.log_auto_follow = true;
            self.sync_default_output(window, cx);
        }
        cx.notify();
    }

    fn toggle_theme(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.theme_pref = self.theme_pref.toggle();
        apply_theme_pref(self.theme_pref, window, cx);
        self.persist_config(cx);
        cx.notify();
    }

    fn open_credits(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let credits_body = format!(
            "{APP_NAME} {APP_VERSION}\n\
            Cross-platform Rust/GPUI rewrite following https://github.com/adombs/nsp-unpacker\n\
            Original NSP Unpacker copyright (c) 2026 adombs (MIT License).\n\
            This is an independent project and is not affiliated with or endorsed by the original author.\n\n\
            Extraction powered by Nintendo Switch Tool (NSTool).\n\
            Original author: Jack (jakcron)\n\
            https://github.com/jakcron/nstool\n\n\
            This application provides a GUI and automation around the separate NSTool executable.\n\
            No endorsement by the NSTool author is implied.\n\n\
            --- NXtract license ---\n\n\
            {}\n\n\
            --- NSTool-MIT.txt ---\n\n\
            {}\n\n\
            --- Geist-OFL.txt ---\n\n\
            {}",
            OWN_LICENSE.trim(),
            NSTOOL_LICENSE.trim(),
            GEIST_LICENSE.trim(),
        );
        let credits_state = cx.new(|cx| TextareaState::new(window, cx).default_value(credits_body));
        window.open_dialog(cx, move |dialog, _, _| {
            dialog
                .title("Credits & licenses")
                .overlay(true)
                .overlay_closable(true)
                .close_button(false)
                .w(px(640.0))
                .child(Textarea::new(&credits_state).readonly(true).h(px(360.0)))
                .footer(
                    DialogFooter::new().child(
                        clickable_button("credits-close", false)
                            .label("Close")
                            .primary()
                            .on_click(|_, window, cx| {
                                window.close_dialog(cx);
                            }),
                    ),
                )
        });
    }

    fn render_kind_badge(&self, kind: NspKind, pal: &UiPalette) -> Div {
        let (bg, fg) = match kind {
            NspKind::Base => (pal.base_bg, pal.base_fg),
            NspKind::Update => (pal.update_bg, pal.update_fg),
            NspKind::Dlc => (pal.dlc_bg, pal.dlc_fg),
            NspKind::Nup => (pal.base_bg, pal.base_fg),
            NspKind::Unknown => (pal.neutral_badge_bg, pal.neutral_badge_fg),
        };
        div()
            .w(px(56.0))
            .py(px(2.0))
            .rounded(px(6.0))
            .bg(bg)
            .text_color(fg)
            .text_size(px(11.0))
            .font_semibold()
            .flex()
            .items_center()
            .justify_center()
            .flex_shrink_0()
            .child(kind.label())
    }

    fn render_stage_bars(&self, pal: &UiPalette, failed_at: Option<usize>, all_done: bool) -> Div {
        let labels = ["Unpack & metadata", "ExeFS", "RomFS", "DLC & cleanup"];
        let mut grid = h_flex().w_full().gap_3();
        for (i, label) in labels.iter().enumerate() {
            let (bar_color, text_color, bold) = if all_done {
                (pal.success, pal.success, true)
            } else if failed_at == Some(i) {
                (pal.error, pal.error, true)
            } else if i < self.current_stage {
                (pal.success, pal.success, true)
            } else if i == self.current_stage && failed_at.is_none() {
                (pal.progress, pal.text, true)
            } else {
                (pal.dashed_border, pal.text_muted, false)
            };

            let mut lbl = div()
                .text_size(px(12.0))
                .text_color(text_color)
                .child(*label);
            if bold {
                lbl = lbl.font_semibold();
            } else {
                lbl = lbl.font_medium();
            }

            grid = grid.child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_2()
                    .child(div().w_full().h(px(3.0)).rounded(px(2.0)).bg(bar_color))
                    .child(lbl),
            );
        }
        grid
    }

    fn render_log_section(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
        let copy_label = if self.log_copied {
            "Copied"
        } else {
            "Copy log"
        };
        let has_logs = !self.log_buffer.is_empty();

        v_flex()
            .flex_shrink_0()
            .gap_2()
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_semibold()
                            .text_color(pal.text_secondary)
                            .child("Log"),
                    )
                    .child(
                        div()
                            .id("copy-log-btn")
                            .h(px(28.0))
                            .px(px(10.0))
                            .rounded(px(8.0))
                            .flex()
                            .items_center()
                            .text_size(px(12.0))
                            .font_medium()
                            .text_color(if self.log_copied {
                                pal.success
                            } else {
                                pal.text_muted
                            })
                            .when(has_logs, |el| {
                                el.cursor_pointer()
                                    .hover(|s| s.bg(pal.btn_bg).text_color(pal.text))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.copy_log(cx);
                                    }))
                            })
                            .child(copy_label),
                    ),
            )
            .child(
                {
                    let app_weak = cx.entity().downgrade();
                    let log_scroll_area = div()
                        .id("log-scroll")
                        .size_full()
                        .flex()
                        .flex_col()
                        .overflow_y_scroll()
                        .lock_scroll_axis()
                        .track_scroll(&self.log_scroll_handle)
                        .child(
                            v_flex()
                                .flex_none()
                                .w_full()
                                .px(px(12.0))
                                .py(px(8.0))
                                .font_family(MONO_FONT_FAMILY)
                                .text_size(px(12.0))
                                .line_height(px(18.0))
                                .text_color(pal.text_muted)
                                .child(if self.log_lines.is_empty() {
                                    div().child("Extraction log will appear here…")
                                } else {
                                    let mut col = v_flex().w_full();
                                    for line in &self.log_lines {
                                        col = col.child(div().w_full().child(line.clone()));
                                    }
                                    col
                                }),
                        );

                    div()
                        .relative()
                        .flex()
                        .flex_col()
                        .h(px(190.0))
                        .w_full()
                        .rounded(px(10.0))
                        .bg(pal.log_bg)
                        .border_1()
                        .border_color(pal.divider)
                        .overflow_hidden()
                        .child(
                            gpui_kit::base::ScrollBounce::new(
                                "log-scroll-bounce",
                                &self.log_scroll_handle,
                                log_scroll_area,
                            )
                            .on_scroll(move |_, cx| {
                                if let Some(app) = app_weak.upgrade() {
                                    app.update(cx, |this, _| {
                                        this.log_auto_follow = this.is_log_at_bottom();
                                    });
                                }
                            }),
                        )
                        .vertical_scrollbar(&self.log_scroll_handle)
                },
            )
    }

    fn render_run_file_card(&self, pal: &UiPalette, failed: bool) -> Div {
        let mut rows_col = v_flex().w_full();

        let count = self.last_run_entries.len();
        for (idx, entry) in self.last_run_entries.iter().enumerate() {
            let is_last = idx + 1 == count;
            let (icon_path, icon_color, status_text, status_color, row_bg) =
                if entry.is_skipped_update {
                    (
                        ICON_MINUS_CIRCLE,
                        pal.text_muted,
                        "Skipped",
                        pal.text_muted,
                        None,
                    )
                } else if failed {
                    let is_active = (entry.kind == NspKind::Base && self.current_stage == 1)
                        || (entry.kind == NspKind::Update && self.current_stage == 2)
                        || (entry.kind == NspKind::Dlc && self.current_stage == 3)
                        || self.current_stage == 0;
                    if is_active {
                        (
                            ICON_X_CIRCLE,
                            pal.error,
                            "Failed",
                            pal.error,
                            Some(pal.error_card_bg),
                        )
                    } else if entry.kind == NspKind::Base && self.current_stage > 1 {
                        (
                            ICON_CHECK_CIRCLE,
                            pal.success,
                            "Done, kept",
                            pal.success,
                            None,
                        )
                    } else {
                        (
                            ICON_CIRCLE,
                            pal.text_muted,
                            "Not started",
                            pal.text_muted,
                            None,
                        )
                    }
                } else {
                    // Extracting
                    if self.current_stage == 0 {
                        // Stage 1: Unpacking NSP containers & reading metadata
                        match self.active_unpack_index {
                            Some(active) if idx < active => {
                                (ICON_CHECK_CIRCLE, pal.success, "Unpacked", pal.success, None)
                            }
                            Some(active) if idx == active => (
                                ICON_LOADER,
                                pal.progress,
                                "Unpacking…",
                                pal.text,
                                Some(pal.row_active_bg),
                            ),
                            _ => (ICON_CIRCLE, pal.text_muted, "Waiting", pal.text_muted, None),
                        }
                    } else if self.current_stage == 1 || self.current_stage == 2 {
                        // Stage 2/3: ExeFS & RomFS (base + newest update)
                        if entry.kind == NspKind::Dlc {
                            (ICON_CIRCLE, pal.text_muted, "Waiting", pal.text_muted, None)
                        } else {
                            (
                                ICON_LOADER,
                                pal.progress,
                                if self.current_stage == 1 {
                                    "ExeFS…"
                                } else {
                                    "RomFS…"
                                },
                                pal.text,
                                Some(pal.row_active_bg),
                            )
                        }
                    } else {
                        // Stage 4: DLC & cleanup
                        if entry.kind == NspKind::Dlc {
                            (
                                ICON_LOADER,
                                pal.progress,
                                "Extracting…",
                                pal.text,
                                Some(pal.row_active_bg),
                            )
                        } else {
                            (ICON_CHECK_CIRCLE, pal.success, "Done", pal.success, None)
                        }
                    }
                };

            let tip_file = entry.file_name.clone();
            let tip_dir = format_display_dir(&entry.path);
            let tip_pal = *pal;
            let mut row = h_flex()
                .id(("run-nsp-row", idx))
                .w_full()
                .h(px(46.0))
                .px(px(16.0))
                .gap_3()
                .items_center()
                .tooltip(move |window, cx| {
                    build_file_tooltip(tip_file.clone(), tip_dir.clone(), tip_pal, window, cx)
                });
            if let Some(bg) = row_bg {
                row = row.bg(bg);
            }
            if !is_last {
                row = row.border_b_1().border_color(pal.divider);
            }

            rows_col = rows_col.child(
                row.child(icon_svg(icon_path, 16.0, icon_color))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(14.0))
                            .font_medium()
                            .text_color(if entry.is_skipped_update {
                                pal.text_muted
                            } else {
                                pal.text
                            })
                            .truncate()
                            .child(entry.display_name.clone()),
                    )
                    .child(self.render_kind_badge(entry.kind, pal))
                    .child(
                        div()
                            .w(px(64.0))
                            .text_right()
                            .text_size(px(13.0))
                            .text_color(if entry.is_skipped_update {
                                pal.text_muted
                            } else {
                                pal.text_secondary
                            })
                            .child(entry.version_label.clone()),
                    )
                    .child(
                        div()
                            .w(px(110.0))
                            .text_right()
                            .text_size(px(12.0))
                            .font_medium()
                            .text_color(status_color)
                            .child(status_text),
                    ),
            );
        }

        v_flex()
            .w_full()
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .overflow_hidden()
            .child(
                div()
                    .max_h(px(184.0))
                    .overflow_y_scrollbar()
                    .id("run-file-list-scroll")
                    .child(rows_col),
            )
    }

    fn render_ready_body(
        &self,
        pal: &UiPalette,
        entries: &[NspEntryMeta],
        cx: &mut Context<Self>,
    ) -> Div {
        let output_entity = self.output_input.clone();
        let output_raw = self.output_input.read(cx).value().trim().to_string();
        let tool_raw = self.tool_input.read(cx).value().trim().to_string();
        let keys_raw = self.keys_input.read(cx).value().trim().to_string();

        let batch_kind = classify_inputs(&self.nsp_paths);
        let is_nup_mode = batch_kind == InputBatchKind::NupOnly;

        let tool_ok = !tool_raw.is_empty() && expand_user_path(&tool_raw).is_file();
        let keys_ok = !keys_raw.is_empty() && expand_user_path(&keys_raw).is_file();
        let tools_ready = is_nup_mode || (tool_ok && keys_ok);

        let tool_name = if tool_ok {
            expand_user_path(&tool_raw)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "nstool".to_string())
        } else {
            "nstool missing".to_string()
        };
        let tools_summary = if is_nup_mode {
            "Pure-Rust NUP mode · NSTool and prod.keys not required".to_string()
        } else if tool_ok && keys_ok {
            format!("Tools ready · {tool_name} · prod.keys found")
        } else if !tool_ok && !keys_ok {
            "Setup needed for Switch packages · NSTool and prod.keys not configured (.nup works without them)"
                .to_string()
        } else if !tool_ok {
            "Setup needed for Switch packages · NSTool executable not found (.nup works without it)"
                .to_string()
        } else {
            "Setup needed for Switch packages · prod.keys not found (.nup works without it)"
                .to_string()
        };

        // Folder status line
        let (folder_ok, folder_msg) = if output_raw.is_empty() {
            (false, "Choose a new or empty output folder".to_string())
        } else {
            let p = expand_user_path(&output_raw);
            if !p.exists() {
                (true, "New folder, will be created".to_string())
            } else if p.is_dir() {
                let is_empty = fs::read_dir(&p)
                    .map(|mut it| it.next().is_none())
                    .unwrap_or(false);
                if is_empty {
                    (true, "Empty folder, ready".to_string())
                } else {
                    match check_resumable(&p, &self.nsp_paths) {
                        ResumeStatus::Resumable => (
                            true,
                            "Checkpoint found — will resume from where it stopped".to_string(),
                        ),
                        ResumeStatus::DifferentInputs => (
                            false,
                            "Incomplete extraction for different game files — choose an empty folder"
                                .to_string(),
                        ),
                        ResumeStatus::None => (
                            false,
                            "Folder is not empty — choose an empty folder".to_string(),
                        ),
                    }
                }
            } else {
                (false, "Path exists and is not a folder".to_string())
            }
        };

        // Summary below file card
        let base_count = entries.iter().filter(|e| e.kind == NspKind::Base).count();
        let upd_count = entries.iter().filter(|e| e.kind == NspKind::Update).count();
        let dlc_count = entries.iter().filter(|e| e.kind == NspKind::Dlc).count();
        let newest_upd_ver = entries
            .iter()
            .find(|e| e.is_newest_update)
            .map(|e| e.version_label.clone());

        let files_summary = if entries.is_empty() {
            "Add .nsp, .nsz, .xci, .xcz (base, updates, DLC) or .nup files".to_string()
        } else if batch_kind == InputBatchKind::Mixed {
            "Cannot mix .nup with .nsp/.nsz/.xci/.xcz in one run — remove one type to continue"
                .to_string()
        } else if is_nup_mode {
            if entries.len() == 1 {
                "1 NUP archive · pure-Rust extraction (no keys needed)".to_string()
            } else {
                format!(
                    "{} NUP archives · each extracted into its own subfolder",
                    entries.len()
                )
            }
        } else {
            let mut parts = Vec::new();
            if base_count > 0 {
                parts.push(if base_count == 1 {
                    "1 base game".to_string()
                } else {
                    format!("{base_count} base games")
                });
            }
            if upd_count > 0 {
                if let Some(ver) = newest_upd_ver {
                    if upd_count > 1 {
                        parts.push(format!("{upd_count} updates, {ver} will be applied"));
                    } else {
                        parts.push(format!("1 update ({ver}) will be applied"));
                    }
                } else {
                    parts.push(format!("{upd_count} updates"));
                }
            }
            if dlc_count > 0 {
                parts.push(format!("{dlc_count} DLC, kept in its own folder"));
            }
            if parts.is_empty() {
                format!(
                    "{} {} queued",
                    entries.len(),
                    if entries.len() == 1 { "file" } else { "files" }
                )
            } else {
                parts.join(" · ")
            }
        };

        // File rows
        let mut rows_col = v_flex().w_full();
        for (idx, entry) in entries.iter().enumerate() {
            let (status_text, status_is_ok) = match entry.kind {
                NspKind::Base => ("Extracted first".to_string(), false),
                NspKind::Update if entry.is_newest_update => ("Newest, applied".to_string(), true),
                NspKind::Update if entry.is_skipped_update => ("Older, skipped".to_string(), false),
                NspKind::Update => ("Applied on base".to_string(), false),
                NspKind::Dlc => ("Saved separately".to_string(), false),
                NspKind::Nup => {
                    let lbl = match entry.nup_package_count {
                        Some(1) => "1 package · direct".to_string(),
                        Some(n) => format!("{n} packages · direct"),
                        None => "Direct NUP".to_string(),
                    };
                    (lbl, true)
                }
                NspKind::Unknown => ("Queued".to_string(), false),
            };

            let tip_file = entry.file_name.clone();
            let tip_dir = format_display_dir(&entry.path);
            let tip_pal = *pal;
            rows_col = rows_col.child(
                h_flex()
                    .id(("nsp-row", idx))
                    .w_full()
                    .min_h(px(54.0))
                    .px(px(16.0))
                    .py(px(8.0))
                    .gap_3()
                    .items_center()
                    .border_b_1()
                    .border_color(pal.divider)
                    .tooltip(move |window, cx| {
                        build_file_tooltip(tip_file.clone(), tip_dir.clone(), tip_pal, window, cx)
                    })
                    .child(
                        div()
                            .size(px(32.0))
                            .rounded(px(8.0))
                            .bg(pal.btn_bg)
                            .flex()
                            .items_center()
                            .justify_center()
                            .flex_shrink_0()
                            .child(icon_svg(ICON_FILE, 16.0, pal.text_muted)),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_medium()
                                    .text_color(pal.text)
                                    .truncate()
                                    .child(entry.display_name.clone()),
                            )
                            .child(
                                div()
                                    .font_family(MONO_FONT_FAMILY)
                                    .text_size(px(12.0))
                                    .text_color(pal.text_muted)
                                    .truncate()
                                    .child(entry.file_name.clone()),
                            ),
                    )
                    .child(self.render_kind_badge(entry.kind, pal))
                    .child(
                        div()
                            .w(px(60.0))
                            .text_right()
                            .text_size(px(13.0))
                            .text_color(pal.text_secondary)
                            .flex_shrink_0()
                            .child(entry.version_label.clone()),
                    )
                    .child(
                        div()
                            .w(px(62.0))
                            .text_right()
                            .text_size(px(13.0))
                            .text_color(pal.text_muted)
                            .flex_shrink_0()
                            .child(format_bytes(entry.size_bytes)),
                    )
                    .child(
                        h_flex()
                            .w(px(124.0))
                            .gap_1()
                            .items_center()
                            .flex_shrink_0()
                            .when(status_is_ok, |el| {
                                el.child(icon_svg(ICON_CHECK, 12.0, pal.success))
                            })
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(if status_is_ok {
                                        pal.success
                                    } else {
                                        pal.text_muted
                                    })
                                    .truncate()
                                    .child(status_text),
                            ),
                    )
                    .child(
                        div()
                            .id(("remove-nsp", idx))
                            .size(px(30.0))
                            .rounded(px(8.0))
                            .flex()
                            .items_center()
                            .justify_center()
                            .flex_shrink_0()
                            .cursor_pointer()
                            .hover(|s| s.bg(pal.btn_bg))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.remove_nsp_path(idx, window, cx);
                            }))
                            .child(icon_svg(ICON_X, 14.0, pal.text_muted)),
                    ),
            );
        }

        let drop_label = if entries.is_empty() {
            "Drop .nsp, .nsz, .xci, .xcz, or .nup files here, or click Add files"
        } else {
            "Drop more .nsp, .nsz, .xci, .xcz, or .nup files here"
        };

        let is_resumable = !output_raw.is_empty()
            && check_resumable(&expand_user_path(&output_raw), &self.nsp_paths)
                == ResumeStatus::Resumable;
        let show_banner = self.show_resume_banner && is_resumable && !entries.is_empty();
        let banner_tip = output_raw.clone();
        let banner_tip_pal = *pal;
        let banner_summary = format!(
            "{} {} · {}",
            entries.len(),
            if entries.len() == 1 { "file" } else { "files" },
            output_raw
        );

        v_flex()
            .w_full()
            .min_h_full()
            .gap(px(18.0))
            .px(px(32.0))
            .py(px(18.0))
            // Subtitle
            .child(div().text_size(px(13.0)).text_color(pal.text_muted).child(
                "Merge a base game, its updates and DLC into one folder. The newest update wins.",
            ))
            // Inline resume banner (shown when a previous session was restored on startup)
            .when(show_banner, |el| {
                el.child(
                    h_flex()
                        .id("resume-banner")
                        .w_full()
                        .items_center()
                        .gap(px(12.0))
                        .px(px(14.0))
                        .py(px(10.0))
                        .rounded(px(12.0))
                        .bg(pal.chrome_bg)
                        .border_1()
                        .border_color(pal.input_border)
                        .tooltip(move |window, cx| {
                            build_path_tooltip(
                                "Resumable output folder",
                                banner_tip.clone(),
                                banner_tip_pal,
                                window,
                                cx,
                            )
                        })
                        .child(icon_svg(ICON_INFO, 16.0, pal.progress))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .font_semibold()
                                        .text_color(pal.text)
                                        .child("Unfinished extraction found"),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(pal.text_muted)
                                        .truncate()
                                        .child(banner_summary),
                                ),
                        )
                        .child(
                            div()
                                .id("banner-start-new-btn")
                                .h(px(32.0))
                                .px(px(12.0))
                                .rounded(px(8.0))
                                .bg(pal.btn_bg)
                                .border_1()
                                .border_color(pal.input_border)
                                .flex()
                                .items_center()
                                .text_size(px(12.0))
                                .font_medium()
                                .text_color(pal.text_secondary)
                                .flex_shrink_0()
                                .cursor_pointer()
                                .hover(|s| s.bg(pal.btn_hover).text_color(pal.text))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.discard_resume_session(window, cx);
                                }))
                                .child("Start new"),
                        )
                        .child(
                            div()
                                .id("banner-resume-btn")
                                .h(px(32.0))
                                .px(px(14.0))
                                .rounded(px(8.0))
                                .bg(pal.accent)
                                .flex()
                                .items_center()
                                .text_size(px(12.0))
                                .font_semibold()
                                .text_color(pal.accent_fg)
                                .flex_shrink_0()
                                .cursor_pointer()
                                .hover(|s| s.bg(pal.accent_hover))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.start_extraction(window, cx);
                                }))
                                .child("Resume"),
                        ),
                )
            })
            // Step 1: Game files
            .child(
                v_flex()
                    .gap(px(10.0))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .size(px(22.0))
                                    .rounded_full()
                                    .bg(pal.step_bg)
                                    .text_size(px(12.0))
                                    .font_semibold()
                                    .text_color(pal.text)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child("1"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(15.0))
                                    .font_semibold()
                                    .text_color(pal.text)
                                    .child("Game files"),
                            )
                            .child(
                                h_flex()
                                    .id("add-nsps-btn")
                                    .h(px(34.0))
                                    .px(px(13.0))
                                    .gap(px(6.0))
                                    .items_center()
                                    .rounded(px(8.0))
                                    .bg(pal.btn_bg)
                                    .border_1()
                                    .border_color(pal.input_border)
                                    .text_size(px(13.0))
                                    .font_medium()
                                    .text_color(pal.text)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(pal.btn_hover))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.add_nsp_files(window, cx);
                                    }))
                                    .child(icon_svg(ICON_PLUS, 14.0, pal.text))
                                    .child("Add files"),
                            )
                            .child(
                                h_flex()
                                    .id("paste-paths-btn")
                                    .h(px(34.0))
                                    .px(px(13.0))
                                    .gap(px(6.0))
                                    .items_center()
                                    .rounded(px(8.0))
                                    .bg(pal.btn_bg)
                                    .border_1()
                                    .border_color(pal.input_border)
                                    .text_size(px(13.0))
                                    .font_medium()
                                    .text_color(pal.text)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(pal.btn_hover))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_paste_dialog(window, cx);
                                    }))
                                    .child(icon_svg(ICON_CLIPBOARD, 14.0, pal.text))
                                    .child("Paste paths"),
                            )
                            .child(
                                div()
                                    .id("clear-list-btn")
                                    .h(px(34.0))
                                    .px(px(10.0))
                                    .rounded(px(8.0))
                                    .flex()
                                    .items_center()
                                    .text_size(px(13.0))
                                    .font_medium()
                                    .text_color(pal.text_muted)
                                    .when(!entries.is_empty(), |el| {
                                        el.cursor_pointer()
                                            .hover(|s| s.bg(pal.btn_bg).text_color(pal.text))
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.clear_paths(window, cx);
                                            }))
                                    })
                                    .child("Clear"),
                            ),
                    )
                    // Card with file rows + dropzone
                    .child({
                        let drag_border = pal.accent;
                        let drag_bg = pal.row_active_bg;
                        v_flex()
                            .id("file-list-card")
                            .w_full()
                            .rounded(px(14.0))
                            .bg(pal.card_bg)
                            .border_1()
                            .border_color(pal.border)
                            .overflow_hidden()
                            .drag_over::<ExternalPaths>(move |style, _, _, _| {
                                style.border_color(drag_border).bg(drag_bg)
                            })
                            .when(!entries.is_empty(), |card| {
                                card.child(
                                    div()
                                        .max_h(px(230.0))
                                        .overflow_y_scrollbar()
                                        .id("nsp-list-scroll")
                                        .child(rows_col),
                                )
                            })
                            .child({
                                let dz_border = pal.accent;
                                let dz_bg = pal.row_active_bg;
                                let dz_text = pal.accent;
                                h_flex()
                                    .id("drop-zone")
                                    .h(px(if entries.is_empty() { 76.0 } else { 48.0 }))
                                    .m(px(8.0))
                                    .gap(px(8.0))
                                    .items_center()
                                    .justify_center()
                                    .rounded(px(10.0))
                                    .border_1()
                                    .border_dashed()
                                    .border_color(pal.dashed_border)
                                    .text_size(px(13.0))
                                    .text_color(pal.text_muted)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(pal.btn_bg).text_color(pal.text_secondary))
                                    .drag_over::<ExternalPaths>(move |style, _, _, _| {
                                        style
                                            .border_color(dz_border)
                                            .bg(dz_bg)
                                            .text_color(dz_text)
                                    })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.add_nsp_files(window, cx);
                                    }))
                                    .child(icon_svg(ICON_DOWNLOAD, 15.0, pal.text_muted))
                                    .child(drop_label)
                            })
                    })
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(pal.text_muted)
                            .child(files_summary),
                    ),
            )
            // Step 2: Output folder
            .child(
                v_flex()
                    .gap(px(8.0))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .size(px(22.0))
                                    .rounded_full()
                                    .bg(pal.step_bg)
                                    .text_size(px(12.0))
                                    .font_semibold()
                                    .text_color(pal.text)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child("2"),
                            )
                            .child(
                                div()
                                    .text_size(px(15.0))
                                    .font_semibold()
                                    .text_color(pal.text)
                                    .child("Output folder"),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap(px(10.0))
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&self.output_input)),
                            )
                            .child(
                                div()
                                    .id("browse-output-btn")
                                    .h(px(36.0))
                                    .px(px(16.0))
                                    .rounded(px(8.0))
                                    .bg(pal.btn_bg)
                                    .border_1()
                                    .border_color(pal.input_border)
                                    .flex()
                                    .items_center()
                                    .text_size(px(13.0))
                                    .font_medium()
                                    .text_color(pal.text)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(pal.btn_hover))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.browse_path(
                                            output_entity.clone(),
                                            true,
                                            false,
                                            "Choose an empty output folder",
                                            window,
                                            cx,
                                        );
                                    }))
                                    .child("Browse"),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(icon_svg(
                                if folder_ok { ICON_CHECK } else { ICON_INFO },
                                13.0,
                                if folder_ok {
                                    pal.success
                                } else if output_raw.is_empty() {
                                    pal.text_muted
                                } else {
                                    pal.warn
                                },
                            ))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(if folder_ok {
                                        pal.success
                                    } else if output_raw.is_empty() {
                                        pal.text_muted
                                    } else {
                                        pal.warn
                                    })
                                    .child(folder_msg),
                            ),
                    ),
            )
            // Compact Tools bar
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap(px(10.0))
                    .px(px(14.0))
                    .py(px(8.0))
                    .rounded(px(12.0))
                    .bg(pal.chrome_bg)
                    .border_1()
                    .border_color(pal.divider)
                    .child(icon_svg(
                        if tools_ready { ICON_CHECK } else { ICON_ALERT },
                        14.0,
                        if tools_ready { pal.success } else { pal.warn },
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.0))
                            .text_color(if tools_ready {
                                pal.text_muted
                            } else {
                                pal.warn
                            })
                            .truncate()
                            .child(tools_summary),
                    )
                    .child(
                        div()
                            .id("change-tools-btn")
                            .h(px(30.0))
                            .px(px(12.0))
                            .rounded(px(8.0))
                            .border_1()
                            .border_color(pal.input_border)
                            .flex()
                            .items_center()
                            .text_size(px(12.0))
                            .font_medium()
                            .text_color(pal.text_secondary)
                            .cursor_pointer()
                            .hover(|s| s.bg(pal.btn_bg).text_color(pal.text))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_tools_dialog(window, cx);
                            }))
                            .child("Change tools"),
                    ),
            )
            // Log
            .child(self.render_log_section(pal, cx))
    }

    fn render_extracting_body(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
        let pct_width = if self.indeterminate {
            0.22
        } else {
            (self.progress_value / 100.0).clamp(0.02, 1.0)
        };
        let out_display = self
            .last_output_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let out_tip = out_display.clone();
        let out_tip_pal = *pal;

        v_flex()
            .w_full()
            .min_h_full()
            .gap(px(18.0))
            .px(px(32.0))
            .py(px(18.0))
            .child(div().text_size(px(13.0)).text_color(pal.text_muted).child(
                "Merge a base game, its updates and DLC into one folder. The newest update wins.",
            ))
            // Progress card
            .child(
                v_flex()
                    .w_full()
                    .p(px(20.0))
                    .gap(px(14.0))
                    .rounded(px(14.0))
                    .bg(pal.card_bg)
                    .border_1()
                    .border_color(pal.border)
                    .child(
                        h_flex()
                            .items_baseline()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(16.0))
                                    .font_semibold()
                                    .text_color(pal.text)
                                    .truncate()
                                    .child(self.stage_title.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(22.0))
                                    .font_semibold()
                                    .text_color(pal.text)
                                    .child(self.percent_text.clone()),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(8.0))
                            .rounded(px(4.0))
                            .bg(pal.track_bg)
                            .overflow_hidden()
                            .child(
                                div()
                                    .h_full()
                                    .w(relative(pct_width))
                                    .rounded(px(4.0))
                                    .bg(pal.progress),
                            ),
                    )
                    .child(self.render_stage_bars(pal, None, false)),
            )
            // Compact file status card
            .when(!self.last_run_entries.is_empty(), |el| {
                el.child(self.render_run_file_card(pal, false))
            })
            // Output path strip
            .child(
                h_flex()
                    .id("extracting-output-strip")
                    .w_full()
                    .h(px(44.0))
                    .px(px(14.0))
                    .gap(px(10.0))
                    .items_center()
                    .rounded(px(12.0))
                    .bg(pal.chrome_bg)
                    .border_1()
                    .border_color(pal.divider)
                    .tooltip(move |window, cx| {
                        build_path_tooltip("Output folder", out_tip.clone(), out_tip_pal, window, cx)
                    })
                    .child(icon_svg(ICON_FOLDER, 14.0, pal.text_muted))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(MONO_FONT_FAMILY)
                            .text_size(px(12.0))
                            .text_color(pal.text_secondary)
                            .truncate()
                            .child(out_display),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(pal.text_muted)
                            .flex_shrink_0()
                            .child("Working files kept if cancelled"),
                    ),
            )
            .child(self.render_log_section(pal, cx))
    }

    fn render_finished_body(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
        let file_count = self.last_run_entries.len().max(1);
        let summary = format!(
            "{} {} extracted in {}",
            file_count,
            if file_count == 1 { "file" } else { "files" },
            format_duration_secs(self.elapsed_secs)
        );

        let mut output_rows = v_flex().w_full();

        let item_count = self.output_items.len();
        for (idx, item) in self.output_items.iter().enumerate() {
            let is_last = idx + 1 == item_count;
            let open_path = item.path.clone();
            let copy_path = item.path.display().to_string();
            let icon_color = if item.is_dlc { pal.dlc_fg } else { pal.base_fg };

            let mut row = h_flex()
                .w_full()
                .min_h(px(64.0))
                .px(px(16.0))
                .py(px(10.0))
                .gap_3()
                .items_center();
            if !is_last {
                row = row.border_b_1().border_color(pal.divider);
            }

            output_rows = output_rows.child(
                row.child(
                    div()
                        .size(px(36.0))
                        .rounded(px(10.0))
                        .bg(pal.btn_bg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .flex_shrink_0()
                        .child(icon_svg(ICON_FOLDER, 18.0, icon_color)),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(
                            h_flex()
                                .gap_1()
                                .items_center()
                                .child(
                                    div()
                                        .text_size(px(14.0))
                                        .font_medium()
                                        .text_color(pal.text)
                                        .child(item.title.clone()),
                                )
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .text_color(pal.text_muted)
                                        .child(format!("· {}", item.subtitle)),
                                ),
                        )
                        .child(
                            div()
                                .font_family(MONO_FONT_FAMILY)
                                .text_size(px(12.0))
                                .text_color(pal.text_muted)
                                .truncate()
                                .child(copy_path.clone()),
                        ),
                )
                .child(
                    div()
                        .id(("open-output-row", idx))
                        .h(px(34.0))
                        .px(px(14.0))
                        .rounded(px(8.0))
                        .bg(pal.btn_bg)
                        .border_1()
                        .border_color(pal.input_border)
                        .flex()
                        .items_center()
                        .text_size(px(13.0))
                        .font_medium()
                        .text_color(pal.text)
                        .cursor_pointer()
                        .hover(|s| s.bg(pal.btn_hover))
                        .on_click(move |_, _, _| {
                            open_in_file_manager(&open_path);
                        })
                        .child("Open"),
                )
                .child(
                    div()
                        .id(("copy-output-row", idx))
                        .size(px(34.0))
                        .rounded(px(8.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .hover(|s| s.bg(pal.btn_bg))
                        .on_click(move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(copy_path.clone()));
                        })
                        .child(icon_svg(ICON_COPY, 15.0, pal.text_muted)),
                ),
            );
        }

        let output_card = v_flex()
            .w_full()
            .rounded(px(14.0))
            .bg(pal.card_bg)
            .border_1()
            .border_color(pal.border)
            .overflow_hidden()
            .child(
                div()
                    .max_h(px(192.0))
                    .overflow_y_scrollbar()
                    .id("output-list-scroll")
                    .child(output_rows),
            );

        v_flex()
            .w_full()
            .min_h_full()
            .gap(px(18.0))
            .px(px(32.0))
            .py(px(18.0))
            // Success hero card
            .child(
                v_flex()
                    .w_full()
                    .p(px(20.0))
                    .gap(px(14.0))
                    .rounded(px(14.0))
                    .bg(pal.success_card_bg)
                    .border_1()
                    .border_color(pal.success_card_border)
                    .child(
                        h_flex()
                            .items_center()
                            .gap_4()
                            .child(
                                div()
                                    .size(px(46.0))
                                    .rounded_full()
                                    .bg(pal.success_circle_bg)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child(icon_svg(ICON_CHECK, 22.0, pal.success)),
                            )
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(px(20.0))
                                            .font_semibold()
                                            .text_color(pal.text)
                                            .child("Extraction complete"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .text_color(pal.success_sub)
                                            .child(summary),
                                    ),
                            ),
                    )
                    .child(div().w_full().h(px(8.0)).rounded(px(4.0)).bg(pal.success))
                    .child(self.render_stage_bars(pal, None, true)),
            )
            // Output section
            .child(
                v_flex()
                    .gap(px(10.0))
                    .child(
                        div()
                            .text_size(px(15.0))
                            .font_semibold()
                            .text_color(pal.text)
                            .child("Output"),
                    )
                    .child(output_card)
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(icon_svg(ICON_INFO, 14.0, pal.text_muted))
                            .child(
                                div().text_size(px(12.0)).text_color(pal.text_muted).child(
                                    "Temporary working files were cleaned up automatically.",
                                ),
                            ),
                    ),
            )
            .child(self.render_log_section(pal, cx))
    }

    fn render_failed_body(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
        let was_cancelled = self.cancelled.load(Ordering::SeqCst);
        let heading = if was_cancelled {
            "Extraction cancelled"
        } else {
            "Extraction failed"
        };

        v_flex()
            .w_full()
            .min_h_full()
            .gap(px(18.0))
            .px(px(32.0))
            .py(px(18.0))
            // Error card
            .child(
                v_flex()
                    .w_full()
                    .p(px(20.0))
                    .gap(px(14.0))
                    .rounded(px(14.0))
                    .bg(pal.error_card_bg)
                    .border_1()
                    .border_color(pal.error_card_border)
                    .child(
                        h_flex()
                            .items_center()
                            .gap_4()
                            .child(
                                div()
                                    .size(px(46.0))
                                    .rounded_full()
                                    .bg(pal.error_circle_bg)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child(icon_svg(ICON_X, 22.0, pal.error)),
                            )
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(px(20.0))
                                            .font_semibold()
                                            .text_color(pal.text)
                                            .child(heading),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .text_color(pal.error_sub)
                                            .child("Nothing was deleted. Working files were kept."),
                                    ),
                            ),
                    )
                    .child(self.render_stage_bars(pal, self.failed_stage, false))
                    .when(!self.last_error.is_empty(), |card| {
                        card.child(
                            div()
                                .w_full()
                                .pt(px(12.0))
                                .border_t_1()
                                .border_color(pal.error_divider)
                                .text_size(px(13.0))
                                .text_color(pal.error_body)
                                .child(self.last_error.clone()),
                        )
                    }),
            )
            .when(!self.last_run_entries.is_empty(), |el| {
                el.child(self.render_run_file_card(pal, true))
            })
            .child(self.render_log_section(pal, cx))
    }

    fn render_footer(
        &self,
        pal: &UiPalette,
        entries: &[NspEntryMeta],
        radii: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> Div {
        let top_row =
            match self.screen {
                AppScreen::Ready => {
                    let total_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();
                    let count = entries.len();
                    let left_title = if count == 0 {
                        "No files selected".to_string()
                    } else {
                        format!(
                            "{count} {} · {}",
                            if count == 1 { "file" } else { "files" },
                            format_bytes(total_bytes)
                        )
                    };
                    let batch_kind = classify_inputs(&self.nsp_paths);
                    let left_sub = if count == 0 {
                        "Add .nsp, .nsz, .xci, .xcz, or .nup files and an output folder to start"
                            .to_string()
                    } else if batch_kind == InputBatchKind::NupOnly {
                        "Pure-Rust extraction · no NSTool or prod.keys required".to_string()
                    } else if batch_kind == InputBatchKind::Mixed {
                        "Mixed .nup and Switch package files — extract them in separate runs"
                            .to_string()
                    } else {
                        "Newest update merged with base · DLC saved separately".to_string()
                    };
                    let can_extract = !entries.is_empty() && !self.running;
                    let output_raw = self.output_input.read(cx).value().trim().to_string();
                    let is_resumable = !output_raw.is_empty()
                        && check_resumable(&expand_user_path(&output_raw), &self.nsp_paths)
                            == ResumeStatus::Resumable;
                    let cta_label = if is_resumable { "Resume" } else { "Extract" };

                    h_flex()
                        .w_full()
                        .items_center()
                        .gap_4()
                        .px(px(32.0))
                        .pt(px(14.0))
                        .pb(px(8.0))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(14.0))
                                        .font_semibold()
                                        .text_color(pal.text)
                                        .child(left_title),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(pal.text_muted)
                                        .child(left_sub),
                                ),
                        )
                        .child(
                            h_flex()
                                .id("extract-cta")
                                .h(px(42.0))
                                .px(px(26.0))
                                .gap(px(8.0))
                                .items_center()
                                .rounded(px(10.0))
                                .bg(if can_extract { pal.accent } else { pal.step_bg })
                                .text_color(if can_extract {
                                    pal.accent_fg
                                } else {
                                    pal.text_muted
                                })
                                .text_size(px(14.0))
                                .font_semibold()
                                .when(can_extract, |btn| {
                                    btn.cursor_pointer()
                                        .hover(|s| s.bg(pal.accent_hover))
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.start_extraction(window, cx);
                                        }))
                                })
                                .child(cta_label)
                                .child(icon_svg(
                                    ICON_ARROW_RIGHT,
                                    15.0,
                                    if can_extract {
                                        pal.accent_fg
                                    } else {
                                        pal.text_muted
                                    },
                                )),
                        )
                }
                AppScreen::Extracting => {
                    let stage_num = (self.current_stage + 1).min(4);
                    let left_title = format!("Stage {stage_num} of 4");
                    let left_sub = if self.stage_detail.is_empty() {
                        "Percentage counts finished files in the current stage".to_string()
                    } else {
                        self.stage_detail.clone()
                    };

                    h_flex()
                        .w_full()
                        .items_center()
                        .gap_3()
                        .px(px(32.0))
                        .pt(px(14.0))
                        .pb(px(8.0))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_size(px(14.0))
                                        .font_semibold()
                                        .text_color(pal.text)
                                        .child(left_title),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .line_height(px(16.0))
                                        .text_color(pal.text_muted)
                                        .child(wrappable_path(&left_sub)),
                                ),
                        )
                        .child(
                            div()
                                .id("cancel-cta")
                                .h(px(42.0))
                                .px(px(20.0))
                                .rounded(px(10.0))
                                .bg(pal.btn_bg)
                                .border_1()
                                .border_color(pal.dashed_border)
                                .flex()
                                .items_center()
                                .text_size(px(14.0))
                                .font_semibold()
                                .text_color(pal.text)
                                .cursor_pointer()
                                .hover(|s| s.bg(pal.btn_hover))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cancel_extraction(cx);
                                }))
                                .child("Cancel"),
                        )
                        .child(
                            div()
                                .h(px(42.0))
                                .px(px(24.0))
                                .rounded(px(10.0))
                                .bg(pal.step_bg)
                                .flex()
                                .items_center()
                                .text_size(px(14.0))
                                .font_semibold()
                                .text_color(pal.text_secondary)
                                .child("Extracting…"),
                        )
                }
                AppScreen::Finished => {
                    let open_dir = self.last_output_dir.clone();
                    h_flex()
                        .w_full()
                        .items_center()
                        .gap_3()
                        .px(px(32.0))
                        .pt(px(14.0))
                        .pb(px(8.0))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(14.0))
                                        .font_semibold()
                                        .text_color(pal.text)
                                        .child(format!(
                                            "Finished in {}",
                                            format_duration_secs(self.elapsed_secs)
                                        )),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(pal.text_muted)
                                        .child("All requested RomFS and ExeFS files are ready"),
                                ),
                        )
                        .child(
                            div()
                                .id("new-extraction-btn")
                                .h(px(42.0))
                                .px(px(20.0))
                                .rounded(px(10.0))
                                .bg(pal.btn_bg)
                                .border_1()
                                .border_color(pal.dashed_border)
                                .flex()
                                .items_center()
                                .text_size(px(14.0))
                                .font_semibold()
                                .text_color(pal.text)
                                .cursor_pointer()
                                .hover(|s| s.bg(pal.btn_hover))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.reset_to_ready(true, window, cx);
                                }))
                                .child("New extraction"),
                        )
                        .child(
                            h_flex()
                                .id("open-folder-cta")
                                .h(px(42.0))
                                .px(px(24.0))
                                .gap(px(8.0))
                                .items_center()
                                .rounded(px(10.0))
                                .bg(pal.accent)
                                .text_color(pal.accent_fg)
                                .text_size(px(14.0))
                                .font_semibold()
                                .cursor_pointer()
                                .hover(|s| s.bg(pal.accent_hover))
                                .on_click(move |_, _, _| {
                                    if let Some(ref dir) = open_dir {
                                        open_in_file_manager(dir);
                                    }
                                })
                                .child(icon_svg(ICON_FOLDER, 15.0, pal.accent_fg))
                                .child("Open folder"),
                        )
                }
                AppScreen::Failed => {
                    let out_sub = self
                        .last_output_dir
                        .as_ref()
                        .map(|p| format!("Output: {}", p.display()))
                        .unwrap_or_default();
                    let can_resume = self
                        .last_output_dir
                        .as_ref()
                        .map(|p| check_resumable(p, &self.nsp_paths) == ResumeStatus::Resumable)
                        .unwrap_or(false);
                    let retry_label = if can_resume { "Resume" } else { "Retry" };

                    h_flex()
                        .w_full()
                        .items_center()
                        .gap_3()
                        .px(px(32.0))
                        .pt(px(14.0))
                        .pb(px(8.0))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(14.0))
                                        .font_semibold()
                                        .text_color(pal.text)
                                        .child(format!(
                                            "Stopped after {}",
                                            format_duration_secs(self.elapsed_secs)
                                        )),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(pal.text_muted)
                                        .truncate()
                                        .child(out_sub),
                                ),
                        )
                        .child(
                            div()
                                .id("back-to-files-btn")
                                .h(px(42.0))
                                .px(px(14.0))
                                .rounded(px(10.0))
                                .flex()
                                .items_center()
                                .text_size(px(14.0))
                                .font_medium()
                                .text_color(pal.text_secondary)
                                .cursor_pointer()
                                .hover(|s| s.bg(pal.btn_bg).text_color(pal.text))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.reset_to_ready(false, window, cx);
                                }))
                                .child("Back to files"),
                        )
                        .child(
                            div()
                                .id("failed-change-tools-btn")
                                .h(px(42.0))
                                .px(px(18.0))
                                .rounded(px(10.0))
                                .bg(pal.btn_bg)
                                .border_1()
                                .border_color(pal.dashed_border)
                                .flex()
                                .items_center()
                                .text_size(px(14.0))
                                .font_semibold()
                                .text_color(pal.text)
                                .cursor_pointer()
                                .hover(|s| s.bg(pal.btn_hover))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_tools_dialog(window, cx);
                                }))
                                .child("Change tools"),
                        )
                        .child(
                            div()
                                .id("retry-cta")
                                .h(px(42.0))
                                .px(px(26.0))
                                .rounded(px(10.0))
                                .bg(pal.accent)
                                .flex()
                                .items_center()
                                .text_size(px(14.0))
                                .font_semibold()
                                .text_color(pal.accent_fg)
                                .cursor_pointer()
                                .hover(|s| s.bg(pal.accent_hover))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.start_extraction(window, cx);
                                }))
                                .child(retry_label),
                        )
                }
            };

        v_flex()
            .flex_shrink_0()
            .w_full()
            .bg(pal.chrome_bg)
            .border_t_1()
            .border_color(pal.divider)
            .rounded_bl(radii.bottom_left)
            .rounded_br(radii.bottom_right)
            .child(top_row)
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .px(px(32.0))
                    .pb(px(10.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(pal.text_muted)
                            .child(format!("v{APP_VERSION} · {NSTOOL_CREDIT}")),
                    )
                    .child(
                        div()
                            .id("credits-btn")
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .text_size(px(12.0))
                            .font_medium()
                            .text_color(pal.text_secondary)
                            .cursor_pointer()
                            .hover(|s| s.bg(pal.btn_bg).text_color(pal.text))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_credits(window, cx);
                            }))
                            .child("Credits and licenses"),
                    ),
            )
    }
}

impl Render for UnpackerApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = UiPalette::for_mode(cx.theme().mode.is_dark());
        let entries = analyze_nsp_entries(&self.nsp_paths, &self.nup_cache);
        let titlebar_icon = app_icon_asset(24.0, window.scale_factor());
        let radii = if window.is_maximized() {
            Corners::default()
        } else {
            window_corner_radii(window, cx)
        };

        let body = match self.screen {
            AppScreen::Ready => self.render_ready_body(&pal, &entries, cx),
            AppScreen::Extracting => self.render_extracting_body(&pal, cx),
            AppScreen::Finished => self.render_finished_body(&pal, cx),
            AppScreen::Failed => self.render_failed_body(&pal, cx),
        };

        let cancel_on_close = self.cancelled.clone();
        let is_dragging_files = cx.has_active_drag() && !self.running;
        let overlay_backdrop = if cx.theme().mode.is_dark() {
            hsla(0.0, 0.0, 0.0, 0.58)
        } else {
            hsla(0.0, 0.0, 0.0, 0.25)
        };

        v_flex()
            .id("app-root")
            .relative()
            .size_full()
            .bg(pal.bg)
            .text_color(pal.text)
            .rounded_tl(radii.top_left)
            .rounded_tr(radii.top_right)
            .rounded_bl(radii.bottom_left)
            .rounded_br(radii.bottom_right)
            .overflow_hidden()
            .on_drop(cx.listener(|this, dropped: &ExternalPaths, window, cx| {
                this.handle_dropped_paths(dropped.paths(), window, cx);
            }))
            .child(
                TitleBar::new()
                    .h(px(42.0))
                    .bg(pal.chrome_bg)
                    .border_b_1()
                    .border_color(pal.divider)
                    .rounded_tl(radii.top_left)
                    .rounded_tr(radii.top_right)
                    .on_close_window(move |_, window, _| {
                        cancel_on_close.store(true, Ordering::SeqCst);
                        window.remove_window();
                    })
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .pr(px(6.0))
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap(px(9.0))
                                    .child(img(titlebar_icon).size(px(24.0)).flex_shrink_0())
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .line_height(px(18.0))
                                            .font_semibold()
                                            .text_color(pal.text)
                                            .child(APP_NAME),
                                    ),
                            )
                            .child({
                                let (theme_icon, next_label) = match self.theme_pref {
                                    ThemePref::Light => (IconName::Moon, "Switch to Dark theme"),
                                    ThemePref::Dark => (IconName::Sun, "Switch to Light theme"),
                                };
                                div()
                                    .id("theme-toggle-icon")
                                    .size(px(30.0))
                                    .rounded(px(8.0))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .hover(|s| s.bg(pal.btn_hover))
                                    .on_mouse_down(MouseButton::Left, |_, window, cx| {
                                        window.prevent_default();
                                        cx.stop_propagation();
                                    })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.toggle_theme(window, cx);
                                    }))
                                    .tooltip(move |window, cx| {
                                        Tooltip::new(next_label).build(window, cx)
                                    })
                                    .child(
                                        Icon::new(theme_icon)
                                            .size(px(16.0))
                                            .text_color(pal.text_secondary),
                                    )
                            }),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .id("main-body-scroll")
                    .child(body),
            )
            .child(self.render_footer(&pal, &entries, radii, cx))
            .when(is_dragging_files, |el| {
                el.child(
                    div()
                        .absolute()
                        .inset_0()
                        .bg(overlay_backdrop)
                        .p(px(28.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(
                            v_flex()
                                .w_full()
                                .h_full()
                                .max_w(px(520.0))
                                .max_h(px(260.0))
                                .rounded(px(18.0))
                                .bg(pal.card_bg)
                                .border_2()
                                .border_dashed()
                                .border_color(pal.accent)
                                .gap(px(12.0))
                                .items_center()
                                .justify_center()
                                .child(
                                    div()
                                        .size(px(52.0))
                                        .rounded_full()
                                        .bg(pal.row_active_bg)
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .child(icon_svg(ICON_DOWNLOAD, 24.0, pal.accent)),
                                )
                                .child(
                                    div()
                                        .text_size(px(16.0))
                                        .font_semibold()
                                        .text_color(pal.text)
                                        .child("Drop Switch game files here"),
                                )
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .text_color(pal.text_muted)
                                        .child("Files or folders containing .nsp / .nsz / .xci / .xcz / .nup"),
                                ),
                        ),
                )
            })
    }
}

fn main() {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("{APP_NAME} {APP_VERSION}");
        return;
    }

    gpui_kit::application().with_assets(AppAssets).run(|cx| {
        gpui_kit::init(cx);
        cx.set_app_identity("nxtract", APP_NAME);
        load_embedded_fonts(cx);

        let bounds = Bounds::centered(None, size(px(960.0), px(860.0)), cx);
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(720.0), px(620.0))),
                window_decorations: Some(WindowDecorations::Client),
                window_background: WindowBackgroundAppearance::Transparent,
                app_id: Some("nxtract".to_string()),
                ..TitleBar::window_options()
            },
            cx,
            |window, cx| cx.new(|cx| UnpackerApp::new(window, cx)),
        )
        .detach_and_log_err(cx);
    });
}
