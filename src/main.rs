#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cli;
mod components;
mod dialogs;
mod screens;
mod ui;
mod worker;

use crate::worker::OutputItem;

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, StyledExt as _, Theme, ThemeMode, TitleBar, h_flex,
    input::InputState, scroll::ScrollableElement as _, tooltip::Tooltip, v_flex,
    window_corner_radii,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use nxtract_core::config::{AppConfig, ThemePref, load_config, save_config};
use nxtract_core::extractor::{
    APP_NAME, ResumeStatus, check_resumable, detect_prod_keys, expand_user_path, is_nup_path,
    is_switch_package_path,
};

use ui::{
    AppAssets, ICON_DOWNLOAD, NspEntryMeta, NspKind, NupEntrySummary, UiPalette,
    analyze_nsp_entries, app_icon_asset, icon_svg, inspect_nup_summary,
};

pub(crate) const UI_FONT_FAMILY: &str = "Geist";
pub(crate) const MONO_FONT_FAMILY: &str = "Geist Mono";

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
pub(crate) enum AppScreen {
    Ready,
    Extracting,
    Finished,
    Failed,
}

const RESUME_CACHE_TTL: Duration = Duration::from_secs(2);

struct ResumeCache {
    output: PathBuf,
    inputs: Vec<PathBuf>,
    status: ResumeStatus,
    checked_at: Instant,
}

struct UnpackerApp {
    screen: AppScreen,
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
    resume_cache: Option<ResumeCache>,
}

impl Drop for UnpackerApp {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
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

fn default_extract_dir(archive: &Path) -> PathBuf {
    let parent = archive.parent().unwrap_or_else(|| Path::new(""));
    let stem = archive
        .file_stem()
        .filter(|s| !s.is_empty())
        .or_else(|| archive.file_name())
        .unwrap_or_else(|| std::ffi::OsStr::new("extracted"));
    parent.join(stem)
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

        let saved_keys = saved
            .keys_path
            .as_deref()
            .map(expand_user_path)
            .filter(|p| p.is_file());
        let resolved_keys = saved_keys.or_else(detect_prod_keys);

        let keys_default = resolved_keys
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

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
            resume_cache: None,
        }
    }

    pub(crate) fn invalidate_resume_cache(&mut self) {
        self.resume_cache = None;
    }

    fn refresh_resume_cache(&mut self, cx: &App) {
        let target_output = match self.screen {
            AppScreen::Ready => {
                let raw = self.output_input.read(cx).value().trim().to_string();
                if raw.is_empty() {
                    self.resume_cache = None;
                    return;
                }
                expand_user_path(&raw)
            }
            AppScreen::Failed => match &self.last_output_dir {
                Some(dir) => dir.clone(),
                None => {
                    self.resume_cache = None;
                    return;
                }
            },
            AppScreen::Extracting | AppScreen::Finished => return,
        };

        if let Some(ref cached) = self.resume_cache
            && cached.output == target_output
            && cached.inputs == self.nsp_paths
            && cached.checked_at.elapsed() < RESUME_CACHE_TTL
        {
            return;
        }

        let status = check_resumable(&target_output, &self.nsp_paths);
        self.resume_cache = Some(ResumeCache {
            output: target_output,
            inputs: self.nsp_paths.clone(),
            status,
            checked_at: Instant::now(),
        });
    }

    pub(crate) fn cached_resume_status(&self, output: &Path) -> ResumeStatus {
        self.resume_cache
            .as_ref()
            .filter(|c| c.output == output && c.inputs == self.nsp_paths)
            .map(|c| c.status)
            .unwrap_or(ResumeStatus::None)
    }

    fn persist_config(&self, cx: &App) {
        let keys = self.keys_input.read(cx).value().trim().to_string();
        let (last_output, last_inputs) = match &self.pending_session {
            Some((out, ins)) => (Some(out.clone()), ins.clone()),
            None => (None, Vec::new()),
        };
        save_config(&AppConfig {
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
            if let Ok(Ok(Some(paths))) = receiver.await
                && let Some(path) = paths.into_iter().next()
            {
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
        let entries = analyze_nsp_entries(&self.nsp_paths, &self.nup_cache);
        let chosen = entries
            .iter()
            .find(|e| e.kind == NspKind::Base)
            .map(|e| &e.path)
            .or_else(|| self.nsp_paths.first());
        let next = chosen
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
            prompt: Some("Select Switch package files".into()),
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

    fn clear_paths(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.nsp_paths.is_empty() {
            self.nsp_paths.clear();
            self.nup_cache.clear();
            self.sync_default_output(window, cx);
            cx.notify();
        }
    }

    fn discard_resume_session(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.show_resume_banner = false;
        self.pending_session = None;
        self.invalidate_resume_cache();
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
        self.invalidate_resume_cache();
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
}

impl Render for UnpackerApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.refresh_resume_cache(cx);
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
                                .child(div().text_size(px(13.0)).text_color(pal.text_muted).child(
                                    "Files or folders containing supported Switch packages",
                                )),
                        ),
                )
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DisplayEnv {
    has_ssh: bool,
    has_linux_display: bool,
    is_linux: bool,
}

impl DisplayEnv {
    fn from_process() -> Self {
        let non_empty = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
        Self {
            has_ssh: non_empty("SSH_CONNECTION") || non_empty("SSH_CLIENT") || non_empty("SSH_TTY"),
            has_linux_display: non_empty("DISPLAY") || non_empty("WAYLAND_DISPLAY"),
            is_linux: cfg!(target_os = "linux"),
        }
    }

    fn should_fallback_to_cli(self) -> bool {
        self.has_ssh || (self.is_linux && !self.has_linux_display)
    }

    fn can_launch_explicit_gui(self) -> bool {
        !self.is_linux || self.has_linux_display
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Invocation<'a> {
    Gui,
    CliHelp,
    Cli(&'a [String]),
}

fn classify_invocation(args: &[String], env: DisplayEnv) -> Result<Invocation<'_>, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return if env.should_fallback_to_cli() {
            Ok(Invocation::CliHelp)
        } else {
            Ok(Invocation::Gui)
        };
    };

    if first == "gui" {
        if args.len() > 1 {
            return Err(format!(
                "Unexpected argument for gui: {}\nRun `nxtract --help` for usage.",
                args[1]
            ));
        }
        if !env.can_launch_explicit_gui() {
            return Err(
                "No display server detected (DISPLAY and WAYLAND_DISPLAY are not set).\nRun `nxtract --help` for headless CLI usage."
                    .to_string(),
            );
        }
        return Ok(Invocation::Gui);
    }

    Ok(Invocation::Cli(args))
}

#[cfg(windows)]
fn attach_parent_console_if_needed() {
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    unsafe extern "system" {
        fn AttachConsole(dwProcessId: u32) -> i32;
    }
    // Best-effort attach to the invoking terminal (PowerShell, cmd.exe,
    // Windows Terminal). Redirected/piped standard handles are preserved by
    // Windows; if there is no parent console, AttachConsole fails harmlessly.
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn run_gui() {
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env = DisplayEnv::from_process();

    match classify_invocation(&args, env) {
        Ok(Invocation::Gui) => {
            run_gui();
            ExitCode::SUCCESS
        }
        Ok(Invocation::CliHelp) => {
            #[cfg(windows)]
            attach_parent_console_if_needed();
            cli::run(&["--help".to_string()])
        }
        Ok(Invocation::Cli(cli_args)) => {
            #[cfg(windows)]
            attach_parent_console_if_needed();
            cli::run(cli_args)
        }
        Err(err) => {
            #[cfg(windows)]
            attach_parent_console_if_needed();
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod dispatch_tests {
    use super::{DisplayEnv, Invocation, classify_invocation};
    use crate::cli;
    use std::process::ExitCode;

    const LOCAL_DESKTOP: DisplayEnv = DisplayEnv {
        has_ssh: false,
        has_linux_display: true,
        is_linux: false,
    };

    const LINUX_DESKTOP: DisplayEnv = DisplayEnv {
        has_ssh: false,
        has_linux_display: true,
        is_linux: true,
    };

    const LINUX_HEADLESS: DisplayEnv = DisplayEnv {
        has_ssh: false,
        has_linux_display: false,
        is_linux: true,
    };

    const SSH_SESSION: DisplayEnv = DisplayEnv {
        has_ssh: true,
        has_linux_display: false,
        is_linux: false,
    };

    const LINUX_SSH_WITH_X11: DisplayEnv = DisplayEnv {
        has_ssh: true,
        has_linux_display: true,
        is_linux: true,
    };

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn test_classify_gui_invocations() {
        let empty: Vec<String> = Vec::new();
        assert_eq!(
            classify_invocation(&empty, LOCAL_DESKTOP),
            Ok(Invocation::Gui)
        );
        assert_eq!(
            classify_invocation(&empty, LINUX_DESKTOP),
            Ok(Invocation::Gui)
        );

        let gui = s(&["gui"]);
        assert_eq!(
            classify_invocation(&gui, LOCAL_DESKTOP),
            Ok(Invocation::Gui)
        );
        assert_eq!(
            classify_invocation(&gui, LINUX_DESKTOP),
            Ok(Invocation::Gui)
        );

        let gui_extra = s(&["gui", "--unexpected"]);
        let err = classify_invocation(&gui_extra, LOCAL_DESKTOP).unwrap_err();
        assert!(err.contains("Unexpected argument for gui: --unexpected"));
    }

    #[test]
    fn test_classify_headless_and_ssh_fallback() {
        let empty: Vec<String> = Vec::new();
        let gui = s(&["gui"]);

        // Bare invocation falls back to CLI help on headless Linux and SSH sessions.
        assert_eq!(
            classify_invocation(&empty, LINUX_HEADLESS),
            Ok(Invocation::CliHelp)
        );
        assert_eq!(
            classify_invocation(&empty, SSH_SESSION),
            Ok(Invocation::CliHelp)
        );
        assert_eq!(
            classify_invocation(&empty, LINUX_SSH_WITH_X11),
            Ok(Invocation::CliHelp)
        );

        // Explicit `gui` fails cleanly on headless Linux, but is allowed when a display exists.
        let err = classify_invocation(&gui, LINUX_HEADLESS).unwrap_err();
        assert!(err.contains("No display server detected"));
        assert_eq!(
            classify_invocation(&gui, LINUX_SSH_WITH_X11),
            Ok(Invocation::Gui)
        );
        assert_eq!(classify_invocation(&gui, SSH_SESSION), Ok(Invocation::Gui));
    }

    #[test]
    fn test_classify_cli_invocations_and_passthrough() {
        for token in ["-h", "--help", "help", "-V", "--version", "version"] {
            let args = s(&[token]);
            assert_eq!(
                classify_invocation(&args, LOCAL_DESKTOP),
                Ok(Invocation::Cli(&args))
            );
        }

        for cmd in [
            vec!["detect", "--keys", "/tmp/prod.keys"],
            vec!["inspect", "game.xci"],
            vec!["status", "out", "base.nsp"],
            vec!["extract", "base.nsp", "-o", "out", "--quiet"],
            vec!["verify", "dir_a", "dir_b", "--ignore-meta"],
        ] {
            let args = s(&cmd);
            assert_eq!(
                classify_invocation(&args, LOCAL_DESKTOP),
                Ok(Invocation::Cli(&args))
            );
        }

        let unknown = s(&["typo", "--flag"]);
        assert_eq!(
            classify_invocation(&unknown, LOCAL_DESKTOP),
            Ok(Invocation::Cli(&unknown))
        );
        assert_eq!(cli::run(&unknown), ExitCode::FAILURE);
    }
}
