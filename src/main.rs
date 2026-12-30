#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cli_path;
mod components;
mod dialogs;
mod screens;
mod ui;
mod worker;

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, Theme, ThemeMode, TitleBar, h_flex,
    input::{InputState, TextareaState},
    scroll::ScrollableElement as _,
    tooltip::Tooltip,
    v_flex, window_corner_radii,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use nxtract_core::config::{AppConfig, ThemePref, load_config, save_config};
use nxtract_core::extractor::{
    APP_NAME, ResumeStatus, check_resumable, detect_prod_keys, expand_user_path, is_nup_path,
    is_nx_path, is_switch_package_path,
};

use crate::cli_path::{CliPathNotice, detect_cli_path_notice, install_cli_to_path};
use crate::components::{icon_circle, txt, txt_semi};
use crate::worker::OutputItem;
use ui::{
    AppAssets, CachedArchiveSummary, ICON_DOWNLOAD, NspEntryMeta, NspKind, UiPalette,
    analyze_nsp_entries, app_icon_asset, inspect_nup_summary, inspect_nx_summary,
};

pub(crate) const UI_FONT_FAMILY: &str = "Geist";
pub(crate) const MONO_FONT_FAMILY: &str = "Geist Mono";

fn load_embedded_fonts(cx: &App) {
    let _ = cx.text_system().add_fonts(vec![
        Cow::Borrowed(include_bytes!("../assets/fonts/Geist-Regular.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/Geist-Medium.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/Geist-SemiBold.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/Geist-Bold.ttf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/GeistMono-Regular.ttf").as_slice()),
    ]);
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
    nup_cache: HashMap<PathBuf, CachedArchiveSummary>,
    last_run_entries: Vec<NspEntryMeta>,
    log_buffer: String,
    log_input: Entity<TextareaState>,
    log_copied: bool,
    theme_pref: ThemePref,
    running: bool,
    cancelled: Arc<AtomicBool>,
    indeterminate: bool,
    progress_value: f32,
    percent_text: String,
    stage_title: String,
    stage_detail: String,
    current_stage: usize,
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
    cli_path_notice_dismissed: bool,
    managed_cli_path: Option<String>,
    cli_path_notice: CliPathNotice,
}

impl Drop for UnpackerApp {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

fn apply_theme_pref(pref: ThemePref, window: &mut Window, cx: &mut App) {
    Theme::change(
        if pref == ThemePref::Dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        },
        Some(window),
        cx,
    );
    Theme::update(cx, |theme| {
        theme.font_family = UI_FONT_FAMILY.into();
        theme.mono_font_family = MONO_FONT_FAMILY.into();
        theme.window_radius = px(10.0);
        let dark = theme.mode.is_dark();
        let pal = UiPalette::for_mode(dark);
        let colors = &mut theme.colors;
        (
            colors.background,
            colors.foreground,
            colors.muted_foreground,
        ) = (pal.bg.into(), pal.text.into(), pal.text_muted.into());
        (
            colors.border,
            colors.input,
            colors.secondary,
            colors.secondary_hover,
        ) = (
            pal.input_border.into(),
            pal.input_border.into(),
            pal.btn_bg.into(),
            pal.btn_hover.into(),
        );
        (
            colors.primary,
            colors.primary_hover,
            colors.primary_foreground,
        ) = (
            pal.accent.into(),
            pal.accent_hover.into(),
            pal.accent_fg.into(),
        );
        (colors.title_bar, colors.title_bar_border) = (pal.chrome_bg.into(), pal.divider.into());
        colors.overlay = hsla(0.0, 0.0, 0.0, if dark { 0.68 } else { 0.45 });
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
        let theme_pref = saved.theme.unwrap_or_else(|| {
            if ThemeMode::from(window.appearance()).is_dark() {
                ThemePref::Dark
            } else {
                ThemePref::Light
            }
        });
        apply_theme_pref(theme_pref, window, cx);

        let keys_default = saved
            .keys_path
            .as_deref()
            .map(expand_user_path)
            .filter(|p| p.is_file())
            .or_else(detect_prod_keys)
            .map_or(String::new(), |p| p.to_string_lossy().into_owned());
        let keys_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Path to prod.keys")
                .default_value(keys_default)
        });

        let (restored_out, restored_in, pending_session) = saved
            .last_output
            .as_ref()
            .and_then(|out| {
                let ins: Vec<PathBuf> = saved
                    .last_inputs
                    .iter()
                    .map(|s| expand_user_path(s))
                    .collect();
                (check_resumable(&expand_user_path(out), &ins) == ResumeStatus::Resumable).then(
                    || {
                        (
                            out.clone(),
                            ins,
                            Some((out.clone(), saved.last_inputs.clone())),
                        )
                    },
                )
            })
            .unwrap_or_default();

        let output_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Choose a new or empty output folder")
                .default_value(restored_out)
        });
        let log_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("Extraction log will appear here…")
                .soft_wrap(true)
        });

        let mut managed_cli_path = saved.managed_cli_path.clone();
        let detection = detect_cli_path_notice(
            saved.cli_path_notice_dismissed,
            managed_cli_path.as_deref().map(expand_user_path).as_deref(),
        );
        let mut persist_cli = false;
        if let Some(dest) = detection.updated_managed_path {
            let dest_str = dest.to_string_lossy().into_owned();
            if managed_cli_path.as_deref() != Some(dest_str.as_str()) {
                managed_cli_path = Some(dest_str);
                persist_cli = true;
            }
        }

        let app = Self {
            screen: AppScreen::Ready,
            keys_input,
            output_input,
            auto_output_path: None,
            nsp_paths: restored_in,
            nup_cache: HashMap::new(),
            last_run_entries: Vec::new(),
            log_buffer: String::new(),
            log_input,
            log_copied: false,
            theme_pref,
            running: false,
            cancelled: Arc::new(AtomicBool::new(false)),
            indeterminate: false,
            progress_value: 0.0,
            percent_text: "0%".into(),
            stage_title: "Preparing extraction…".into(),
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
            cli_path_notice_dismissed: saved.cli_path_notice_dismissed,
            managed_cli_path,
            cli_path_notice: detection.notice,
        };
        if persist_cli {
            app.persist_config(cx);
        }
        app
    }

    pub(crate) fn invalidate_resume_cache(&mut self) {
        self.resume_cache = None;
    }

    fn refresh_resume_cache(&mut self, cx: &App) {
        let target = match self.screen {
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
            _ => return,
        };
        if self.resume_cache.as_ref().is_some_and(|cache| {
            cache.output == target
                && cache.inputs == self.nsp_paths
                && cache.checked_at.elapsed() < RESUME_CACHE_TTL
        }) {
            return;
        }
        let status = check_resumable(&target, &self.nsp_paths);
        self.resume_cache = Some(ResumeCache {
            output: target,
            inputs: self.nsp_paths.clone(),
            status,
            checked_at: Instant::now(),
        });
    }

    pub(crate) fn cached_resume_status(&self, output: &Path) -> ResumeStatus {
        self.resume_cache
            .as_ref()
            .filter(|cache| cache.output == output && cache.inputs == self.nsp_paths)
            .map_or(ResumeStatus::None, |cache| cache.status)
    }

    fn persist_config(&self, cx: &App) {
        let keys = self.keys_input.read(cx).value().trim().to_string();
        let (last_output, last_inputs) = self
            .pending_session
            .as_ref()
            .map_or((None, Vec::new()), |(out, ins)| {
                (Some(out.clone()), ins.clone())
            });
        save_config(&AppConfig {
            keys_path: (!keys.is_empty()).then_some(keys),
            theme: Some(self.theme_pref),
            last_output,
            last_inputs,
            cli_path_notice_dismissed: self.cli_path_notice_dismissed,
            managed_cli_path: self.managed_cli_path.clone(),
        });
    }

    pub(crate) fn add_cli_to_path(&mut self, cx: &mut Context<Self>) {
        let (cli, dest, is_update) = match &self.cli_path_notice {
            CliPathNotice::Available { cli_path } => (cli_path.clone(), None, false),
            CliPathNotice::Outdated {
                cli_path,
                dest_path,
                ..
            }
            | CliPathNotice::BrokenLink {
                cli_path,
                dest_path,
            } => (cli_path.clone(), dest_path.clone(), true),
            _ => return,
        };
        match install_cli_to_path(&cli, dest.as_deref(), is_update) {
            Ok((dest_path, message)) => {
                self.managed_cli_path = Some(dest_path.to_string_lossy().into_owned());
                self.cli_path_notice = if is_update {
                    CliPathNotice::Updated { message }
                } else {
                    CliPathNotice::Installed { message }
                };
                self.cli_path_notice_dismissed = false;
                self.persist_config(cx);
            }
            Err(message) => self.cli_path_notice = CliPathNotice::Error { message },
        }
        cx.notify();
    }

    pub(crate) fn dismiss_cli_path_notice(&mut self, cx: &mut Context<Self>) {
        let persist = matches!(self.cli_path_notice, CliPathNotice::Available { .. });
        self.cli_path_notice = CliPathNotice::Hidden;
        if persist {
            self.cli_path_notice_dismissed = true;
            self.persist_config(cx);
        }
        cx.notify();
    }

    fn browse_path(
        &mut self,
        target: Entity<InputState>,
        is_dir: bool,
        save: bool,
        prompt: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: !is_dir,
            directories: is_dir,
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
                    target.update(cx, |state, cx| state.set_value(text, window, cx));
                    let _ = this.update(cx, |app, cx| {
                        if save {
                            app.persist_config(cx);
                        }
                        cx.notify();
                    });
                });
            }
        })
        .detach();
    }

    fn sync_default_output(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let current = self.output_input.read(cx).value().trim().to_string();
        if !current.is_empty() && self.auto_output_path.as_deref() != Some(current.as_str()) {
            return;
        }
        let entries = analyze_nsp_entries(&self.nsp_paths, &self.nup_cache);
        let chosen = entries
            .iter()
            .find(|entry| entry.kind == NspKind::Base)
            .map(|entry| &entry.path)
            .or_else(|| self.nsp_paths.first());
        let next = chosen.map_or(String::new(), |path| {
            default_extract_dir(path).to_string_lossy().into_owned()
        });
        self.auto_output_path = (!next.is_empty()).then(|| next.clone());
        self.output_input
            .update(cx, |state, cx| state.set_value(next, window, cx));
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
        for path in paths {
            if path.is_dir() {
                if let Ok(dir_entries) = fs::read_dir(path) {
                    let mut child_files: Vec<PathBuf> = dir_entries
                        .flatten()
                        .map(|entry| entry.path())
                        .filter(|child| {
                            child.is_file()
                                && (is_nup_path(child)
                                    || is_nx_path(child)
                                    || is_switch_package_path(child))
                        })
                        .collect();
                    child_files.sort();
                    expanded.extend(child_files);
                }
            } else {
                expanded.push(path.clone());
            }
        }
        if expanded.is_empty() {
            return;
        }
        self.screen = AppScreen::Ready;
        self.push_nsp_paths(expanded, window, cx);
    }

    fn push_nsp_paths(
        &mut self,
        paths: impl IntoIterator<Item = PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (mut changed, mut to_inspect) = (false, Vec::new());
        for path in paths {
            if !self.nsp_paths.contains(&path) {
                if (is_nup_path(&path) || is_nx_path(&path)) && !self.nup_cache.contains_key(&path)
                {
                    self.nup_cache
                        .insert(path.clone(), CachedArchiveSummary::Loading);
                    to_inspect.push(path.clone());
                }
                self.nsp_paths.push(path);
                changed = true;
            }
        }
        if changed {
            self.sync_default_output(window, cx);
            cx.notify();
        }
        if to_inspect.is_empty() {
            return;
        }
        cx.spawn(async move |this, cx| {
            for path in to_inspect {
                if !this
                    .update(cx, |app, _| app.nsp_paths.contains(&path))
                    .unwrap_or(false)
                {
                    continue;
                }
                let inspect_path = path.clone();
                let summary = cx
                    .background_executor()
                    .spawn(async move {
                        if is_nx_path(&inspect_path) {
                            inspect_nx_summary(&inspect_path)
                        } else {
                            inspect_nup_summary(&inspect_path)
                        }
                    })
                    .await;
                let ok = this.update(cx, |app, cx| {
                    if !app.nsp_paths.contains(&path) {
                        return;
                    }
                    app.nup_cache
                        .insert(path.clone(), CachedArchiveSummary::Loaded(summary));
                    if app.running
                        && let Some(entry) = app
                            .last_run_entries
                            .iter_mut()
                            .find(|entry| entry.path == path)
                        && let Some(CachedArchiveSummary::Loaded(Some(info))) =
                            app.nup_cache.get(&path)
                    {
                        if let Some(ref title) = info.title_name {
                            entry.display_name = title.clone();
                        }
                        entry.version_label = info.version_label.clone();
                        entry.nup_package_count = Some(info.package_count);
                        entry.is_inspecting = false;
                    }
                    cx.notify();
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn remove_nsp_path(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if idx < self.nsp_paths.len() {
            let removed = self.nsp_paths.remove(idx);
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
            if let Ok(Ok(Some(selected))) = receiver.await
                && !selected.is_empty()
            {
                let _ = window_handle.update(cx, |_, window, cx| {
                    let _ = this.update(cx, |app, cx| app.push_nsp_paths(selected, window, cx));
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
        (
            self.show_resume_banner,
            self.pending_session,
            self.auto_output_path,
        ) = (false, None, None);
        self.invalidate_resume_cache();
        self.nsp_paths.clear();
        self.nup_cache.clear();
        self.last_run_entries.clear();
        self.output_input
            .update(cx, |s, cx| s.set_value(String::new(), window, cx));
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
            self.clear_log(window, cx);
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
        let dark = cx.theme().mode.is_dark();
        let pal = UiPalette::for_mode(dark);
        let entries = analyze_nsp_entries(&self.nsp_paths, &self.nup_cache);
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
        let cancel_close = self.cancelled.clone();
        let (theme_icon, next_label) = match self.theme_pref {
            ThemePref::Light => (IconName::Moon, "Switch to Dark theme"),
            ThemePref::Dark => (IconName::Sun, "Switch to Light theme"),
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
            .on_drop(cx.listener(|this, d: &ExternalPaths, w, cx| {
                this.handle_dropped_paths(d.paths(), w, cx)
            }))
            .child(
                TitleBar::new()
                    .h(px(42.0))
                    .bg(pal.chrome_bg)
                    .border_b_1()
                    .border_color(pal.divider)
                    .rounded_tl(radii.top_left)
                    .rounded_tr(radii.top_right)
                    .on_close_window(move |_, w, _| {
                        cancel_close.store(true, Ordering::SeqCst);
                        w.remove_window();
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
                                    .child(
                                        img(app_icon_asset(24.0, window.scale_factor()))
                                            .size(px(24.0))
                                            .flex_shrink_0(),
                                    )
                                    .child(
                                        txt_semi(13.0, pal.text, APP_NAME).line_height(px(18.0)),
                                    ),
                            )
                            .child(
                                div()
                                    .id("theme-toggle-icon")
                                    .size(px(30.0))
                                    .rounded(px(8.0))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .hover(|s| s.bg(pal.btn_hover))
                                    .on_mouse_down(MouseButton::Left, |_, w, cx| {
                                        w.prevent_default();
                                        cx.stop_propagation();
                                    })
                                    .on_click(
                                        cx.listener(|this, _, w, cx| this.toggle_theme(w, cx)),
                                    )
                                    .tooltip(move |w, cx| Tooltip::new(next_label).build(w, cx))
                                    .child(
                                        Icon::new(theme_icon)
                                            .size(px(16.0))
                                            .text_color(pal.text_secondary),
                                    ),
                            ),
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
            .when(cx.has_active_drag() && !self.running, |el| {
                el.child(
                    div()
                        .absolute()
                        .inset_0()
                        .bg(hsla(0.0, 0.0, 0.0, if dark { 0.58 } else { 0.25 }))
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
                                .child(icon_circle(
                                    52.0,
                                    pal.row_active_bg,
                                    ICON_DOWNLOAD,
                                    24.0,
                                    pal.accent,
                                ))
                                .child(txt_semi(16.0, pal.text, "Drop Switch game files here"))
                                .child(txt(
                                    13.0,
                                    pal.text_muted,
                                    "Files or folders containing supported Switch packages",
                                )),
                        ),
                )
            })
    }
}

fn main() {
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
                app_id: Some("nxtract".into()),
                ..TitleBar::window_options()
            },
            cx,
            |w, cx| cx.new(|cx| UnpackerApp::new(w, cx)),
        )
        .detach_and_log_err(cx);
    });
}
