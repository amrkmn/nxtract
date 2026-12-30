use std::fs;

use gpui_kit::component::{
    StyledExt as _, h_flex, input::Input, scroll::ScrollableElement as _, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use nxtract_core::extractor::{InputBatchKind, ResumeStatus, classify_inputs, expand_user_path};

use crate::cli_path::CliPathNotice;
use crate::components::{build_file_tooltip, build_path_tooltip};
use crate::ui::{
    ICON_ALERT, ICON_CHECK, ICON_CLIPBOARD, ICON_DOWNLOAD, ICON_FILE, ICON_INFO, ICON_PLUS, ICON_X,
    NspEntryMeta, NspKind, UiPalette, format_bytes, format_display_dir, icon_svg,
};
use crate::{MONO_FONT_FAMILY, UnpackerApp};

impl UnpackerApp {
    pub(crate) fn render_ready_body(
        &self,
        pal: &UiPalette,
        entries: &[NspEntryMeta],
        cx: &mut Context<Self>,
    ) -> Div {
        let output_entity = self.output_input.clone();
        let output_raw = self.output_input.read(cx).value().trim().to_string();
        let keys_raw = self.keys_input.read(cx).value().trim().to_string();

        let batch_kind = classify_inputs(&self.nsp_paths);
        let is_nup_mode = batch_kind == InputBatchKind::NupOnly;
        let is_nx_mode = batch_kind == InputBatchKind::NxOnly;
        let is_keyless_mode = is_nup_mode || is_nx_mode;

        let keys_ok = !keys_raw.is_empty() && expand_user_path(&keys_raw).is_file();
        let tools_ready = is_keyless_mode || keys_ok;

        let tools_summary = if is_nup_mode {
            "NUP mode · prod.keys not required".to_string()
        } else if is_nx_mode {
            "NX mode · prod.keys not required".to_string()
        } else if keys_ok {
            "Ready · prod.keys found".to_string()
        } else {
            "prod.keys not found · required for Switch packages, not .nup/.nx".to_string()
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
                    (true, "Empty folder".to_string())
                } else {
                    match self.cached_resume_status(&p) {
                        ResumeStatus::Resumable => (
                            true,
                            "Checkpoint found. Will resume from where it stopped.".to_string(),
                        ),
                        ResumeStatus::DifferentInputs => (
                            false,
                            "Incomplete extraction for other game files. Choose an empty folder."
                                .to_string(),
                        ),
                        ResumeStatus::None => (
                            false,
                            "Folder is not empty. Choose an empty folder.".to_string(),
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
            "Add Switch package files (base, updates, DLC)".to_string()
        } else if batch_kind == InputBatchKind::Mixed {
            "Cannot mix Switch packages, .nup, and .nx archives in one run. Remove other types."
                .to_string()
        } else if is_nup_mode {
            if entries.len() == 1 {
                "1 NUP archive · no keys needed".to_string()
            } else {
                format!(
                    "{} NUP archives · each extracted into its own subfolder",
                    entries.len()
                )
            }
        } else if is_nx_mode {
            if entries.len() == 1 {
                "1 NX archive · no keys needed".to_string()
            } else {
                format!(
                    "{} NX archives · each extracted into its own subfolder",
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
                parts.push(format!("{dlc_count} DLC, saved separately"));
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
                NspKind::Nup if entry.is_inspecting => ("Reading…".to_string(), false),
                NspKind::Nup => {
                    let lbl = match entry.nup_package_count {
                        Some(1) => "1 package · direct".to_string(),
                        Some(n) => format!("{n} packages · direct"),
                        None => "Direct NUP".to_string(),
                    };
                    (lbl, true)
                }
                NspKind::Nx if entry.is_inspecting => ("Reading…".to_string(), false),
                NspKind::Nx => {
                    let lbl = match entry.nup_package_count {
                        Some(1) => "1 snapshot · direct".to_string(),
                        Some(n) => format!("{n} snapshots · direct"),
                        None => "Direct NX".to_string(),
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
            "Drop package files here, or click to add files"
        } else {
            "Drop more package files here"
        };

        let is_resumable = !output_raw.is_empty()
            && self.cached_resume_status(&expand_user_path(&output_raw)) == ResumeStatus::Resumable;
        let show_banner = self.show_resume_banner && is_resumable && !entries.is_empty();
        let banner_tip = output_raw.clone();
        let banner_tip_pal = *pal;
        let banner_summary = format!(
            "{} {} · {}",
            entries.len(),
            if entries.len() == 1 { "file" } else { "files" },
            output_raw
        );

        let show_cli_notice = self.cli_path_notice != CliPathNotice::Hidden;
        let cli_notice_state = self.cli_path_notice.clone();

        v_flex()
            .w_full()
            .min_h_full()
            .gap(px(18.0))
            .px(px(32.0))
            .py(px(18.0))
            // Subtitle
            .child(
                div()
                    .text_size(px(13.0))
                    .text_color(pal.text_muted)
                    .child("Merge a base game with its newest update. DLC is saved separately."),
            )
            // Inline CLI PATH notice bar (shown when bundled nxtract-cli is missing, outdated, or updated)
            .when(show_cli_notice, |el| {
                let (icon, icon_color, title, detail, action_label) = match cli_notice_state {
                    CliPathNotice::Available { .. } => (
                        ICON_INFO,
                        pal.progress,
                        "Add nxtract-cli to PATH?".to_string(),
                        "Run nxtract-cli from a terminal for extraction and inspection."
                            .to_string(),
                        Some("Add to PATH"),
                    ),
                    CliPathNotice::Outdated {
                        installed_version,
                        bundled_version,
                        ..
                    } => (
                        ICON_INFO,
                        pal.progress,
                        format!("Update nxtract-cli to v{bundled_version}?"),
                        format!("Installed: v{installed_version}."),
                        Some("Update"),
                    ),
                    CliPathNotice::BrokenLink { .. } => (
                        ICON_ALERT,
                        pal.warn,
                        "Repair nxtract-cli on PATH?".to_string(),
                        "The existing nxtract-cli symlink points to a missing file.".to_string(),
                        Some("Repair link"),
                    ),
                    CliPathNotice::Installed { message } => (
                        ICON_CHECK,
                        pal.success,
                        "nxtract-cli added to PATH".to_string(),
                        message,
                        None,
                    ),
                    CliPathNotice::Updated { message } => (
                        ICON_CHECK,
                        pal.success,
                        "nxtract-cli updated".to_string(),
                        message,
                        None,
                    ),
                    CliPathNotice::Error { message } => (
                        ICON_ALERT,
                        pal.warn,
                        "Could not configure nxtract-cli on PATH".to_string(),
                        message,
                        None,
                    ),
                    CliPathNotice::Hidden => unreachable!(),
                };

                el.child(
                    h_flex()
                        .id("cli-path-notice")
                        .w_full()
                        .items_center()
                        .gap(px(12.0))
                        .px(px(14.0))
                        .py(px(10.0))
                        .rounded(px(12.0))
                        .bg(pal.chrome_bg)
                        .border_1()
                        .border_color(pal.input_border)
                        .child(icon_svg(icon, 16.0, icon_color))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .font_semibold()
                                        .text_color(pal.text)
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(pal.text_muted)
                                        .truncate()
                                        .child(detail),
                                ),
                        )
                        .child(
                            div()
                                .id("cli-notice-dismiss-btn")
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
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.dismiss_cli_path_notice(cx);
                                }))
                                .child("Dismiss"),
                        )
                        .when_some(action_label, |row, label| {
                            row.child(
                                div()
                                    .id("cli-notice-install-btn")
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
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.add_cli_to_path(cx);
                                    }))
                                    .child(label),
                            )
                        }),
                )
            })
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
                                .child("Discard session"),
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
                                        style.border_color(dz_border).bg(dz_bg).text_color(dz_text)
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
                            .child("Keys…"),
                    ),
            )
            // Log
            .child(self.render_log_section(pal, cx))
    }
}
