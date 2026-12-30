use std::fs;

use gpui_kit::component::{
    StyledExt as _, h_flex, input::Input, scroll::ScrollableElement as _, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use nxtract_core::extractor::{InputBatchKind, ResumeStatus, classify_inputs, expand_user_path};

use crate::UnpackerApp;
use crate::cli_path::CliPathNotice;
use crate::components::{
    btn_primary, btn_secondary, build_file_tooltip, build_path_tooltip, card, icon_box, notice_bar,
    page_body, step_badge, txt, txt_med, txt_mono, txt_semi,
};
use crate::ui::{
    ICON_ALERT, ICON_CHECK, ICON_CLIPBOARD, ICON_DOWNLOAD, ICON_FILE, ICON_INFO, ICON_PLUS, ICON_X,
    NspEntryMeta, NspKind, UiPalette, format_bytes, format_display_dir, icon_svg,
};

fn small_dismiss_btn(id: &'static str, label: &'static str, pal: &UiPalette) -> Stateful<Div> {
    let (hover_bg, hover_fg) = (pal.btn_hover, pal.text);
    div()
        .id(id)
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
        .hover(move |style| style.bg(hover_bg).text_color(hover_fg))
        .child(label)
}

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

        let batch = classify_inputs(&self.nsp_paths);
        let (is_nup, is_nx) = (
            batch == InputBatchKind::NupOnly,
            batch == InputBatchKind::NxOnly,
        );
        let keys_ok = !keys_raw.is_empty() && expand_user_path(&keys_raw).is_file();
        let tools_ready = is_nup || is_nx || keys_ok;
        let tools_summary = if is_nup {
            "NUP mode · prod.keys not required"
        } else if is_nx {
            "NX mode · prod.keys not required"
        } else if keys_ok {
            "Ready · prod.keys found"
        } else {
            "prod.keys not found · required for Switch packages, not .nup/.nx"
        };

        let (folder_ok, folder_msg) = if output_raw.is_empty() {
            (false, "Choose a new or empty output folder")
        } else {
            let output_path = expand_user_path(&output_raw);
            if !output_path.exists() {
                (true, "New folder, will be created")
            } else if !output_path.is_dir() {
                (false, "Path exists and is not a folder")
            } else if fs::read_dir(&output_path).is_ok_and(|mut iter| iter.next().is_none()) {
                (true, "Empty folder")
            } else {
                match self.cached_resume_status(&output_path) {
                    ResumeStatus::Resumable => {
                        (true, "Checkpoint found. Will resume from where it stopped.")
                    }
                    ResumeStatus::DifferentInputs => (
                        false,
                        "Incomplete extraction for other game files. Choose an empty folder.",
                    ),
                    ResumeStatus::None => (false, "Folder is not empty. Choose an empty folder."),
                }
            }
        };

        let files_summary = if entries.is_empty() {
            "Add Switch package files (base, updates, DLC)".into()
        } else if batch == InputBatchKind::Mixed {
            "Cannot mix Switch packages, .nup, and .nx archives in one run. Remove other types."
                .into()
        } else if is_nup || is_nx {
            let kind = if is_nup { "NUP" } else { "NX" };
            if entries.len() == 1 {
                format!("1 {kind} archive · no keys needed")
            } else {
                format!(
                    "{} {kind} archives · each extracted into its own subfolder",
                    entries.len()
                )
            }
        } else {
            let base = entries.iter().filter(|e| e.kind == NspKind::Base).count();
            let upd = entries.iter().filter(|e| e.kind == NspKind::Update).count();
            let dlc = entries.iter().filter(|e| e.kind == NspKind::Dlc).count();
            let mut parts = Vec::new();
            if base > 0 {
                parts.push(if base == 1 {
                    "1 base game".into()
                } else {
                    format!("{base} base games")
                });
            }
            if upd > 0 {
                match entries
                    .iter()
                    .find(|e| e.is_newest_update)
                    .map(|e| &e.version_label)
                {
                    Some(v) if upd > 1 => parts.push(format!("{upd} updates, {v} will be applied")),
                    Some(v) => parts.push(format!("1 update ({v}) will be applied")),
                    None => parts.push(format!("{upd} updates")),
                }
            }
            if dlc > 0 {
                parts.push(format!("{dlc} DLC, saved separately"));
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

        let mut rows_col = v_flex().w_full();
        for (idx, entry) in entries.iter().enumerate() {
            let (status_text, status_ok) = match entry.kind {
                NspKind::Base => ("Extracted first".into(), false),
                NspKind::Update if entry.is_newest_update => ("Newest, applied".into(), true),
                NspKind::Update if entry.is_skipped_update => ("Older, skipped".into(), false),
                NspKind::Update => ("Applied on base".into(), false),
                NspKind::Dlc => ("Saved separately".into(), false),
                NspKind::Nup | NspKind::Nx if entry.is_inspecting => ("Reading…".into(), false),
                NspKind::Nup => (
                    match entry.nup_package_count {
                        Some(1) => "1 package · direct".into(),
                        Some(count) => format!("{count} packages · direct"),
                        None => "Direct NUP".into(),
                    },
                    true,
                ),
                NspKind::Nx => (
                    match entry.nup_package_count {
                        Some(1) => "1 snapshot · direct".into(),
                        Some(count) => format!("{count} snapshots · direct"),
                        None => "Direct NX".into(),
                    },
                    true,
                ),
                NspKind::Unknown => ("Queued".into(), false),
            };

            let (tip_file, tip_dir, tip_pal) = (
                entry.file_name.clone(),
                format_display_dir(&entry.path),
                *pal,
            );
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
                    .child(icon_box(
                        32.0,
                        8.0,
                        pal.btn_bg,
                        ICON_FILE,
                        16.0,
                        pal.text_muted,
                    ))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(txt_med(14.0, pal.text, entry.display_name.clone()).truncate())
                            .child(
                                txt_mono(12.0, pal.text_muted, entry.file_name.clone()).truncate(),
                            ),
                    )
                    .child(self.render_kind_badge(entry.kind, pal))
                    .child(
                        txt(13.0, pal.text_secondary, entry.version_label.clone())
                            .w(px(60.0))
                            .text_right()
                            .flex_shrink_0(),
                    )
                    .child(
                        txt(13.0, pal.text_muted, format_bytes(entry.size_bytes))
                            .w(px(62.0))
                            .text_right()
                            .flex_shrink_0(),
                    )
                    .child(
                        h_flex()
                            .w(px(124.0))
                            .gap_1()
                            .items_center()
                            .flex_shrink_0()
                            .when(status_ok, |el| {
                                el.child(icon_svg(ICON_CHECK, 12.0, pal.success))
                            })
                            .child(
                                txt(
                                    12.0,
                                    if status_ok {
                                        pal.success
                                    } else {
                                        pal.text_muted
                                    },
                                    status_text,
                                )
                                .truncate(),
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
                            .hover(|style| style.bg(pal.btn_bg))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.remove_nsp_path(idx, window, cx)
                            }))
                            .child(icon_svg(ICON_X, 14.0, pal.text_muted)),
                    ),
            );
        }

        let is_resumable = !output_raw.is_empty()
            && self.cached_resume_status(&expand_user_path(&output_raw)) == ResumeStatus::Resumable;
        let show_banner = self.show_resume_banner && is_resumable && !entries.is_empty();
        let (banner_tip, banner_pal) = (output_raw.clone(), *pal);
        let banner_summary = format!(
            "{} {} · {output_raw}",
            entries.len(),
            if entries.len() == 1 { "file" } else { "files" }
        );
        let cli_state = self.cli_path_notice.clone();
        let folder_col = if folder_ok {
            pal.success
        } else if output_raw.is_empty() {
            pal.text_muted
        } else {
            pal.warn
        };
        let (drag_border, drag_bg, drag_accent) = (pal.accent, pal.row_active_bg, pal.accent);

        page_body()
            .child(txt(
                13.0,
                pal.text_muted,
                "Merge a base game with its newest update. DLC is saved separately.",
            ))
            .when(cli_state != CliPathNotice::Hidden, |el| {
                let (icon, col, title, detail, action) = match cli_state {
                    CliPathNotice::Available { .. } => (
                        ICON_INFO,
                        pal.progress,
                        "Add nxtract-cli to PATH?".into(),
                        "Run nxtract-cli from a terminal for extraction and inspection.".into(),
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
                        "Repair nxtract-cli on PATH?".into(),
                        "The existing nxtract-cli symlink points to a missing file.".into(),
                        Some("Repair link"),
                    ),
                    CliPathNotice::Installed { message } => (
                        ICON_CHECK,
                        pal.success,
                        "nxtract-cli added to PATH".into(),
                        message,
                        None,
                    ),
                    CliPathNotice::Updated { message } => (
                        ICON_CHECK,
                        pal.success,
                        "nxtract-cli updated".into(),
                        message,
                        None,
                    ),
                    CliPathNotice::Error { message } => (
                        ICON_ALERT,
                        pal.warn,
                        "Could not configure nxtract-cli on PATH".into(),
                        message,
                        None,
                    ),
                    CliPathNotice::Hidden => unreachable!(),
                };
                el.child(
                    notice_bar("cli-path-notice", icon, col, title, detail, pal)
                        .child(
                            small_dismiss_btn("cli-notice-dismiss-btn", "Dismiss", pal).on_click(
                                cx.listener(|this, _, _, cx| this.dismiss_cli_path_notice(cx)),
                            ),
                        )
                        .when_some(action, |row, lbl| {
                            row.child(
                                btn_primary("cli-notice-install-btn", 32.0, 14.0, 8.0, 12.0, pal)
                                    .on_click(
                                        cx.listener(|this, _, _, cx| this.add_cli_to_path(cx)),
                                    )
                                    .child(lbl),
                            )
                        }),
                )
            })
            .when(show_banner, |el| {
                el.child(
                    notice_bar(
                        "resume-banner",
                        ICON_INFO,
                        pal.progress,
                        "Unfinished extraction found",
                        banner_summary,
                        pal,
                    )
                    .tooltip(move |w, cx| {
                        build_path_tooltip(
                            "Resumable output folder",
                            banner_tip.clone(),
                            banner_pal,
                            w,
                            cx,
                        )
                    })
                    .child(
                        small_dismiss_btn("banner-start-new-btn", "Discard session", pal).on_click(
                            cx.listener(|this, _, w, cx| this.discard_resume_session(w, cx)),
                        ),
                    )
                    .child(
                        btn_primary("banner-resume-btn", 32.0, 14.0, 8.0, 12.0, pal)
                            .on_click(cx.listener(|this, _, w, cx| this.start_extraction(w, cx)))
                            .child("Resume"),
                    ),
                )
            })
            .child(
                v_flex()
                    .gap(px(10.0))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(step_badge("1", pal))
                            .child(txt_semi(15.0, pal.text, "Game files").flex_1())
                            .child(
                                btn_secondary(
                                    "add-nsps-btn",
                                    34.0,
                                    13.0,
                                    8.0,
                                    13.0,
                                    pal.input_border,
                                    pal,
                                )
                                .font_medium()
                                .on_click(cx.listener(|this, _, w, cx| this.add_nsp_files(w, cx)))
                                .child(icon_svg(ICON_PLUS, 14.0, pal.text))
                                .child("Add files"),
                            )
                            .child(
                                btn_secondary(
                                    "paste-paths-btn",
                                    34.0,
                                    13.0,
                                    8.0,
                                    13.0,
                                    pal.input_border,
                                    pal,
                                )
                                .font_medium()
                                .on_click(
                                    cx.listener(|this, _, w, cx| this.open_paste_dialog(w, cx)),
                                )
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
                                            .on_click(
                                                cx.listener(|this, _, w, cx| {
                                                    this.clear_paths(w, cx)
                                                }),
                                            )
                                    })
                                    .child("Clear"),
                            ),
                    )
                    .child(
                        card(pal)
                            .id("file-list-card")
                            .drag_over::<ExternalPaths>(move |s, _, _, _| {
                                s.border_color(drag_border).bg(drag_bg)
                            })
                            .when(!entries.is_empty(), |c| {
                                c.child(
                                    div()
                                        .max_h(px(230.0))
                                        .overflow_y_scrollbar()
                                        .id("nsp-list-scroll")
                                        .child(rows_col),
                                )
                            })
                            .child(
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
                                    .drag_over::<ExternalPaths>(move |s, _, _, _| {
                                        s.border_color(drag_border)
                                            .bg(drag_bg)
                                            .text_color(drag_accent)
                                    })
                                    .on_click(
                                        cx.listener(|this, _, w, cx| this.add_nsp_files(w, cx)),
                                    )
                                    .child(icon_svg(ICON_DOWNLOAD, 15.0, pal.text_muted))
                                    .child(if entries.is_empty() {
                                        "Drop package files here, or click to add files"
                                    } else {
                                        "Drop more package files here"
                                    }),
                            ),
                    )
                    .child(txt(12.0, pal.text_muted, files_summary)),
            )
            .child(
                v_flex()
                    .gap(px(8.0))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(step_badge("2", pal))
                            .child(txt_semi(15.0, pal.text, "Output folder")),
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
                                btn_secondary(
                                    "browse-output-btn",
                                    36.0,
                                    16.0,
                                    8.0,
                                    13.0,
                                    pal.input_border,
                                    pal,
                                )
                                .font_medium()
                                .on_click(cx.listener(move |this, _, w, cx| {
                                    this.browse_path(
                                        output_entity.clone(),
                                        true,
                                        false,
                                        "Choose an empty output folder",
                                        w,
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
                                folder_col,
                            ))
                            .child(txt(12.0, folder_col, folder_msg)),
                    ),
            )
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
                        txt(
                            12.0,
                            if tools_ready {
                                pal.text_muted
                            } else {
                                pal.warn
                            },
                            tools_summary,
                        )
                        .flex_1()
                        .min_w_0()
                        .truncate(),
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
                            .on_click(cx.listener(|this, _, w, cx| this.open_tools_dialog(w, cx)))
                            .child("Keys…"),
                    ),
            )
            .child(self.render_log_section(pal, cx))
    }
}
