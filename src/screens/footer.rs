use gpui_kit::component::{StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use nxtract_core::extractor::{
    APP_VERSION, InputBatchKind, NSTOOL_CREDIT, ResumeStatus, check_resumable, classify_inputs,
    expand_user_path,
};

use crate::ui::{
    ICON_ARROW_RIGHT, ICON_FOLDER, NspEntryMeta, UiPalette, format_bytes, format_duration_secs,
    icon_svg, open_in_file_manager, wrappable_path,
};
use crate::{AppScreen, UnpackerApp};

impl UnpackerApp {
    pub(crate) fn render_footer(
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
