use gpui_kit::component::{StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use nxtract_core::extractor::{
    APP_VERSION, InputBatchKind, ResumeStatus, classify_inputs, expand_user_path,
};

use crate::components::{btn_ghost, btn_primary, btn_secondary, txt, txt_semi};
use crate::ui::{
    ICON_ARROW_RIGHT, ICON_FOLDER, NspEntryMeta, UiPalette, format_bytes, format_duration_secs,
    icon_svg, open_in_file_manager, wrappable_path,
};
use crate::{AppScreen, UnpackerApp};

fn footer_row(gap: Pixels) -> Div {
    h_flex()
        .w_full()
        .items_center()
        .gap(gap)
        .px(px(32.0))
        .pt(px(14.0))
        .pb(px(8.0))
}

impl UnpackerApp {
    pub(crate) fn render_footer(
        &self,
        pal: &UiPalette,
        entries: &[NspEntryMeta],
        radii: Corners<Pixels>,
        cx: &mut Context<Self>,
    ) -> Div {
        let top_row = match self.screen {
            AppScreen::Ready => {
                let count = entries.len();
                let left_title = if count == 0 {
                    "No files selected".into()
                } else {
                    let bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();
                    format!(
                        "{count} {} · {}",
                        if count == 1 { "file" } else { "files" },
                        format_bytes(bytes)
                    )
                };
                let left_sub = match classify_inputs(&self.nsp_paths) {
                    _ if count == 0 => "Add package files and an output folder to start",
                    InputBatchKind::NupOnly => "NUP archive extraction · no prod.keys required",
                    InputBatchKind::NxOnly => "NX archive extraction · no prod.keys required",
                    InputBatchKind::Mixed => {
                        "Cannot mix Switch packages, .nup, and .nx files. Extract them separately."
                    }
                    _ => "Newest update merged with base · DLC saved separately",
                };
                let can_extract = !entries.is_empty() && !self.running;
                let out_raw = self.output_input.read(cx).value().trim().to_string();
                let resumable = !out_raw.is_empty()
                    && self.cached_resume_status(&expand_user_path(&out_raw))
                        == ResumeStatus::Resumable;
                let cta_fg = if can_extract {
                    pal.accent_fg
                } else {
                    pal.text_muted
                };

                footer_row(px(16.0))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(txt_semi(14.0, pal.text, left_title))
                            .child(txt(12.0, pal.text_muted, left_sub)),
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
                            .text_color(cta_fg)
                            .text_size(px(14.0))
                            .font_semibold()
                            .when(can_extract, |btn| {
                                btn.cursor_pointer()
                                    .hover(|style| style.bg(pal.accent_hover))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.start_extraction(window, cx)
                                    }))
                            })
                            .child(if resumable { "Resume" } else { "Extract" })
                            .child(icon_svg(ICON_ARROW_RIGHT, 15.0, cta_fg)),
                    )
            }
            AppScreen::Extracting => {
                let left_sub = if self.stage_detail.is_empty() {
                    "Percentage counts finished files in the current stage".into()
                } else {
                    self.stage_detail.clone()
                };
                footer_row(px(12.0))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.0))
                            .child(txt_semi(
                                14.0,
                                pal.text,
                                format!("Stage {} of 4", (self.current_stage + 1).min(4)),
                            ))
                            .child(
                                txt(12.0, pal.text_muted, wrappable_path(&left_sub))
                                    .line_height(px(16.0)),
                            ),
                    )
                    .child(
                        btn_secondary("cancel-cta", 42.0, 20.0, 10.0, 14.0, pal.dashed_border, pal)
                            .font_semibold()
                            .on_click(cx.listener(|this, _, _, cx| this.cancel_extraction(cx)))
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
                footer_row(px(12.0))
                    .child(
                        txt_semi(
                            14.0,
                            pal.text,
                            format!("Finished in {}", format_duration_secs(self.elapsed_secs)),
                        )
                        .flex_1()
                        .min_w_0(),
                    )
                    .child(
                        btn_secondary(
                            "new-extraction-btn",
                            42.0,
                            20.0,
                            10.0,
                            14.0,
                            pal.dashed_border,
                            pal,
                        )
                        .font_semibold()
                        .on_click(cx.listener(|this, _, w, cx| this.reset_to_ready(true, w, cx)))
                        .child("New extraction"),
                    )
                    .child(
                        btn_primary("open-folder-cta", 42.0, 24.0, 10.0, 14.0, pal)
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
                    .map_or(String::new(), |p| format!("Output: {}", p.display()));
                let resumable = self
                    .last_output_dir
                    .as_ref()
                    .is_some_and(|p| self.cached_resume_status(p) == ResumeStatus::Resumable);
                footer_row(px(12.0))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(txt_semi(
                                14.0,
                                pal.text,
                                format!(
                                    "Stopped after {}",
                                    format_duration_secs(self.elapsed_secs)
                                ),
                            ))
                            .child(txt(12.0, pal.text_muted, out_sub).truncate()),
                    )
                    .child(
                        btn_ghost("back-to-files-btn", 42.0, 14.0, 10.0, 14.0, pal)
                            .on_click(
                                cx.listener(|this, _, w, cx| this.reset_to_ready(false, w, cx)),
                            )
                            .child("Back to files"),
                    )
                    .child(
                        btn_secondary(
                            "failed-change-tools-btn",
                            42.0,
                            18.0,
                            10.0,
                            14.0,
                            pal.dashed_border,
                            pal,
                        )
                        .font_semibold()
                        .on_click(cx.listener(|this, _, w, cx| this.open_tools_dialog(w, cx)))
                        .child("Keys…"),
                    )
                    .child(
                        btn_primary("retry-cta", 42.0, 26.0, 10.0, 14.0, pal)
                            .on_click(cx.listener(|this, _, w, cx| this.start_extraction(w, cx)))
                            .child(if resumable { "Resume" } else { "Retry" }),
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
                    .child(txt(
                        12.0,
                        pal.text_muted,
                        format!("v{APP_VERSION} · Switch Package Extractor"),
                    ))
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
                            .on_click(cx.listener(|this, _, w, cx| this.open_credits(w, cx)))
                            .child("Credits & licenses"),
                    ),
            )
    }
}
