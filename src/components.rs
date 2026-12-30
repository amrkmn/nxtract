use gpui_kit::component::{
    StyledExt as _, h_flex, input::Textarea, scroll::ScrollableElement as _, tooltip::Tooltip,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::ui::{
    ICON_CHECK_CIRCLE, ICON_CIRCLE, ICON_LOADER, ICON_MINUS_CIRCLE, ICON_X_CIRCLE, NspKind,
    UiPalette, format_display_dir, icon_svg, wrappable_path,
};
use crate::{MONO_FONT_FAMILY, UnpackerApp};

pub(crate) fn build_file_tooltip(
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

pub(crate) fn build_path_tooltip(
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

impl UnpackerApp {
    pub(crate) fn render_kind_badge(&self, kind: NspKind, pal: &UiPalette) -> Div {
        let (bg, fg) = match kind {
            NspKind::Base => (pal.base_bg, pal.base_fg),
            NspKind::Update => (pal.update_bg, pal.update_fg),
            NspKind::Dlc => (pal.dlc_bg, pal.dlc_fg),
            NspKind::Nup | NspKind::Nx => (pal.base_bg, pal.base_fg),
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

    pub(crate) fn render_stage_bars(
        &self,
        pal: &UiPalette,
        failed_at: Option<usize>,
        all_done: bool,
    ) -> Div {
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

    pub(crate) fn render_log_section(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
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
                        Textarea::new(&self.log_input)
                            .readonly(true)
                            .appearance(false)
                            .bordered(false)
                            .h(px(190.0))
                            .w_full()
                            .px(px(12.0))
                            .py(px(8.0))
                            .font_family(MONO_FONT_FAMILY)
                            .text_size(px(12.0))
                            .line_height(px(18.0))
                            .text_color(pal.text_muted),
                    ),
            )
    }

    pub(crate) fn render_run_file_card(&self, pal: &UiPalette, failed: bool) -> Div {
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
                    let is_archive = matches!(entry.kind, NspKind::Nx | NspKind::Nup);
                    let is_active = if is_archive {
                        self.active_unpack_index.is_none_or(|active| active == idx)
                    } else {
                        (entry.kind == NspKind::Base && self.current_stage == 1)
                            || (entry.kind == NspKind::Update && self.current_stage == 2)
                            || (entry.kind == NspKind::Dlc && self.current_stage == 3)
                            || self.current_stage == 0
                    };
                    if is_active {
                        (
                            ICON_X_CIRCLE,
                            pal.error,
                            "Failed",
                            pal.error,
                            Some(pal.error_card_bg),
                        )
                    } else if (is_archive
                        && self.active_unpack_index.is_some_and(|active| idx < active))
                        || (entry.kind == NspKind::Base && self.current_stage > 1)
                    {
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
                            Some(active) if idx < active => (
                                ICON_CHECK_CIRCLE,
                                pal.success,
                                "Unpacked",
                                pal.success,
                                None,
                            ),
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
                        } else if matches!(entry.kind, NspKind::Nx | NspKind::Nup)
                            && let Some(active) = self.active_unpack_index
                            && idx != active
                        {
                            if idx < active {
                                (ICON_CHECK_CIRCLE, pal.success, "Done", pal.success, None)
                            } else {
                                (ICON_CIRCLE, pal.text_muted, "Waiting", pal.text_muted, None)
                            }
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
                            if self.stage_title == "Complete" || !self.running {
                                (ICON_CHECK_CIRCLE, pal.success, "Done", pal.success, None)
                            } else {
                                (
                                    ICON_LOADER,
                                    pal.progress,
                                    "Extracting…",
                                    pal.text,
                                    Some(pal.row_active_bg),
                                )
                            }
                        } else if matches!(entry.kind, NspKind::Nx | NspKind::Nup) {
                            if self.stage_title == "Complete" || !self.running {
                                (ICON_CHECK_CIRCLE, pal.success, "Done", pal.success, None)
                            } else if let Some(active) = self.active_unpack_index
                                && idx < active
                            {
                                (ICON_CHECK_CIRCLE, pal.success, "Done", pal.success, None)
                            } else if let Some(active) = self.active_unpack_index
                                && idx > active
                            {
                                (ICON_CIRCLE, pal.text_muted, "Waiting", pal.text_muted, None)
                            } else if self.stage_title.contains("DLC") {
                                (
                                    ICON_LOADER,
                                    pal.progress,
                                    "DLC…",
                                    pal.text,
                                    Some(pal.row_active_bg),
                                )
                            } else {
                                (
                                    ICON_LOADER,
                                    pal.progress,
                                    "Finishing…",
                                    pal.text,
                                    Some(pal.row_active_bg),
                                )
                            }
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
}
