use gpui_kit::component::{
    StyledExt as _, h_flex, input::Textarea, scroll::ScrollableElement as _, tooltip::Tooltip,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use nxtract_core::extractor::{is_nsz_path, is_xcz_path};

use crate::ui::{
    ICON_CHECK, ICON_CHECK_CIRCLE, ICON_CIRCLE, ICON_LOADER, ICON_MINUS_CIRCLE, ICON_X,
    ICON_X_CIRCLE, NspKind, UiPalette, format_display_dir, icon_svg, wrappable_path,
};
use crate::{MONO_FONT_FAMILY, UnpackerApp};

pub(crate) fn page_body() -> Div {
    v_flex()
        .w_full()
        .min_h_full()
        .gap(px(18.0))
        .px(px(32.0))
        .py(px(18.0))
}

pub(crate) fn card(pal: &UiPalette) -> Div {
    v_flex()
        .w_full()
        .rounded(px(14.0))
        .bg(pal.card_bg)
        .border_1()
        .border_color(pal.border)
        .overflow_hidden()
}

pub(crate) fn txt(size: f32, color: Rgba, text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(size))
        .text_color(color)
        .child(text.into())
}

pub(crate) fn txt_med(size: f32, color: Rgba, text: impl Into<SharedString>) -> Div {
    txt(size, color, text).font_medium()
}

pub(crate) fn txt_semi(size: f32, color: Rgba, text: impl Into<SharedString>) -> Div {
    txt(size, color, text).font_semibold()
}

pub(crate) fn txt_mono(size: f32, color: Rgba, text: impl Into<SharedString>) -> Div {
    txt(size, color, text).font_family(MONO_FONT_FAMILY)
}

pub(crate) fn icon_circle(
    size: f32,
    bg: Rgba,
    icon: &'static str,
    icon_size: f32,
    color: Rgba,
) -> Div {
    div()
        .size(px(size))
        .rounded_full()
        .bg(bg)
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .child(icon_svg(icon, icon_size, color))
}

pub(crate) fn icon_box(
    size: f32,
    radius: f32,
    bg: Rgba,
    icon: &'static str,
    icon_size: f32,
    color: Rgba,
) -> Div {
    div()
        .size(px(size))
        .rounded(px(radius))
        .bg(bg)
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .child(icon_svg(icon, icon_size, color))
}

pub(crate) fn btn_secondary(
    id: impl Into<ElementId>,
    height: f32,
    px_pad: f32,
    radius: f32,
    font_size: f32,
    border: Rgba,
    pal: &UiPalette,
) -> Stateful<Div> {
    h_flex()
        .id(id)
        .h(px(height))
        .px(px(px_pad))
        .gap(px(6.0))
        .items_center()
        .rounded(px(radius))
        .bg(pal.btn_bg)
        .border_1()
        .border_color(border)
        .text_size(px(font_size))
        .text_color(pal.text)
        .flex_shrink_0()
        .cursor_pointer()
        .hover({
            let hover_bg = pal.btn_hover;
            move |style| style.bg(hover_bg)
        })
}

pub(crate) fn btn_primary(
    id: impl Into<ElementId>,
    height: f32,
    px_pad: f32,
    radius: f32,
    font_size: f32,
    pal: &UiPalette,
) -> Stateful<Div> {
    h_flex()
        .id(id)
        .h(px(height))
        .px(px(px_pad))
        .gap(px(8.0))
        .items_center()
        .rounded(px(radius))
        .bg(pal.accent)
        .text_size(px(font_size))
        .font_semibold()
        .text_color(pal.accent_fg)
        .flex_shrink_0()
        .cursor_pointer()
        .hover({
            let hover_bg = pal.accent_hover;
            move |style| style.bg(hover_bg)
        })
}

pub(crate) fn btn_ghost(
    id: impl Into<ElementId>,
    height: f32,
    px_pad: f32,
    radius: f32,
    font_size: f32,
    pal: &UiPalette,
) -> Stateful<Div> {
    let (hover_bg, hover_fg) = (pal.btn_bg, pal.text);
    div()
        .id(id)
        .h(px(height))
        .px(px(px_pad))
        .rounded(px(radius))
        .flex()
        .items_center()
        .text_size(px(font_size))
        .font_medium()
        .text_color(pal.text_secondary)
        .flex_shrink_0()
        .cursor_pointer()
        .hover(move |style| style.bg(hover_bg).text_color(hover_fg))
}

pub(crate) fn step_badge(num: &'static str, pal: &UiPalette) -> Div {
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
        .child(num)
}

pub(crate) fn hero_card(
    is_error: bool,
    title: &'static str,
    subtitle: impl Into<SharedString>,
    pal: &UiPalette,
) -> Div {
    let (bg, border, circle_bg, icon, icon_col, sub_col) = if is_error {
        (
            pal.error_card_bg,
            pal.error_card_border,
            pal.error_circle_bg,
            ICON_X,
            pal.error,
            pal.error_sub,
        )
    } else {
        (
            pal.success_card_bg,
            pal.success_card_border,
            pal.success_circle_bg,
            ICON_CHECK,
            pal.success,
            pal.success_sub,
        )
    };
    v_flex()
        .w_full()
        .p(px(20.0))
        .gap(px(14.0))
        .rounded(px(14.0))
        .bg(bg)
        .border_1()
        .border_color(border)
        .child(
            h_flex()
                .items_center()
                .gap_4()
                .child(icon_circle(46.0, circle_bg, icon, 22.0, icon_col))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(txt_semi(20.0, pal.text, title))
                        .child(txt(13.0, sub_col, subtitle)),
                ),
        )
}

pub(crate) fn notice_bar(
    id: impl Into<ElementId>,
    icon: &'static str,
    icon_col: Rgba,
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    pal: &UiPalette,
) -> Stateful<Div> {
    h_flex()
        .id(id)
        .w_full()
        .items_center()
        .gap(px(12.0))
        .px(px(14.0))
        .py(px(10.0))
        .rounded(px(12.0))
        .bg(pal.chrome_bg)
        .border_1()
        .border_color(pal.input_border)
        .child(icon_svg(icon, 16.0, icon_col))
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .child(txt_semi(13.0, pal.text, title))
                .child(txt(12.0, pal.text_muted, detail).truncate()),
        )
}

pub(crate) fn build_file_tooltip(
    file: String,
    dir: String,
    pal: UiPalette,
    window: &mut Window,
    cx: &mut App,
) -> AnyView {
    let (wrapped_file, wrapped_dir) = (wrappable_path(&file), wrappable_path(&dir));
    Tooltip::element(move |_, _| {
        v_flex()
            .max_w(px(460.0))
            .gap(px(3.0))
            .py(px(2.0))
            .child(txt_semi(12.0, pal.text, wrapped_file.clone()).line_height(px(16.0)))
            .child(txt_mono(11.0, pal.text_muted, wrapped_dir.clone()).line_height(px(15.0)))
    })
    .build(window, cx)
}

pub(crate) fn build_path_tooltip(
    label: &'static str,
    path: String,
    pal: UiPalette,
    window: &mut Window,
    cx: &mut App,
) -> AnyView {
    let wrapped_path = wrappable_path(&path);
    Tooltip::element(move |_, _| {
        v_flex()
            .max_w(px(460.0))
            .gap(px(3.0))
            .py(px(2.0))
            .child(txt_semi(11.0, pal.text_muted, label))
            .child(txt_mono(12.0, pal.text, wrapped_path.clone()).line_height(px(16.0)))
    })
    .build(window, cx)
}

impl UnpackerApp {
    pub(crate) fn render_kind_badge(&self, kind: NspKind, pal: &UiPalette) -> Div {
        let (bg, fg) = match kind {
            NspKind::Base | NspKind::Nup | NspKind::Nx => (pal.base_bg, pal.base_fg),
            NspKind::Update => (pal.update_bg, pal.update_fg),
            NspKind::Dlc => (pal.dlc_bg, pal.dlc_fg),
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
        for (idx, label) in labels.iter().enumerate() {
            let (bar_color, text_color, bold) =
                if all_done || (failed_at != Some(idx) && idx < self.current_stage) {
                    (pal.success, pal.success, true)
                } else if failed_at == Some(idx) {
                    (pal.error, pal.error, true)
                } else if idx == self.current_stage && failed_at.is_none() {
                    (pal.progress, pal.text, true)
                } else {
                    (pal.dashed_border, pal.text_muted, false)
                };
            let label_el = if bold {
                txt_semi(12.0, text_color, *label)
            } else {
                txt_med(12.0, text_color, *label)
            };
            grid = grid.child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_2()
                    .child(div().w_full().h(px(3.0)).rounded(px(2.0)).bg(bar_color))
                    .child(label_el),
            );
        }
        grid
    }

    pub(crate) fn render_log_section(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
        let has_logs = !self.log_buffer.is_empty();
        v_flex()
            .flex_shrink_0()
            .gap_2()
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(txt_semi(13.0, pal.text_secondary, "Log"))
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
                                    .on_click(cx.listener(|this, _, _, cx| this.copy_log(cx)))
                            })
                            .child(if self.log_copied {
                                "Copied"
                            } else {
                                "Copy log"
                            }),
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
        let mut rows = v_flex().w_full();
        let count = self.last_run_entries.len();
        let done_status = (ICON_CHECK_CIRCLE, pal.success, "Done", pal.success, None);
        let wait_status = (ICON_CIRCLE, pal.text_muted, "Waiting", pal.text_muted, None);

        for (idx, entry) in self.last_run_entries.iter().enumerate() {
            let is_archive = matches!(entry.kind, NspKind::Nx | NspKind::Nup);
            let (icon_path, icon_color, status_text, status_color, row_bg) = if entry
                .is_skipped_update
            {
                (
                    ICON_MINUS_CIRCLE,
                    pal.text_muted,
                    "Skipped",
                    pal.text_muted,
                    None,
                )
            } else if failed {
                let is_active = if is_archive {
                    self.active_unpack_index.is_none_or(|active| active == idx)
                } else {
                    self.current_stage == 0
                        || matches!(
                            (entry.kind, self.current_stage),
                            (NspKind::Base, 1) | (NspKind::Update, 2) | (NspKind::Dlc, 3)
                        )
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
                match self.current_stage {
                    0 => {
                        if self.stage_title.starts_with("Decompressing NCZ") {
                            if is_nsz_path(&entry.path) || is_xcz_path(&entry.path) {
                                (
                                    ICON_LOADER,
                                    pal.progress,
                                    "Decompressing…",
                                    pal.text,
                                    Some(pal.row_active_bg),
                                )
                            } else {
                                wait_status
                            }
                        } else {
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
                                _ => wait_status,
                            }
                        }
                    }
                    1 | 2 => {
                        if entry.kind == NspKind::Dlc {
                            wait_status
                        } else if is_archive
                            && let Some(active) = self.active_unpack_index
                            && idx != active
                        {
                            if idx < active {
                                done_status
                            } else {
                                wait_status
                            }
                        } else {
                            let label = if self.current_stage == 1 {
                                "ExeFS…"
                            } else {
                                "RomFS…"
                            };
                            (
                                ICON_LOADER,
                                pal.progress,
                                label,
                                pal.text,
                                Some(pal.row_active_bg),
                            )
                        }
                    }
                    _ => {
                        let finished = self.stage_title == "Complete" || !self.running;
                        if entry.kind == NspKind::Dlc {
                            if finished {
                                done_status
                            } else {
                                (
                                    ICON_LOADER,
                                    pal.progress,
                                    "Extracting…",
                                    pal.text,
                                    Some(pal.row_active_bg),
                                )
                            }
                        } else if is_archive {
                            if finished
                                || self.active_unpack_index.is_some_and(|active| idx < active)
                            {
                                done_status
                            } else if self.active_unpack_index.is_some_and(|active| idx > active) {
                                wait_status
                            } else {
                                let label = if self.stage_title.contains("DLC") {
                                    "DLC…"
                                } else {
                                    "Finishing…"
                                };
                                (
                                    ICON_LOADER,
                                    pal.progress,
                                    label,
                                    pal.text,
                                    Some(pal.row_active_bg),
                                )
                            }
                        } else {
                            done_status
                        }
                    }
                }
            };

            let (tip_file, tip_dir, tip_pal) = (
                entry.file_name.clone(),
                format_display_dir(&entry.path),
                *pal,
            );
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
            if idx + 1 < count {
                row = row.border_b_1().border_color(pal.divider);
            }

            let title_color = if entry.is_skipped_update {
                pal.text_muted
            } else {
                pal.text
            };
            let version_color = if entry.is_skipped_update {
                pal.text_muted
            } else {
                pal.text_secondary
            };
            rows = rows.child(
                row.child(icon_svg(icon_path, 16.0, icon_color))
                    .child(
                        txt_med(14.0, title_color, entry.display_name.clone())
                            .flex_1()
                            .min_w_0()
                            .truncate(),
                    )
                    .child(self.render_kind_badge(entry.kind, pal))
                    .child(
                        txt(13.0, version_color, entry.version_label.clone())
                            .w(px(64.0))
                            .text_right(),
                    )
                    .child(
                        txt_med(12.0, status_color, status_text)
                            .w(px(110.0))
                            .text_right(),
                    ),
            );
        }

        card(pal).child(
            div()
                .max_h(px(184.0))
                .overflow_y_scrollbar()
                .id("run-file-list-scroll")
                .child(rows),
        )
    }
}
