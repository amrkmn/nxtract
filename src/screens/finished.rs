use gpui_kit::component::{StyledExt as _, h_flex, scroll::ScrollableElement as _, v_flex};
use gpui_kit::*;

use crate::ui::{
    ICON_CHECK, ICON_COPY, ICON_FOLDER, ICON_INFO, UiPalette, format_duration_secs, icon_svg,
    open_in_file_manager,
};
use crate::{MONO_FONT_FAMILY, UnpackerApp};

impl UnpackerApp {
    pub(crate) fn render_finished_body(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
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
}
