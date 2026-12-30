use gpui_kit::component::{StyledExt as _, h_flex, scroll::ScrollableElement as _, v_flex};
use gpui_kit::*;

use crate::UnpackerApp;
use crate::components::{
    btn_secondary, card, hero_card, icon_box, page_body, txt, txt_med, txt_mono, txt_semi,
};
use crate::ui::{
    ICON_COPY, ICON_FOLDER, ICON_INFO, UiPalette, format_duration_secs, icon_svg,
    open_in_file_manager,
};

impl UnpackerApp {
    pub(crate) fn render_finished_body(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
        let file_count = self.last_run_entries.len().max(1);
        let summary = format!(
            "{file_count} {} extracted in {}",
            if file_count == 1 { "file" } else { "files" },
            format_duration_secs(self.elapsed_secs)
        );

        let mut rows = v_flex().w_full();
        let count = self.output_items.len();
        for (idx, item) in self.output_items.iter().enumerate() {
            let (open_path, copy_path) = (item.path.clone(), item.path.display().to_string());
            let mut row = h_flex()
                .w_full()
                .min_h(px(64.0))
                .px(px(16.0))
                .py(px(10.0))
                .gap_3()
                .items_center();
            if idx + 1 < count {
                row = row.border_b_1().border_color(pal.divider);
            }

            rows = rows.child(
                row.child(icon_box(
                    36.0,
                    10.0,
                    pal.btn_bg,
                    ICON_FOLDER,
                    18.0,
                    if item.is_dlc { pal.dlc_fg } else { pal.base_fg },
                ))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(
                            h_flex()
                                .gap_1()
                                .items_center()
                                .child(txt_med(14.0, pal.text, item.title.clone()))
                                .child(txt(13.0, pal.text_muted, format!("· {}", item.subtitle))),
                        )
                        .child(txt_mono(12.0, pal.text_muted, copy_path.clone()).truncate()),
                )
                .child(
                    btn_secondary(
                        ("open-output-row", idx),
                        34.0,
                        14.0,
                        8.0,
                        13.0,
                        pal.input_border,
                        pal,
                    )
                    .font_medium()
                    .on_click(move |_, _, _| open_in_file_manager(&open_path))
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
                        .hover(|style| style.bg(pal.btn_bg))
                        .on_click(move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(copy_path.clone()))
                        })
                        .child(icon_svg(ICON_COPY, 15.0, pal.text_muted)),
                ),
            );
        }

        page_body()
            .child(
                hero_card(false, "Extraction complete", summary, pal)
                    .child(div().w_full().h(px(8.0)).rounded(px(4.0)).bg(pal.success))
                    .child(self.render_stage_bars(pal, None, true)),
            )
            .child(
                v_flex()
                    .gap(px(10.0))
                    .child(txt_semi(15.0, pal.text, "Output"))
                    .child(
                        card(pal).child(
                            div()
                                .max_h(px(192.0))
                                .overflow_y_scrollbar()
                                .id("output-list-scroll")
                                .child(rows),
                        ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(icon_svg(ICON_INFO, 14.0, pal.text_muted))
                            .child(txt(
                                12.0,
                                pal.text_muted,
                                "Temporary working files were removed.",
                            )),
                    ),
            )
            .child(self.render_log_section(pal, cx))
    }
}
