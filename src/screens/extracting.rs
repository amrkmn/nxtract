use gpui_kit::component::{StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::components::build_path_tooltip;
use crate::ui::{ICON_FOLDER, UiPalette, icon_svg};
use crate::{MONO_FONT_FAMILY, UnpackerApp};

impl UnpackerApp {
    pub(crate) fn render_extracting_body(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
        let pct_width = if self.indeterminate {
            0.22
        } else {
            (self.progress_value / 100.0).clamp(0.02, 1.0)
        };
        let out_display = self
            .last_output_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let out_tip = out_display.clone();
        let out_tip_pal = *pal;

        v_flex()
            .w_full()
            .min_h_full()
            .gap(px(18.0))
            .px(px(32.0))
            .py(px(18.0))
            .child(div().text_size(px(13.0)).text_color(pal.text_muted).child(
                "Merge a base game, its updates and DLC into one folder. The newest update wins.",
            ))
            // Progress card
            .child(
                v_flex()
                    .w_full()
                    .p(px(20.0))
                    .gap(px(14.0))
                    .rounded(px(14.0))
                    .bg(pal.card_bg)
                    .border_1()
                    .border_color(pal.border)
                    .child(
                        h_flex()
                            .items_baseline()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(16.0))
                                    .font_semibold()
                                    .text_color(pal.text)
                                    .truncate()
                                    .child(self.stage_title.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(22.0))
                                    .font_semibold()
                                    .text_color(pal.text)
                                    .child(self.percent_text.clone()),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(8.0))
                            .rounded(px(4.0))
                            .bg(pal.track_bg)
                            .overflow_hidden()
                            .child(
                                div()
                                    .h_full()
                                    .w(relative(pct_width))
                                    .rounded(px(4.0))
                                    .bg(pal.progress),
                            ),
                    )
                    .child(self.render_stage_bars(pal, None, false)),
            )
            // Compact file status card
            .when(!self.last_run_entries.is_empty(), |el| {
                el.child(self.render_run_file_card(pal, false))
            })
            // Output path strip
            .child(
                h_flex()
                    .id("extracting-output-strip")
                    .w_full()
                    .h(px(44.0))
                    .px(px(14.0))
                    .gap(px(10.0))
                    .items_center()
                    .rounded(px(12.0))
                    .bg(pal.chrome_bg)
                    .border_1()
                    .border_color(pal.divider)
                    .tooltip(move |window, cx| {
                        build_path_tooltip(
                            "Output folder",
                            out_tip.clone(),
                            out_tip_pal,
                            window,
                            cx,
                        )
                    })
                    .child(icon_svg(ICON_FOLDER, 14.0, pal.text_muted))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(MONO_FONT_FAMILY)
                            .text_size(px(12.0))
                            .text_color(pal.text_secondary)
                            .truncate()
                            .child(out_display),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(pal.text_muted)
                            .flex_shrink_0()
                            .child("Working files kept if cancelled"),
                    ),
            )
            .child(self.render_log_section(pal, cx))
    }
}
