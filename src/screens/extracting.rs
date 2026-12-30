use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::UnpackerApp;
use crate::components::{build_path_tooltip, page_body, txt, txt_mono, txt_semi};
use crate::ui::{ICON_FOLDER, UiPalette, icon_svg};

impl UnpackerApp {
    pub(crate) fn render_extracting_body(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
        let bar_fraction = if self.indeterminate {
            0.22
        } else {
            (self.progress_value / 100.0).clamp(0.02, 1.0)
        };
        let output_display = self
            .last_output_dir
            .as_ref()
            .map_or(String::new(), |path| path.display().to_string());
        let (output_tip, tip_pal) = (output_display.clone(), *pal);

        page_body()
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
                                txt_semi(16.0, pal.text, self.stage_title.clone())
                                    .flex_1()
                                    .min_w_0()
                                    .truncate(),
                            )
                            .child(txt_semi(22.0, pal.text, self.percent_text.clone())),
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
                                    .w(relative(bar_fraction))
                                    .rounded(px(4.0))
                                    .bg(pal.progress),
                            ),
                    )
                    .child(self.render_stage_bars(pal, None, false)),
            )
            .when(!self.last_run_entries.is_empty(), |el| {
                el.child(self.render_run_file_card(pal, false))
            })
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
                        build_path_tooltip("Output folder", output_tip.clone(), tip_pal, window, cx)
                    })
                    .child(icon_svg(ICON_FOLDER, 14.0, pal.text_muted))
                    .child(
                        txt_mono(12.0, pal.text_secondary, output_display)
                            .flex_1()
                            .min_w_0()
                            .truncate(),
                    )
                    .child(
                        txt(12.0, pal.text_muted, "Working files kept if cancelled")
                            .flex_shrink_0(),
                    ),
            )
            .child(self.render_log_section(pal, cx))
    }
}
