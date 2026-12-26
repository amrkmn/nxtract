use std::sync::atomic::Ordering;

use gpui_kit::component::{StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::ui::{ICON_X, UiPalette, icon_svg};
use crate::UnpackerApp;

impl UnpackerApp {
    pub(crate) fn render_failed_body(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
        let was_cancelled = self.cancelled.load(Ordering::SeqCst);
        let heading = if was_cancelled {
            "Extraction cancelled"
        } else {
            "Extraction failed"
        };

        v_flex()
            .w_full()
            .min_h_full()
            .gap(px(18.0))
            .px(px(32.0))
            .py(px(18.0))
            // Error card
            .child(
                v_flex()
                    .w_full()
                    .p(px(20.0))
                    .gap(px(14.0))
                    .rounded(px(14.0))
                    .bg(pal.error_card_bg)
                    .border_1()
                    .border_color(pal.error_card_border)
                    .child(
                        h_flex()
                            .items_center()
                            .gap_4()
                            .child(
                                div()
                                    .size(px(46.0))
                                    .rounded_full()
                                    .bg(pal.error_circle_bg)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child(icon_svg(ICON_X, 22.0, pal.error)),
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
                                            .child(heading),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .text_color(pal.error_sub)
                                            .child("Nothing was deleted. Working files were kept."),
                                    ),
                            ),
                    )
                    .child(self.render_stage_bars(pal, self.failed_stage, false))
                    .when(!self.last_error.is_empty(), |card| {
                        card.child(
                            div()
                                .w_full()
                                .pt(px(12.0))
                                .border_t_1()
                                .border_color(pal.error_divider)
                                .text_size(px(13.0))
                                .text_color(pal.error_body)
                                .child(self.last_error.clone()),
                        )
                    }),
            )
            .when(!self.last_run_entries.is_empty(), |el| {
                el.child(self.render_run_file_card(pal, true))
            })
            .child(self.render_log_section(pal, cx))
    }
}
