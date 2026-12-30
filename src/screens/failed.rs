use std::sync::atomic::Ordering;

use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::UnpackerApp;
use crate::components::{hero_card, page_body};
use crate::ui::UiPalette;

impl UnpackerApp {
    pub(crate) fn render_failed_body(&self, pal: &UiPalette, cx: &mut Context<Self>) -> Div {
        let heading = if self.cancelled.load(Ordering::SeqCst) {
            "Extraction cancelled"
        } else {
            "Extraction failed"
        };
        page_body()
            .child(
                hero_card(
                    true,
                    heading,
                    "Nothing was deleted. Working files were kept.",
                    pal,
                )
                .child(self.render_stage_bars(pal, self.failed_stage, false))
                .when(!self.last_error.is_empty(), |c| {
                    c.child(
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
