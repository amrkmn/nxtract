use gpui_kit::component::{
    Disableable as _, StyledExt as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    dialog::{DialogDescription, DialogFooter},
    h_flex,
    input::{Input, Textarea, TextareaState},
    label::Label,
    v_flex,
};
use gpui_kit::*;

use nxtract_core::extractor::{
    APP_NAME, APP_VERSION, detect_nstool, detect_prod_keys, parse_nsp_paths,
};

use crate::UnpackerApp;

const OWN_LICENSE: &str = include_str!("../LICENSE");
const NSTOOL_LICENSE: &str = include_str!("../licenses/NSTool-MIT.txt");
const GEIST_LICENSE: &str = include_str!("../licenses/Geist-OFL.txt");

fn clickable_button(id: impl Into<ElementId>, disabled: bool) -> Button {
    let btn = Button::new(id).disabled(disabled);
    if disabled { btn } else { btn.cursor_pointer() }
}

pub(crate) fn open_notice_dialog(
    window: &mut Window,
    cx: &mut App,
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
) {
    let title: SharedString = title.into();
    let description: SharedString = description.into();
    window.open_dialog(cx, move |dialog, _, _| {
        dialog
            .title(title.clone())
            .overlay(true)
            .overlay_closable(true)
            .close_button(false)
            .child(DialogDescription::new().child(description.clone()))
            .footer(
                DialogFooter::new().child(
                    clickable_button("notice-ok", false)
                        .label("OK")
                        .primary()
                        .on_click(|_, window, cx| {
                            window.close_dialog(cx);
                        }),
                ),
            )
    });
}

impl UnpackerApp {
    pub(crate) fn open_paste_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let paste_state = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("Paste .nsp, .nsz, .xci, .xcz, or .nup paths here, one per line (quoted paths are accepted)")
        });
        let app = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _, _| {
            let paste_for_ok = paste_state.clone();
            let app_for_ok = app.clone();
            let paste_for_btn = paste_state.clone();
            let app_for_btn = app.clone();
            dialog
                .title("Paste game file paths")
                .overlay(true)
                .overlay_closable(true)
                .close_button(false)
                .w(px(620.0))
                .child(Textarea::new(&paste_state).h(px(200.0)))
                .on_ok(move |_, window, cx| {
                    let raw = paste_for_ok.read(cx).value().to_string();
                    let parsed = parse_nsp_paths(&raw);
                    if let Some(app) = app_for_ok.upgrade() {
                        app.update(cx, |this, cx| {
                            this.push_nsp_paths(parsed, window, cx);
                        });
                    }
                    true
                })
                .footer(
                    DialogFooter::new()
                        .child(
                            clickable_button("paste-cancel", false)
                                .label("Cancel")
                                .on_click(|_, window, cx| {
                                    window.close_dialog(cx);
                                }),
                        )
                        .child(
                            clickable_button("paste-ok", false)
                                .label("Add")
                                .primary()
                                .on_click(move |_, window, cx| {
                                    let raw = paste_for_btn.read(cx).value().to_string();
                                    let parsed = parse_nsp_paths(&raw);
                                    if let Some(app) = app_for_btn.upgrade() {
                                        app.update(cx, |this, cx| {
                                            this.push_nsp_paths(parsed, window, cx);
                                        });
                                    }
                                    window.close_dialog(cx);
                                }),
                        ),
                )
        });
    }

    pub(crate) fn open_tools_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tool_input = self.tool_input.clone();
        let keys_input = self.keys_input.clone();
        let app_weak = cx.entity().downgrade();

        window.open_dialog(cx, move |dialog, _, _| {
            let tool_for_browse = tool_input.clone();
            let keys_for_browse = keys_input.clone();
            let app_for_tool = app_weak.clone();
            let app_for_keys = app_weak.clone();
            let app_for_auto = app_weak.clone();
            let app_for_done = app_weak.clone();
            let tool_for_auto = tool_input.clone();
            let keys_for_auto = keys_input.clone();

            dialog
                .title("Tools & keys")
                .overlay(true)
                .overlay_closable(true)
                .close_button(false)
                .w(px(620.0))
                .child(
                    v_flex()
                        .gap_3()
                        .child(
                            v_flex()
                                .gap_1()
                                .child(Label::new("NSTool executable").text_sm().font_medium())
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(div().flex_1().child(Input::new(&tool_input)))
                                        .child(
                                            clickable_button("dlg-browse-tool", false)
                                                .label("Browse…")
                                                .on_click(move |_, window, cx| {
                                                    if let Some(app) = app_for_tool.upgrade() {
                                                        app.update(cx, |this, cx| {
                                                            this.browse_path(
                                                                tool_for_browse.clone(),
                                                                false,
                                                                true,
                                                                "Select NSTool executable",
                                                                window,
                                                                cx,
                                                            );
                                                        });
                                                    }
                                                }),
                                        ),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(Label::new("prod.keys").text_sm().font_medium())
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(div().flex_1().child(Input::new(&keys_input)))
                                        .child(
                                            clickable_button("dlg-browse-keys", false)
                                                .label("Browse…")
                                                .on_click(move |_, window, cx| {
                                                    if let Some(app) = app_for_keys.upgrade() {
                                                        app.update(cx, |this, cx| {
                                                            this.browse_path(
                                                                keys_for_browse.clone(),
                                                                false,
                                                                true,
                                                                "Select prod.keys",
                                                                window,
                                                                cx,
                                                            );
                                                        });
                                                    }
                                                }),
                                        ),
                                ),
                        ),
                )
                .footer(
                    DialogFooter::new()
                        .child(
                            clickable_button("dlg-auto-detect", false)
                                .label("Auto-detect")
                                .on_click(move |_, window, cx| {
                                    let detected_tool = detect_nstool();
                                    let detected_keys = detect_prod_keys(detected_tool.as_deref());
                                    if let Some(t) = detected_tool {
                                        let s = t.to_string_lossy().into_owned();
                                        tool_for_auto
                                            .update(cx, |st, cx| st.set_value(s, window, cx));
                                    }
                                    if let Some(k) = detected_keys {
                                        let s = k.to_string_lossy().into_owned();
                                        keys_for_auto
                                            .update(cx, |st, cx| st.set_value(s, window, cx));
                                    }
                                    if let Some(app) = app_for_auto.upgrade() {
                                        app.update(cx, |this, cx| {
                                            this.persist_config(cx);
                                            cx.notify();
                                        });
                                    }
                                }),
                        )
                        .child(
                            clickable_button("dlg-tools-done", false)
                                .label("Done")
                                .primary()
                                .on_click(move |_, window, cx| {
                                    if let Some(app) = app_for_done.upgrade() {
                                        app.update(cx, |this, cx| {
                                            this.persist_config(cx);
                                            cx.notify();
                                        });
                                    }
                                    window.close_dialog(cx);
                                }),
                        ),
                )
        });
    }

    pub(crate) fn open_credits(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let credits_body = format!(
            "{APP_NAME} {APP_VERSION}\n\
            Cross-platform Rust/GPUI rewrite following https://github.com/adombs/nsp-unpacker\n\
            Original NSP Unpacker copyright (c) 2026 adombs (MIT License).\n\
            This is an independent project and is not affiliated with or endorsed by the original author.\n\n\
            Extraction powered by Nintendo Switch Tool (NSTool).\n\
            Original author: Jack (jakcron)\n\
            https://github.com/jakcron/nstool\n\n\
            This application provides a GUI and automation around the separate NSTool executable.\n\
            No endorsement by the NSTool author is implied.\n\n\
            --- NXtract license ---\n\n\
            {}\n\n\
            --- NSTool-MIT.txt ---\n\n\
            {}\n\n\
            --- Geist-OFL.txt ---\n\n\
            {}",
            OWN_LICENSE.trim(),
            NSTOOL_LICENSE.trim(),
            GEIST_LICENSE.trim(),
        );
        let credits_state = cx.new(|cx| TextareaState::new(window, cx).default_value(credits_body));
        window.open_dialog(cx, move |dialog, _, _| {
            dialog
                .title("Credits & licenses")
                .overlay(true)
                .overlay_closable(true)
                .close_button(false)
                .w(px(640.0))
                .child(Textarea::new(&credits_state).readonly(true).h(px(360.0)))
                .footer(
                    DialogFooter::new().child(
                        clickable_button("credits-close", false)
                            .label("Close")
                            .primary()
                            .on_click(|_, window, cx| {
                                window.close_dialog(cx);
                            }),
                    ),
                )
        });
    }
}
