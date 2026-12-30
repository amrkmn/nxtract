use gpui_kit::component::{
    Disableable as _, StyledExt as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    dialog::{Dialog, DialogDescription, DialogFooter},
    h_flex,
    input::{Input, Textarea, TextareaState},
    label::Label,
    v_flex,
};
use gpui_kit::*;

use nxtract_core::extractor::{APP_NAME, APP_VERSION, detect_prod_keys, parse_nsp_paths};

use crate::UnpackerApp;

const OWN_LICENSE: &str = include_str!("../LICENSE");
const NSTOOL_LICENSE: &str = include_str!("../licenses/NSTool-MIT.txt");
const NXFORMAT_LICENSE: &str = include_str!("../licenses/NXFormat-MIT.txt");
const GEIST_LICENSE: &str = include_str!("../licenses/Geist-OFL.txt");

fn btn(id: &'static str, label: &'static str) -> Button {
    Button::new(id)
        .disabled(false)
        .cursor_pointer()
        .label(label)
}

fn base_dialog(dialog: Dialog, title: impl Into<SharedString>) -> Dialog {
    dialog
        .title(title.into())
        .overlay(true)
        .overlay_closable(true)
        .close_button(false)
}

pub(crate) fn open_notice_dialog(
    window: &mut Window,
    cx: &mut App,
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
) {
    let (title, description): (SharedString, SharedString) = (title.into(), description.into());
    window.open_dialog(cx, move |d, _, _| {
        base_dialog(d, title.clone())
            .child(DialogDescription::new().child(description.clone()))
            .footer(
                DialogFooter::new().child(
                    btn("notice-ok", "OK")
                        .primary()
                        .on_click(|_, w, cx| w.close_dialog(cx)),
                ),
            )
    });
}

impl UnpackerApp {
    pub(crate) fn open_paste_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let state = cx.new(|cx| {
            TextareaState::new(window, cx).placeholder("One path per line (quoted paths accepted)")
        });
        let app = cx.entity().downgrade();
        let submit = move |textarea: &Entity<TextareaState>,
                           app: &WeakEntity<Self>,
                           window: &mut Window,
                           cx: &mut App| {
            let parsed = parse_nsp_paths(&textarea.read(cx).value());
            if let Some(entity) = app.upgrade() {
                entity.update(cx, |this, cx| this.push_nsp_paths(parsed, window, cx));
            }
        };
        window.open_dialog(cx, move |dialog, _, _| {
            let (ok_state, ok_app) = (state.clone(), app.clone());
            let (btn_state, btn_app) = (state.clone(), app.clone());
            base_dialog(dialog, "Paste game file paths")
                .w(px(620.0))
                .child(Textarea::new(&state).h(px(200.0)))
                .on_ok(move |_, window, cx| {
                    submit(&ok_state, &ok_app, window, cx);
                    true
                })
                .footer(
                    DialogFooter::new()
                        .child(
                            btn("paste-cancel", "Cancel")
                                .on_click(|_, window, cx| window.close_dialog(cx)),
                        )
                        .child(btn("paste-ok", "Add files").primary().on_click(
                            move |_, window, cx| {
                                submit(&btn_state, &btn_app, window, cx);
                                window.close_dialog(cx);
                            },
                        )),
                )
        });
    }

    pub(crate) fn open_tools_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let keys = self.keys_input.clone();
        let app = cx.entity().downgrade();
        let save = |app: &WeakEntity<Self>, cx: &mut App| {
            if let Some(entity) = app.upgrade() {
                entity.update(cx, |this, cx| {
                    this.persist_config(cx);
                    cx.notify();
                });
            }
        };

        window.open_dialog(cx, move |dialog, _, _| {
            let (keys_browse, keys_detect) = (keys.clone(), keys.clone());
            let (app_browse, app_detect, app_done) = (app.clone(), app.clone(), app.clone());
            base_dialog(dialog, "Keys")
                .w(px(620.0))
                .child(
                    v_flex().gap_3().child(
                        v_flex()
                            .gap_1()
                            .child(Label::new("prod.keys").text_sm().font_medium())
                            .child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .child(div().flex_1().child(Input::new(&keys)))
                                    .child(btn("dlg-browse-keys", "Browse…").on_click(
                                        move |_, window, cx| {
                                            if let Some(entity) = app_browse.upgrade() {
                                                entity.update(cx, |this, cx| {
                                                    this.browse_path(
                                                        keys_browse.clone(),
                                                        false,
                                                        true,
                                                        "Select prod.keys",
                                                        window,
                                                        cx,
                                                    )
                                                });
                                            }
                                        },
                                    )),
                            ),
                    ),
                )
                .footer(
                    DialogFooter::new()
                        .child(btn("dlg-auto-detect", "Auto-detect").on_click(
                            move |_, window, cx| {
                                if let Some(detected) = detect_prod_keys() {
                                    keys_detect.update(cx, |input, cx| {
                                        input.set_value(
                                            detected.to_string_lossy().into_owned(),
                                            window,
                                            cx,
                                        )
                                    });
                                }
                                save(&app_detect, cx);
                            },
                        ))
                        .child(btn("dlg-tools-done", "Done").primary().on_click(
                            move |_, window, cx| {
                                save(&app_done, cx);
                                window.close_dialog(cx);
                            },
                        )),
                )
        });
    }

    pub(crate) fn open_credits(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let body = format!(
            "{APP_NAME} {APP_VERSION}\n\
            Nintendo Switch package extractor.\n\
            Cross-platform Rust/GPUI rewrite following https://github.com/adombs/nsp-unpacker\n\
            Original NSP Unpacker copyright (c) 2026 adombs (MIT License).\n\
            This is an independent project and is not affiliated with or endorsed by the original author.\n\n\
            Format design inspired by Switchbrew specifications, NSTool (MIT License), and NXFormat (MIT License).\n\n\
            --- NXtract license ---\n\n{}\n\n\
            --- NSTool-MIT.txt ---\n\n{}\n\n\
            --- NXFormat-MIT.txt ---\n\n{}\n\n\
            --- Geist-OFL.txt ---\n\n{}",
            OWN_LICENSE.trim(),
            NSTOOL_LICENSE.trim(),
            NXFORMAT_LICENSE.trim(),
            GEIST_LICENSE.trim(),
        );
        let state = cx.new(|cx| TextareaState::new(window, cx).default_value(body));
        window.open_dialog(cx, move |d, _, _| {
            base_dialog(d, "Credits & licenses")
                .w(px(640.0))
                .child(Textarea::new(&state).readonly(true).h(px(360.0)))
                .footer(
                    DialogFooter::new().child(
                        btn("credits-close", "Close")
                            .primary()
                            .on_click(|_, w, cx| w.close_dialog(cx)),
                    ),
                )
        });
    }
}
