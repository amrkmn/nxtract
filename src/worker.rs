use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use gpui_kit::*;

use nxtract_core::extractor::{
    Extractor, InputBatchKind, ProgressEvent, classify_inputs, expand_user_path,
};

use crate::dialogs::open_notice_dialog;
use crate::ui::{analyze_nsp_entries, format_bytes, format_duration_secs, format_title_version};
use crate::{AppScreen, UnpackerApp};

#[derive(Clone)]
pub(crate) struct OutputItem {
    pub(crate) title: String,
    pub(crate) subtitle: String,
    pub(crate) path: PathBuf,
    pub(crate) is_dlc: bool,
}

enum WorkerMessage {
    Log(String),
    Progress(ProgressEvent),
    Done(PathBuf),
    Error(String),
}

fn format_count(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        let rem = s.len() - i;
        if i > 0 && rem % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn detect_stage_from_log(line: &str) -> Option<usize> {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.starts_with("Extracting DLC ")
        || trimmed.starts_with("DLC ")
        || trimmed.contains("] DLC ")
        || trimmed.starts_with("Done.")
    {
        Some(3)
    } else if trimmed.contains(": RomFS")
        || trimmed.starts_with("RomFS:")
        || lower.starts_with("[romfs]")
        || (lower.starts_with("[program ") && lower.contains("/ romfs]"))
        || trimmed.starts_with("Extracting Update ")
        || trimmed.contains("] Update ")
        || trimmed.contains("] Standalone Update ")
    {
        Some(2)
    } else if trimmed.contains(": ExeFS")
        || trimmed.starts_with("ExeFS:")
        || lower.starts_with("[exefs]")
        || (lower.starts_with("[program ") && lower.contains("/ exefs]"))
        || trimmed.starts_with("Extracting game ")
        || trimmed.starts_with("Extracting Base ")
    {
        Some(1)
    } else if trimmed.starts_with("Extracting NSP ")
        || trimmed.starts_with("Extracting Switch ")
        || trimmed.starts_with("Scanning Switch ")
        || trimmed.starts_with("Decompressing NCZ")
        || trimmed.starts_with("Decompressing ")
        || trimmed.starts_with("Reading title metadata")
        || trimmed.starts_with("Opened ")
        || trimmed.starts_with("[NX]")
        || trimmed.starts_with("[NUP]")
        || trimmed.starts_with("[Switch]")
        || trimmed.starts_with("[NSP]")
        || trimmed.starts_with("[NSZ]")
        || trimmed.starts_with("[XCI]")
        || trimmed.starts_with("[XCZ]")
        || trimmed.contains("] Indexing ")
        || trimmed.contains("] Unpacking ")
        || trimmed.contains("] Extracting ")
        || trimmed.contains("] Skipping already unpacked ")
    {
        Some(0)
    } else {
        None
    }
}

fn detect_stage_from_progress(stage: &str, current: &str) -> Option<usize> {
    let trimmed = stage.trim();
    let current_lower = current.trim().to_ascii_lowercase();
    if trimmed.starts_with("Finishing ")
        || trimmed == "Complete"
        || trimmed.starts_with("NUP - DLC")
        || trimmed.starts_with("Extracting DLC")
    {
        Some(3)
    } else if trimmed == "RomFS"
        || trimmed.ends_with(": RomFS")
        || trimmed.starts_with("Extracting RomFS")
        || trimmed.starts_with("Extracting update")
        || current_lower.starts_with("romfs/")
    {
        Some(2)
    } else if trimmed == "ExeFS"
        || trimmed.ends_with(": ExeFS")
        || trimmed.starts_with("Extracting ExeFS")
        || current_lower.starts_with("exefs/")
    {
        Some(1)
    } else if trimmed.starts_with("NSP ")
        || trimmed.starts_with("NSZ ")
        || trimmed.starts_with("XCI ")
        || trimmed.starts_with("XCZ ")
        || trimmed.starts_with("PKG ")
        || trimmed.starts_with("Counting files: NSP ")
        || trimmed.starts_with("Counting files: NSZ ")
        || trimmed.starts_with("Counting files: XCI ")
        || trimmed.starts_with("Counting files: XCZ ")
        || trimmed.starts_with("Counting files: PKG ")
        || trimmed.starts_with("Decompressing NCZ")
        || trimmed.starts_with("Reading metadata")
        || trimmed.starts_with("Reading NUP TOC")
        || trimmed.starts_with("Reading NX archive")
    {
        Some(0)
    } else {
        None
    }
}

fn parse_unpack_index(text: &str) -> Option<usize> {
    // Matches "[3/4] Unpacking ..." or "NSP/NSZ/XCI/XCZ 3/4 - ..."
    if let Some(rest) = text.trim().strip_prefix('[') {
        let slash = rest.find('/')?;
        let n: usize = rest[..slash].parse().ok()?;
        return n.checked_sub(1);
    }
    let trimmed = text.trim();
    let stripped = trimmed.strip_prefix("Counting files: ").unwrap_or(trimmed);
    let after_prefix = stripped
        .strip_prefix("NSP ")
        .or_else(|| stripped.strip_prefix("NSZ "))
        .or_else(|| stripped.strip_prefix("XCI "))
        .or_else(|| stripped.strip_prefix("XCZ "))
        .or_else(|| stripped.strip_prefix("PKG "))?;
    let slash = after_prefix.find('/')?;
    let n: usize = after_prefix[..slash].parse().ok()?;
    n.checked_sub(1)
}

fn discover_output_items(out_dir: &Path) -> Vec<OutputItem> {
    let mut items = Vec::new();
    let manifest_path = out_dir.join("extraction.json");
    if let Ok(raw) = fs::read_to_string(&manifest_path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(arr) = val.as_array()
    {
        for entry in arr {
            let kind = entry.get("kind").and_then(|v| v.as_str()).unwrap_or("game");
            let tid = entry
                .get("title_id")
                .and_then(|v| v.as_str())
                .unwrap_or("Title");
            let ver = entry.get("version").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let folder = entry.get("folder").and_then(|v| v.as_str());
            if let Some(folder_str) = folder {
                let is_dlc = kind == "dlc";
                let subtitle = if is_dlc {
                    "DLC · kept separate".to_string()
                } else if ver > 0 {
                    format!("Base + update {}", format_title_version(ver))
                } else {
                    "Base game".to_string()
                };
                items.push(OutputItem {
                    title: format!("Title {tid}"),
                    subtitle,
                    path: PathBuf::from(folder_str),
                    is_dlc,
                });
            }
        }
    }
    if items.is_empty() {
        // Check for standard NUP multi-package folders (base, updates, dlc, programs)
        let base_dir = out_dir.join("base");
        if base_dir.is_dir() {
            items.push(OutputItem {
                title: "Base game".to_string(),
                subtitle: "Extracted from NUP".to_string(),
                path: base_dir,
                is_dlc: false,
            });
        }
        let updates_dir = out_dir.join("updates");
        if updates_dir.is_dir() {
            items.push(OutputItem {
                title: "Updates".to_string(),
                subtitle: "Extracted from NUP".to_string(),
                path: updates_dir,
                is_dlc: false,
            });
        }
        let dlc_dir = out_dir.join("dlc");
        if dlc_dir.is_dir() {
            items.push(OutputItem {
                title: "DLC".to_string(),
                subtitle: "DLC · kept separate".to_string(),
                path: dlc_dir,
                is_dlc: true,
            });
        }
        let programs_dir = out_dir.join("programs");
        if programs_dir.is_dir() {
            items.push(OutputItem {
                title: "Additional programs".to_string(),
                subtitle: "Multi-program NUP".to_string(),
                path: programs_dir,
                is_dlc: false,
            });
        }
    }
    if items.is_empty() {
        items.push(OutputItem {
            title: out_dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Output folder".to_string()),
            subtitle: "Extracted game files".to_string(),
            path: out_dir.to_path_buf(),
            is_dlc: false,
        });
    }
    items
}

impl UnpackerApp {
    pub(crate) fn clear_log(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.log_buffer.clear();
        self.log_input.update(cx, |state, cx| {
            state.set_value("", window, cx);
        });
    }

    fn sync_log_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.log_buffer.clone();
        self.log_input.update(cx, |state, cx| {
            let prev_selections = state.selections();
            let has_selection = !state.selected_range().is_empty();
            let prev_scroll_y = state.scroll_y_f64();
            let content_h = state.content_height_f64();
            let at_bottom = content_h <= 190.0 || (-prev_scroll_y + 190.0 + 24.0) >= content_h;

            state.set_value(text, window, cx);

            if has_selection {
                state.set_selections(prev_selections, cx);
                state.set_scroll_y_f64(prev_scroll_y, cx);
            } else if at_bottom {
                state.set_scroll_y_f64(-1.0e9, cx);
            } else {
                state.set_scroll_y_f64(prev_scroll_y, cx);
            }
        });
    }

    fn push_log_line(&mut self, line: &str) {
        if let Some(idx) = parse_unpack_index(line) {
            self.active_unpack_index = Some(idx);
        }
        if let Some(stage) = detect_stage_from_log(line)
            && stage >= self.current_stage
        {
            self.current_stage = stage;
        }
        if !self.log_buffer.is_empty() {
            self.log_buffer.push('\n');
        }
        self.log_buffer.push_str(line);
    }

    pub(crate) fn copy_log(&mut self, cx: &mut Context<Self>) {
        if !self.log_buffer.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(self.log_buffer.clone()));
            self.log_copied = true;
            cx.notify();
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(Duration::from_secs(2)).await;
                let _ = this.update(cx, |app, cx| {
                    app.log_copied = false;
                    cx.notify();
                });
            })
            .detach();
        }
    }

    fn apply_progress(&mut self, event: ProgressEvent) {
        if let Some(idx) = parse_unpack_index(&event.stage) {
            self.active_unpack_index = Some(idx);
        }
        if let Some(stage) = detect_stage_from_progress(&event.stage, &event.current)
            && stage >= self.current_stage
        {
            self.current_stage = stage;
        }

        if let Some((done, total)) = event.byte_progress {
            if total == 0 {
                self.indeterminate = true;
                self.progress_value = 0.0;
                self.percent_text = "…".to_string();
                self.stage_title = event.stage;
                self.stage_detail = event.current;
                return;
            }
            self.indeterminate = false;
            let pct = event.percentage().unwrap_or(0.0);
            self.progress_value = pct as f32;
            self.percent_text = format!("{pct:.0}%");
            self.stage_title = event.stage;
            let bytes_text = format!("{} of {}", format_bytes(done), format_bytes(total));
            if event.current.is_empty() {
                self.stage_detail = bytes_text;
            } else {
                self.stage_detail = format!("{bytes_text} · {}", event.current);
            }
            return;
        }

        let Some(total) = event.total else {
            self.indeterminate = true;
            self.progress_value = 0.0;
            self.percent_text = "…".to_string();
            self.stage_title = event.stage;
            self.stage_detail.clear();
            return;
        };

        self.indeterminate = false;
        let pct = event.percentage().unwrap_or(0.0);
        self.progress_value = pct as f32;
        self.percent_text = format!("{pct:.0}%");
        self.stage_title = event.stage;
        if event.current.is_empty() {
            self.stage_detail = format!(
                "{} of {} files",
                format_count(event.completed),
                format_count(total)
            );
        } else {
            let mib = (event.current_bytes as f64) / (1024.0 * 1024.0);
            self.stage_detail = format!(
                "{} of {} files · {} ({mib:.1} MiB)",
                format_count(event.completed),
                format_count(total),
                event.current
            );
        }
    }

    pub(crate) fn start_extraction(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let keys_raw = self.keys_input.read(cx).value().to_string();
        let output_raw = self.output_input.read(cx).value().to_string();

        let batch_kind = classify_inputs(&self.nsp_paths);
        match batch_kind {
            InputBatchKind::Empty => {
                open_notice_dialog(
                    window,
                    cx,
                    "No game files",
                    "Add at least one supported package file before extracting.",
                );
                return;
            }
            InputBatchKind::Mixed => {
                open_notice_dialog(
                    window,
                    cx,
                    "Mixed file types",
                    "Cannot mix Switch packages, NUP archives, and NX archives in the same extraction run. Extract them separately.",
                );
                return;
            }
            InputBatchKind::Unsupported => {
                open_notice_dialog(
                    window,
                    cx,
                    "Unsupported files",
                    "All inputs must be supported Switch package files.",
                );
                return;
            }
            InputBatchKind::SwitchPackages | InputBatchKind::NupOnly | InputBatchKind::NxOnly => {}
        }

        let requires_nsp_tools = batch_kind == InputBatchKind::SwitchPackages;
        let mut missing = Vec::new();
        if requires_nsp_tools && keys_raw.trim().is_empty() {
            missing.push("prod.keys");
        }
        if output_raw.trim().is_empty() {
            missing.push("an output folder");
        }
        if !missing.is_empty() {
            let (title, detail) = match missing.as_slice() {
                [only] => (
                    if *only == "an output folder" {
                        "Missing output folder"
                    } else {
                        "Missing path"
                    },
                    format!("Choose {only} before extracting."),
                ),
                [a, b] => (
                    "Missing paths",
                    format!("Choose {a} and {b} before extracting."),
                ),
                _ => (
                    "Missing paths",
                    "Choose prod.keys and an output folder before extracting.".to_string(),
                ),
            };
            open_notice_dialog(window, cx, title, detail);
            return;
        }

        let keys = expand_user_path(&keys_raw);
        let output = expand_user_path(&output_raw);
        let inputs = self.nsp_paths.clone();
        self.pending_session = if requires_nsp_tools {
            Some((
                output_raw.trim().to_string(),
                inputs
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect(),
            ))
        } else {
            None
        };
        self.persist_config(cx);

        self.last_run_entries = analyze_nsp_entries(&inputs, &self.nup_cache);
        self.screen = AppScreen::Extracting;
        self.invalidate_resume_cache();
        self.running = true;
        self.cancelled.store(false, Ordering::SeqCst);
        self.indeterminate = true;
        self.progress_value = 0.0;
        self.percent_text = "…".to_string();
        self.stage_title = "Preparing extraction…".to_string();
        self.stage_detail.clear();
        self.current_stage = 0;
        self.active_unpack_index = Some(0);
        self.failed_stage = None;
        self.run_started = Some(Instant::now());
        self.elapsed_secs = 0;
        self.last_output_dir = Some(output.clone());
        self.output_items.clear();
        self.last_error.clear();
        self.show_resume_banner = false;
        self.clear_log(window, cx);
        cx.notify();

        let (tx, rx) = mpsc::channel::<WorkerMessage>();
        let cancelled = self.cancelled.clone();

        thread::spawn(move || {
            let log_tx = tx.clone();
            let prog_tx = tx.clone();
            let mut extractor = Extractor::new(
                keys,
                output.clone(),
                cancelled,
                move |line| {
                    let _ = log_tx.send(WorkerMessage::Log(line));
                },
                move |event| {
                    let _ = prog_tx.send(WorkerMessage::Progress(event));
                },
            );
            match extractor.extract(&inputs) {
                Ok(()) => {
                    let _ = tx.send(WorkerMessage::Done(output));
                }
                Err(detail) => {
                    let _ = tx.send(WorkerMessage::Error(detail));
                }
            }
        });

        let window_handle = window.window_handle();
        let cancelled_for_ui = self.cancelled.clone();
        cx.spawn(async move |this, cx| {
            let mut finished = false;
            let mut received_terminal = false;
            while !finished {
                let mut batch = Vec::new();
                loop {
                    match rx.try_recv() {
                        Ok(msg) => batch.push(msg),
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            finished = true;
                            break;
                        }
                    }
                }

                if !batch.is_empty() {
                    let update_res = window_handle.update(cx, |_, window, cx| {
                        let _ = this.update(cx, |app, cx| {
                            let mut log_dirty = false;
                            for msg in batch {
                                match msg {
                                    WorkerMessage::Log(line) => {
                                        app.push_log_line(&line);
                                        log_dirty = true;
                                    }
                                    WorkerMessage::Progress(event) => app.apply_progress(event),
                                    WorkerMessage::Done(out_dir) => {
                                        app.running = false;
                                        app.indeterminate = false;
                                        app.progress_value = 100.0;
                                        app.percent_text = "100%".to_string();
                                        app.current_stage = 3;
                                        app.elapsed_secs = app
                                            .run_started
                                            .map(|t| t.elapsed().as_secs())
                                            .unwrap_or(0);
                                        app.output_items = discover_output_items(&out_dir);
                                        app.last_output_dir = Some(out_dir);
                                        app.pending_session = None;
                                        app.persist_config(cx);
                                        app.screen = AppScreen::Finished;
                                        app.invalidate_resume_cache();
                                        finished = true;
                                        received_terminal = true;
                                        let done_msg = format!(
                                            "Done in {}",
                                            format_duration_secs(app.elapsed_secs)
                                        );
                                        app.push_log_line(&done_msg);
                                        log_dirty = true;
                                    }
                                    WorkerMessage::Error(detail) => {
                                        app.running = false;
                                        app.indeterminate = false;
                                        app.elapsed_secs = app
                                            .run_started
                                            .map(|t| t.elapsed().as_secs())
                                            .unwrap_or(0);
                                        app.failed_stage = Some(app.current_stage);
                                        app.last_error = detail.clone();
                                        app.screen = AppScreen::Failed;
                                        app.invalidate_resume_cache();
                                        finished = true;
                                        received_terminal = true;
                                        app.push_log_line(&detail);
                                        log_dirty = true;
                                    }
                                }
                            }
                            if log_dirty {
                                app.sync_log_input(window, cx);
                            }
                            cx.notify();
                        });
                    });
                    if update_res.is_err() {
                        cancelled_for_ui.store(true, Ordering::SeqCst);
                        break;
                    }
                }

                if finished && !received_terminal {
                    let _ = window_handle.update(cx, |_, window, cx| {
                        let _ = this.update(cx, |app, cx| {
                            if app.running {
                                let detail = "Extraction worker stopped unexpectedly.".to_string();
                                app.running = false;
                                app.indeterminate = false;
                                app.elapsed_secs =
                                    app.run_started.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                                app.failed_stage = Some(app.current_stage);
                                app.last_error = detail.clone();
                                app.screen = AppScreen::Failed;
                                app.invalidate_resume_cache();
                                app.push_log_line(&detail);
                                app.sync_log_input(window, cx);
                                cx.notify();
                            }
                        });
                    });
                    break;
                }

                if !finished {
                    cx.background_executor()
                        .timer(Duration::from_millis(50))
                        .await;
                }
            }
        })
        .detach();
    }

    pub(crate) fn cancel_extraction(&mut self, cx: &mut Context<Self>) {
        if self.running {
            self.cancelled.store(true, Ordering::SeqCst);
            self.stage_title = "Cancelling…".to_string();
            cx.notify();
        }
    }
}
