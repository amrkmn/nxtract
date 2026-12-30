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

fn format_count(count: usize) -> String {
    let digits = count.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (digits.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn any_prefix(text: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| text.starts_with(prefix))
}
fn any_substr(text: &str, subs: &[&str]) -> bool {
    subs.iter().any(|sub| text.contains(sub))
}

fn detect_stage_from_log(line: &str) -> Option<usize> {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    // Metadata summary lines (`[Title N/M] ...`, `[Package N/M] ...`, `[Snapshot N/M] ...`)
    // are emitted during Stage 0 before extraction begins and must never advance past Stage 0.
    if any_prefix(
        trimmed,
        &[
            "[Title ",
            "[Package ",
            "[Snapshot ",
            "[NCZ]",
            "[NX]",
            "[NUP]",
            "[Switch]",
            "[NSP]",
            "[NSZ]",
            "[XCI]",
            "[XCZ]",
            "Extracting NSP ",
            "Extracting Switch ",
            "Scanning Switch ",
            "Decompressing ",
            "Reading title metadata",
            "Opened ",
        ],
    ) || any_substr(
        trimmed,
        &[
            "] Indexing ",
            "] Unpacking ",
            "] Extracting ",
            "] Skipping already unpacked ",
        ],
    ) {
        Some(0)
    } else if any_prefix(trimmed, &["Extracting DLC ", "DLC ", "Done."]) {
        Some(3)
    } else if any_prefix(trimmed, &["RomFS:"])
        || trimmed.contains(": RomFS")
        || lower.starts_with("[romfs]")
        || (lower.starts_with("[program ") && lower.contains("/ romfs]"))
    {
        Some(2)
    } else if any_prefix(
        trimmed,
        &[
            "ExeFS:",
            "Extracting game ",
            "Extracting Base ",
            "Extracting Update ",
            "Extracting Standalone Update ",
        ],
    ) || trimmed.contains(": ExeFS")
        || lower.starts_with("[exefs]")
        || (lower.starts_with("[program ") && lower.contains("/ exefs]"))
    {
        Some(1)
    } else {
        None
    }
}

fn detect_stage_from_progress(stage: &str, current: &str) -> Option<usize> {
    let trimmed = stage.trim();
    let current_lower = current.trim().to_ascii_lowercase();
    if trimmed == "Complete" || any_prefix(trimmed, &["Finishing ", "NUP - DLC", "Extracting DLC"])
    {
        Some(3)
    } else if trimmed == "RomFS"
        || trimmed.ends_with(": RomFS")
        || trimmed.starts_with("Extracting RomFS")
        || current_lower.starts_with("romfs/")
    {
        Some(2)
    } else if trimmed == "ExeFS"
        || trimmed.ends_with(": ExeFS")
        || trimmed.starts_with("Extracting ExeFS")
        || current_lower.starts_with("exefs/")
    {
        Some(1)
    } else if any_prefix(
        trimmed,
        &[
            "NSP ",
            "NSZ ",
            "XCI ",
            "XCZ ",
            "PKG ",
            "Counting files: NSP ",
            "Counting files: NSZ ",
            "Counting files: XCI ",
            "Counting files: XCZ ",
            "Counting files: PKG ",
            "Decompressing NCZ",
            "Reading metadata",
            "Reading NUP TOC",
            "Reading NX archive",
        ],
    ) {
        Some(0)
    } else {
        None
    }
}

fn parse_unpack_index(text: &str) -> Option<usize> {
    let trimmed = text.trim();
    let body = if let Some(rest) = trimmed.strip_prefix('[') {
        rest
    } else {
        let stripped = trimmed.strip_prefix("Counting files: ").unwrap_or(trimmed);
        ["NSP ", "NSZ ", "XCI ", "XCZ ", "PKG "]
            .iter()
            .find_map(|prefix| stripped.strip_prefix(prefix))?
    };
    body[..body.find('/')?]
        .parse::<usize>()
        .ok()?
        .checked_sub(1)
}

fn discover_output_items(out_dir: &Path) -> Vec<OutputItem> {
    let mut items = Vec::new();
    if let Ok(raw) = fs::read_to_string(out_dir.join("extraction.json"))
        && let Ok(serde_json::Value::Array(arr)) = serde_json::from_str(&raw)
    {
        for entry in arr {
            let Some(folder) = entry.get("folder").and_then(|val| val.as_str()) else {
                continue;
            };
            let is_dlc = entry.get("kind").and_then(|val| val.as_str()) == Some("dlc");
            let title_id = entry
                .get("title_id")
                .and_then(|val| val.as_str())
                .unwrap_or("Title");
            let version = entry
                .get("version")
                .and_then(|val| val.as_u64())
                .unwrap_or(0) as u32;
            let subtitle = if is_dlc {
                "DLC · kept separate".into()
            } else if version > 0 {
                format!("Base + update {}", format_title_version(version))
            } else {
                "Base game".into()
            };
            items.push(OutputItem {
                title: format!("Title {title_id}"),
                subtitle,
                path: PathBuf::from(folder),
                is_dlc,
            });
        }
    }
    if items.is_empty() {
        for (subdir, title, desc, is_dlc) in [
            ("base", "Base game", "Extracted from NUP", false),
            ("updates", "Updates", "Extracted from NUP", false),
            ("dlc", "DLC", "DLC · kept separate", true),
            (
                "programs",
                "Additional programs",
                "Multi-program NUP",
                false,
            ),
        ] {
            let path = out_dir.join(subdir);
            if path.is_dir() {
                items.push(OutputItem {
                    title: title.into(),
                    subtitle: desc.into(),
                    path,
                    is_dlc,
                });
            }
        }
    }
    if items.is_empty() {
        let title = out_dir.file_name().map_or_else(
            || "Output folder".into(),
            |name| name.to_string_lossy().into_owned(),
        );
        items.push(OutputItem {
            title,
            subtitle: "Extracted game files".into(),
            path: out_dir.to_path_buf(),
            is_dlc: false,
        });
    }
    items
}

impl UnpackerApp {
    pub(crate) fn clear_log(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.log_buffer.clear();
        self.log_input
            .update(cx, |input, cx| input.set_value("", window, cx));
    }

    fn sync_log_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.log_buffer.clone();
        self.log_input.update(cx, |input, cx| {
            let (selections, has_selection, scroll_y, content_height) = (
                input.selections(),
                !input.selected_range().is_empty(),
                input.scroll_y_f64(),
                input.content_height_f64(),
            );
            let at_bottom = content_height <= 190.0 || (-scroll_y + 214.0) >= content_height;
            input.set_value(text, window, cx);
            if has_selection {
                input.set_selections(selections, cx);
                input.set_scroll_y_f64(scroll_y, cx);
            } else {
                input.set_scroll_y_f64(if at_bottom { -1.0e9 } else { scroll_y }, cx);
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
        if self.log_buffer.is_empty() {
            return;
        }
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

    fn apply_progress(&mut self, event: ProgressEvent) {
        if let Some(idx) = parse_unpack_index(&event.stage) {
            self.active_unpack_index = Some(idx);
        }
        if let Some(stage) = detect_stage_from_progress(&event.stage, &event.current)
            && stage >= self.current_stage
        {
            self.current_stage = stage;
        }
        let pct = event.percentage();
        self.stage_title = event.stage;
        if let Some((done, total)) = event.byte_progress {
            if total == 0 {
                (
                    self.indeterminate,
                    self.progress_value,
                    self.percent_text,
                    self.stage_detail,
                ) = (true, 0.0, "…".into(), event.current);
                return;
            }
            let pct_val = pct.unwrap_or(0.0);
            (self.indeterminate, self.progress_value, self.percent_text) =
                (false, pct_val as f32, format!("{pct_val:.0}%"));
            let bytes_text = format!("{} of {}", format_bytes(done), format_bytes(total));
            self.stage_detail = if event.current.is_empty() {
                bytes_text
            } else {
                format!("{bytes_text} · {}", event.current)
            };
            return;
        }
        let Some(total) = event.total else {
            (self.indeterminate, self.progress_value, self.percent_text) = (true, 0.0, "…".into());
            self.stage_detail.clear();
            return;
        };
        let pct_val = pct.unwrap_or(0.0);
        (self.indeterminate, self.progress_value, self.percent_text) =
            (false, pct_val as f32, format!("{pct_val:.0}%"));
        let files_text = format!(
            "{} of {} files",
            format_count(event.completed),
            format_count(total)
        );
        self.stage_detail = if event.current.is_empty() {
            files_text
        } else {
            format!(
                "{files_text} · {} ({:.1} MiB)",
                event.current,
                (event.current_bytes as f64) / 1048576.0
            )
        };
    }

    fn fail_run(&mut self, detail: String) {
        self.running = false;
        self.indeterminate = false;
        self.elapsed_secs = self
            .run_started
            .map_or(0, |started| started.elapsed().as_secs());
        self.failed_stage = Some(self.current_stage);
        self.last_error = detail.clone();
        self.screen = AppScreen::Failed;
        self.invalidate_resume_cache();
        self.push_log_line(&detail);
    }

    pub(crate) fn start_extraction(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let (keys_raw, output_raw) = (
            self.keys_input.read(cx).value().to_string(),
            self.output_input.read(cx).value().to_string(),
        );
        let batch = classify_inputs(&self.nsp_paths);
        let err_notice = match batch {
            InputBatchKind::Empty => Some((
                "No game files",
                "Add at least one supported package file before extracting.",
            )),
            InputBatchKind::Mixed => Some((
                "Mixed file types",
                "Cannot mix Switch packages, NUP archives, and NX archives in the same extraction run. Extract them separately.",
            )),
            InputBatchKind::Unsupported => Some((
                "Unsupported files",
                "All inputs must be supported Switch package files.",
            )),
            _ => None,
        };
        if let Some((title, detail)) = err_notice {
            open_notice_dialog(window, cx, title, detail);
            return;
        }

        let need_keys = batch == InputBatchKind::SwitchPackages;
        let missing_keys = need_keys && keys_raw.trim().is_empty();
        let missing_output = output_raw.trim().is_empty();
        if missing_keys || missing_output {
            let (title, detail) = match (missing_keys, missing_output) {
                (true, true) => (
                    "Missing paths",
                    "Choose prod.keys and an output folder before extracting.",
                ),
                (true, false) => ("Missing path", "Choose prod.keys before extracting."),
                _ => (
                    "Missing output folder",
                    "Choose an output folder before extracting.",
                ),
            };
            open_notice_dialog(window, cx, title, detail);
            return;
        }

        let (keys, output, inputs) = (
            expand_user_path(&keys_raw),
            expand_user_path(&output_raw),
            self.nsp_paths.clone(),
        );
        self.pending_session = need_keys.then(|| {
            (
                output_raw.trim().into(),
                inputs
                    .iter()
                    .map(|path| path.to_string_lossy().into_owned())
                    .collect(),
            )
        });
        self.persist_config(cx);

        self.last_run_entries = analyze_nsp_entries(&inputs, &self.nup_cache);
        self.screen = AppScreen::Extracting;
        self.invalidate_resume_cache();
        self.running = true;
        self.cancelled.store(false, Ordering::SeqCst);
        self.indeterminate = true;
        self.progress_value = 0.0;
        self.percent_text = "…".into();
        self.stage_title = "Preparing extraction…".into();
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
            let (log_tx, progress_tx) = (tx.clone(), tx.clone());
            let mut extractor = Extractor::new(
                keys,
                output.clone(),
                cancelled,
                move |line| {
                    let _ = log_tx.send(WorkerMessage::Log(line));
                },
                move |event| {
                    let _ = progress_tx.send(WorkerMessage::Progress(event));
                },
            );
            let _ = tx.send(match extractor.extract(&inputs) {
                Ok(()) => WorkerMessage::Done(output),
                Err(detail) => WorkerMessage::Error(detail),
            });
        });

        let (window_handle, cancel_ui) = (window.window_handle(), self.cancelled.clone());
        cx.spawn(async move |this, cx| {
            let (mut finished, mut terminal) = (false, false);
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
                    let res = window_handle.update(cx, |_, window, cx| {
                        let _ = this.update(cx, |app, cx| {
                            let mut log_dirty = false;
                            for msg in batch {
                                match msg {
                                    WorkerMessage::Log(line) => {
                                        app.push_log_line(&line);
                                        log_dirty = true;
                                    }
                                    WorkerMessage::Progress(event) => app.apply_progress(event),
                                    WorkerMessage::Done(dir) => {
                                        app.running = false;
                                        app.indeterminate = false;
                                        app.progress_value = 100.0;
                                        app.percent_text = "100%".into();
                                        app.current_stage = 3;
                                        app.elapsed_secs = app
                                            .run_started
                                            .map_or(0, |started| started.elapsed().as_secs());
                                        app.output_items = discover_output_items(&dir);
                                        app.last_output_dir = Some(dir);
                                        app.pending_session = None;
                                        app.persist_config(cx);
                                        app.screen = AppScreen::Finished;
                                        app.invalidate_resume_cache();
                                        (finished, terminal, log_dirty) = (true, true, true);
                                        app.push_log_line(&format!(
                                            "Done in {}",
                                            format_duration_secs(app.elapsed_secs)
                                        ));
                                    }
                                    WorkerMessage::Error(detail) => {
                                        app.fail_run(detail);
                                        (finished, terminal, log_dirty) = (true, true, true);
                                    }
                                }
                            }
                            if log_dirty {
                                app.sync_log_input(window, cx);
                            }
                            cx.notify();
                        });
                    });
                    if res.is_err() {
                        cancel_ui.store(true, Ordering::SeqCst);
                        break;
                    }
                }
                if finished && !terminal {
                    let _ = window_handle.update(cx, |_, window, cx| {
                        let _ = this.update(cx, |app, cx| {
                            if app.running {
                                app.fail_run("Extraction worker stopped unexpectedly.".into());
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
            self.stage_title = "Cancelling…".into();
            cx.notify();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{detect_stage_from_log, detect_stage_from_progress};

    #[test]
    fn test_metadata_summary_lines_stay_in_stage_zero() {
        for line in [
            "  [Title 1/4] Base 0100A78021ADE000 v524288 -> /out",
            "  [Title 2/4] DLC 0100A78021ADF003 v0 -> /out/DLC/0100A78021ADF003",
            "  [Package 1/2] Base 0400A3A01EE4C000 v0 -> /out/base",
            "  [Package 2/2] DLC 0400A3A01EE4D001 v0 -> /out/dlc/0400A3A01EE4D001/0",
            "  [Package 1/1] Update 0400486024DEC000 v131072 -> /out/updates/131072",
            "  [Snapshot 2/3] Update 01001340271EC000 v65536 [native]",
            "  [Snapshot 2/2] DLC 0400A3A01EE4D001 v0 -> /out/dlc/0400A3A01EE4D001/0",
            "[NCZ] Decompressing 2 files (2 parallel)",
            "  Decompressing Base (abc.ncz, 2.01 GB)...",
        ] {
            assert_eq!(detect_stage_from_log(line), Some(0), "line: {line}");
        }
    }

    #[test]
    fn test_stage_progression_log_and_progress() {
        assert_eq!(detect_stage_from_log("  [exefs] 5 files (104 MB)"), Some(1));
        assert_eq!(
            detect_stage_from_log("Extracting Base 0100 -> /out"),
            Some(1)
        );
        assert_eq!(
            detect_stage_from_log("Extracting Update 0400 v131072 -> /out"),
            Some(1)
        );
        assert_eq!(
            detect_stage_from_log("  [romfs] 1330 files (4.20 GB, BKTR patched)"),
            Some(2)
        );
        assert_eq!(
            detect_stage_from_log("Extracting DLC 0100A78021ADF003 v0 -> /out/DLC"),
            Some(3)
        );
        assert_eq!(detect_stage_from_log("Done. Extracted 223 files."), Some(3));

        assert_eq!(
            detect_stage_from_progress("Decompressing NCZ (1/2)", "Base (15%)"),
            Some(0)
        );
        assert_eq!(
            detect_stage_from_progress("Extracting ExeFS…", "exefs/main"),
            Some(1)
        );
        assert_eq!(
            detect_stage_from_progress("Extracting RomFS…", "romfs/data"),
            Some(2)
        );
        assert_eq!(
            detect_stage_from_progress("Extracting DLC…", "romfs/a"),
            Some(3)
        );
        assert_eq!(detect_stage_from_progress("Complete", ""), Some(3));
    }
}
