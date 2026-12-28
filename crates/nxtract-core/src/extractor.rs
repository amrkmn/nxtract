use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const STATE_FILE_NAME: &str = ".nxtract-state.json";
pub const STATE_VERSION: u32 = 3;

/// Backend engine used for extracting Switch packages (`.nsp`, `.nsz`, `.xci`, `.xcz`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExtractBackend {
    /// Pure-Rust streaming extraction (default).
    #[default]
    Native,
    /// Legacy external `nstool` subprocess backend (kept during soak testing).
    Nstool,
}
const FINGERPRINT_SAMPLE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InputFingerprint {
    pub path: String,
    pub size: u64,
    pub modified_secs: u64,
    pub modified_nanos: u32,
    pub content_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractionState {
    pub version: u32,
    pub work_dir: String,
    pub inputs: Vec<InputFingerprint>,
    pub unpacked_nsps: Vec<usize>,
    pub completed_targets: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeStatus {
    None,
    Resumable,
    DifferentInputs,
}

fn fingerprint_file_content(path: &Path, size: u64) -> Result<String, String> {
    let mut file = File::open(path)
        .map_err(|e| format!("Failed to open {} for fingerprinting: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(size.to_le_bytes());

    let mut buf = vec![0u8; FINGERPRINT_SAMPLE_BYTES as usize];
    if size <= FINGERPRINT_SAMPLE_BYTES * 3 {
        let mut remaining = size;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            file.read_exact(&mut buf[..to_read]).map_err(|e| {
                format!("Failed to read {} for fingerprinting: {e}", path.display())
            })?;
            hasher.update(&buf[..to_read]);
            remaining -= to_read as u64;
        }
    } else {
        let mid_offset = (size - FINGERPRINT_SAMPLE_BYTES) / 2;
        let tail_offset = size - FINGERPRINT_SAMPLE_BYTES;
        for offset in [0u64, mid_offset, tail_offset] {
            file.seek(SeekFrom::Start(offset)).map_err(|e| {
                format!("Failed to seek {} for fingerprinting: {e}", path.display())
            })?;
            file.read_exact(&mut buf).map_err(|e| {
                format!("Failed to read {} for fingerprinting: {e}", path.display())
            })?;
            hasher.update(&buf);
        }
    }

    let digest: [u8; 32] = hasher.finalize().into();
    Ok(hex_lower(&digest))
}

pub fn fingerprint_inputs(inputs: &[PathBuf]) -> Result<Vec<InputFingerprint>, String> {
    let mut out = Vec::with_capacity(inputs.len());
    for p in inputs {
        let meta = fs::metadata(p)
            .map_err(|e| format!("Failed to read metadata for {}: {e}", p.display()))?;
        let (modified_secs, modified_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0));
        let size = meta.len();
        let content_hash = fingerprint_file_content(p, size)?;
        let canonical = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        out.push(InputFingerprint {
            path: canonical.to_string_lossy().into_owned(),
            size,
            modified_secs,
            modified_nanos,
            content_hash,
        });
    }
    Ok(out)
}

fn is_safe_work_dir_name(name: &str) -> bool {
    if name.is_empty()
        || !name.starts_with("_nsp_work")
        || name == "."
        || name == ".."
        || name.chars().any(|c| matches!(c, '/' | '\\' | ':' | '\0'))
    {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    )
}

pub(crate) fn resolve_safe_work_dir(output: &Path, work_dir_name: &str) -> Option<PathBuf> {
    if !is_safe_work_dir_name(work_dir_name) {
        return None;
    }
    let candidate = output.join(work_dir_name);
    let meta = fs::symlink_metadata(&candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return None;
    }
    let canon_output = fs::canonicalize(output).ok()?;
    let canon_candidate = fs::canonicalize(&candidate).ok()?;
    if canon_candidate == canon_output || !canon_candidate.starts_with(&canon_output) {
        return None;
    }
    Some(candidate)
}

pub(crate) fn load_state(output: &Path) -> Option<ExtractionState> {
    let raw = fs::read_to_string(output.join(STATE_FILE_NAME)).ok()?;
    let state: ExtractionState = serde_json::from_str(&raw).ok()?;
    if state.version != STATE_VERSION {
        return None;
    }
    if !state.work_dir.is_empty() {
        resolve_safe_work_dir(output, &state.work_dir)?;
    }
    Some(state)
}

pub(crate) fn save_state(output: &Path, state: &ExtractionState) -> Result<(), String> {
    let raw = serde_json::to_string_pretty(state)
        .map_err(|e| format!("Failed to serialize extraction checkpoint: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(output)
        .map_err(|e| format!("Failed to create temporary extraction checkpoint: {e}"))?;
    tmp.write_all(raw.as_bytes())
        .map_err(|e| format!("Failed to write extraction checkpoint: {e}"))?;
    tmp.flush()
        .map_err(|e| format!("Failed to flush extraction checkpoint: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("Failed to sync extraction checkpoint: {e}"))?;
    tmp.persist(output.join(STATE_FILE_NAME))
        .map_err(|e| format!("Failed to persist extraction checkpoint: {}", e.error))?;
    Ok(())
}

pub fn check_resumable(output: &Path, inputs: &[PathBuf]) -> ResumeStatus {
    let Some(state) = load_state(output) else {
        return ResumeStatus::None;
    };
    if inputs.is_empty() {
        return ResumeStatus::DifferentInputs;
    }
    match fingerprint_inputs(inputs) {
        Ok(fp) if fp == state.inputs => ResumeStatus::Resumable,
        _ => ResumeStatus::DifferentInputs,
    }
}

pub const APP_NAME: &str = "NXtract";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const NSTOOL_CREDIT: &str = "NSTool by Jack (jakcron) | MIT License";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    pub path: PathBuf,
    pub kind: u8,
    pub index: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Title {
    pub title_id: u64,
    pub version: u32,
    pub kind: u8,
    pub application_id: u64,
    pub contents: Vec<Content>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressEvent {
    pub stage: String,
    pub completed: usize,
    pub total: Option<usize>,
    pub current: String,
    pub current_bytes: u64,
}

impl ProgressEvent {
    pub fn indeterminate(stage: impl Into<String>) -> Self {
        Self {
            stage: stage.into(),
            completed: 0,
            total: None,
            current: String::new(),
            current_bytes: 0,
        }
    }

    pub fn determinate(
        stage: impl Into<String>,
        completed: usize,
        total: usize,
        current: impl Into<String>,
        current_bytes: u64,
    ) -> Self {
        Self {
            stage: stage.into(),
            completed,
            total: Some(total),
            current: current.into(),
            current_bytes,
        }
    }

    /// Percentage rounded down to 1 decimal place so a pending final file never displays 100.0%.
    pub fn percentage(&self) -> Option<f64> {
        let total = self.total?;
        if total == 0 {
            return Some(0.0);
        }
        let raw = 100.0 * (self.completed as f64) / (total as f64);
        Some((raw * 10.0).floor() / 10.0)
    }
}

#[derive(Debug, Serialize)]
struct ExtractionEntry {
    title_id: String,
    version: u32,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
}

pub fn nstool_binary_name() -> &'static str {
    if cfg!(windows) {
        "nstool.exe"
    } else {
        "nstool"
    }
}

pub fn detect_nstool() -> Option<PathBuf> {
    let bin_name = nstool_binary_name();
    if let Some(appimage) = std::env::var_os("APPIMAGE")
        && let Some(dir) = PathBuf::from(appimage).parent()
    {
        let local = dir.join(bin_name);
        if local.is_file() {
            return Some(local);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let local = dir.join(bin_name);
        if local.is_file() {
            return Some(local);
        }
    }
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn detect_prod_keys(detected_tool: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".switch").join("prod.keys"));
    }
    if let Some(tool) = detected_tool
        && let Some(dir) = tool.parent()
    {
        candidates.push(dir.join("prod.keys"));
    }
    if let Some(config_dir) = dirs::config_dir() {
        candidates.push(config_dir.join("Ryujinx").join("system").join("prod.keys"));
        candidates.push(config_dir.join("yuzu").join("keys").join("prod.keys"));
        candidates.push(config_dir.join("suyu").join("keys").join("prod.keys"));
        candidates.push(config_dir.join("eden").join("keys").join("prod.keys"));
    }
    if let Some(data_dir) = dirs::data_dir() {
        candidates.push(data_dir.join("yuzu").join("keys").join("prod.keys"));
        candidates.push(data_dir.join("suyu").join("keys").join("prod.keys"));
        candidates.push(data_dir.join("eden").join("keys").join("prod.keys"));
        candidates.push(data_dir.join("Ryujinx").join("system").join("prod.keys"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

pub fn expand_user_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    } else if trimmed == "~"
        && let Some(home) = dirs::home_dir()
    {
        return home;
    }
    PathBuf::from(trimmed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputBatchKind {
    Empty,
    SwitchPackages,
    NupOnly,
    Mixed,
    Unsupported,
}

pub fn is_nsp_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("nsp"))
        .unwrap_or(false)
}

pub fn is_nsz_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("nsz"))
        .unwrap_or(false)
}

pub fn is_xci_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("xci"))
        .unwrap_or(false)
}

pub fn is_xcz_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("xcz"))
        .unwrap_or(false)
}

pub fn is_xci_container_path(path: &Path) -> bool {
    is_xci_path(path) || is_xcz_path(path)
}

pub fn is_switch_package_path(path: &Path) -> bool {
    is_nsp_path(path) || is_nsz_path(path) || is_xci_path(path) || is_xcz_path(path)
}

pub fn is_nup_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("nup"))
        .unwrap_or(false)
}

pub fn classify_inputs(inputs: &[PathBuf]) -> InputBatchKind {
    if inputs.is_empty() {
        return InputBatchKind::Empty;
    }
    let mut has_switch_pkg = false;
    let mut has_nup = false;
    for path in inputs {
        if is_switch_package_path(path) {
            has_switch_pkg = true;
        } else if is_nup_path(path) {
            has_nup = true;
        } else {
            return InputBatchKind::Unsupported;
        }
    }
    match (has_switch_pkg, has_nup) {
        (true, false) => InputBatchKind::SwitchPackages,
        (false, true) => InputBatchKind::NupOnly,
        (true, true) => InputBatchKind::Mixed,
        (false, false) => InputBatchKind::Empty,
    }
}

pub fn parse_nsp_paths(raw: &str) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = expand_user_path(trimmed);
        if seen.insert(path.clone()) {
            out.push(path);
        }
    }
    out
}

pub fn parse_cnmt(path: &Path, ncas: &HashMap<String, PathBuf>) -> Result<Title, String> {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let data = fs::read(path).map_err(|e| format!("Failed to read {name}: {e}"))?;
    let cnmt = crate::switch::cnmt::Cnmt::parse(&data).map_err(|e| format!("{e} ({name})"))?;

    let kind = cnmt.meta_type.as_u8();
    if !matches!(kind, 0x80..=0x82) {
        return Err(format!(
            "Unsupported title metadata type 0x{kind:02X} in {name}"
        ));
    }
    let application_id = cnmt
        .application_id
        .ok_or_else(|| format!("Missing application ID: {name}"))?;

    let mut contents = Vec::new();
    for entry in &cnmt.contents {
        let content_kind = entry.content_type.as_u8();
        // Control/manual/legal/delta NCAs do not hold requested files.
        if content_kind != 1 && content_kind != 2 {
            continue;
        }
        let content_id = entry.content_id_hex();
        let nca_path = ncas
            .get(&content_id)
            .ok_or_else(|| format!("Missing content NCA {content_id}.nca ({name})"))?;
        contents.push(Content {
            path: nca_path.clone(),
            kind: content_kind,
            index: entry.id_offset,
        });
    }

    Ok(Title {
        title_id: cnmt.title_id,
        version: cnmt.version,
        kind,
        application_id,
        contents,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn newest(titles: Vec<Title>) -> Vec<Title> {
    let mut selected: BTreeMap<u64, Title> = BTreeMap::new();
    for title in titles {
        match selected.get(&title.title_id) {
            Some(existing) if existing.version >= title.version => {}
            _ => {
                selected.insert(title.title_id, title);
            }
        }
    }
    selected.into_values().collect()
}

pub fn tree_files(text: &str, partition: Option<&str>) -> Result<Vec<PathBuf>, String> {
    let mut active = false;
    let mut root_seen = false;
    let mut directories: Vec<(usize, String)> = Vec::new();
    let mut files = Vec::new();

    for line in text.lines() {
        if is_tree_header(line) {
            active = true;
            continue;
        }
        if !active {
            continue;
        }
        if line.starts_with('[') {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if !root_seen {
            if !trimmed.ends_with(":/") {
                return Err("NSTool returned an unsupported filesystem tree.".to_string());
            }
            root_seen = true;
            continue;
        }
        while let Some(&(dir_indent, _)) = directories.last() {
            if dir_indent >= indent {
                directories.pop();
            } else {
                break;
            }
        }
        if let Some(dir_name) = trimmed.strip_suffix('/') {
            directories.push((indent, dir_name.to_string()));
            continue;
        }
        let mut parts: Vec<&str> = directories.iter().map(|(_, d)| d.as_str()).collect();
        parts.push(trimmed);
        if let Some(p_str) = partition {
            if parts.first().copied() != Some(p_str) {
                continue;
            }
            parts.remove(0);
        }
        if parts.is_empty()
            || parts.iter().any(|p| {
                *p == "." || *p == ".." || p.contains('/') || p.contains('\\') || p.contains(':')
            })
        {
            return Err("NSTool returned an unsafe or unsupported file path.".to_string());
        }
        let mut rel = PathBuf::new();
        for part in parts {
            rel.push(part);
        }
        files.push(rel);
    }

    if !root_seen {
        return Err("NSTool did not return a readable filesystem tree.".to_string());
    }
    Ok(files)
}

fn is_tree_header(line: &str) -> bool {
    if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        !inner.contains(']') && inner.ends_with("/Tree") && inner.len() > "/Tree".len()
    } else {
        false
    }
}

pub struct FileProgress {
    destination: PathBuf,
    files: Vec<PathBuf>,
    stage: String,
    started: usize,
}

impl FileProgress {
    pub fn new(destination: PathBuf, files: Vec<PathBuf>, stage: impl Into<String>) -> Self {
        Self {
            destination,
            files,
            stage: stage.into(),
            started: 0,
        }
    }

    pub fn poll(&mut self, report: &mut dyn FnMut(ProgressEvent)) {
        while self.started < self.files.len()
            && self.destination.join(&self.files[self.started]).is_file()
        {
            self.started += 1;
        }
        let completed = self.started.saturating_sub(1);
        let current = self.files.get(completed);
        let current_bytes = current
            .and_then(|p| fs::metadata(self.destination.join(p)).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        let current_str = current
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        report(ProgressEvent::determinate(
            self.stage.clone(),
            completed,
            self.files.len(),
            current_str,
            current_bytes,
        ));
    }

    pub fn finish(&mut self, report: &mut dyn FnMut(ProgressEvent)) -> Result<(), String> {
        if self.files.is_empty()
            || self
                .files
                .iter()
                .any(|p| !self.destination.join(p).is_file())
        {
            return Err(format!(
                "Incomplete extraction in {}. Expected files are missing.",
                self.destination.display()
            ));
        }
        report(ProgressEvent::determinate(
            self.stage.clone(),
            self.files.len(),
            self.files.len(),
            "",
            0,
        ));
        Ok(())
    }
}

pub fn parse_nca_key_generation(text: &str) -> Option<u32> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Key Generation:") {
            let token = rest.split_whitespace().next()?;
            if let Ok(val) = token.parse::<u32>() {
                return Some(val);
            }
        }
    }
    None
}

pub fn parse_max_key_generation_from_keys_str(raw: &str) -> Option<u32> {
    let mut max_idx: Option<u32> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((key_name, _)) = trimmed.split_once('=') else {
            continue;
        };
        let key_name = key_name.trim();
        let hex_suffix = key_name
            .strip_prefix("master_key_")
            .or_else(|| key_name.strip_prefix("key_area_key_application_"));
        if let Some(hex) = hex_suffix
            && let Ok(idx) = u32::from_str_radix(hex, 16)
        {
            max_idx = Some(max_idx.map_or(idx, |m| m.max(idx)));
        }
    }
    max_idx.map(|idx| idx.saturating_add(1))
}

pub fn max_key_generation_in_keys(keys_path: &Path) -> Option<u32> {
    let raw = fs::read_to_string(keys_path).ok()?;
    parse_max_key_generation_from_keys_str(&raw)
}

pub fn validate_nstool_output(
    exit_code: Option<i32>,
    text: &str,
    source_name: &str,
    partition: bool,
) -> Result<(), String> {
    validate_nstool_output_with_keys(exit_code, text, source_name, partition, None)
}

pub fn validate_nstool_output_with_keys(
    exit_code: Option<i32>,
    text: &str,
    source_name: &str,
    partition: bool,
    keys_path: Option<&Path>,
) -> Result<(), String> {
    let lower = text.to_ascii_lowercase();
    let failed_partition = has_unreadable_partition(&lower);
    let failed_extract = lower.contains("failed to extract virtual path")
        || lower.contains("extract path was invalid");
    let has_error_tag = text.contains("[ERROR]") || has_word_error_bracket(text);
    let nonzero = exit_code != Some(0);

    if nonzero || has_error_tag || failed_extract || (partition && failed_partition) {
        let safe_lines: Vec<&str> = text
            .lines()
            .filter(|line| {
                let l = line.to_ascii_lowercase();
                (l.contains("error") || l.contains("not readable") || line.contains("[WARNING]"))
                    && !has_long_hex(line)
            })
            .collect();
        let mut detail = if safe_lines.is_empty() {
            "Check keys, tickets, source files, and free disk space.".to_string()
        } else {
            let start = safe_lines.len().saturating_sub(6);
            safe_lines[start..].join("\n")
        };

        if failed_partition
            && lower.contains("aes-ctr key was not determined")
            && let Some(req_kg) = parse_nca_key_generation(text)
        {
            let req_idx = req_kg.saturating_sub(1);
            let hint = match keys_path.and_then(max_key_generation_in_keys) {
                Some(max_kg) if req_kg > max_kg => {
                    let max_idx = max_kg.saturating_sub(1);
                    format!(
                        "Hint: prod.keys only supports up to Key Generation {max_kg} (master_key_{max_idx:02x}), but {source_name} requires Key Generation {req_kg} (master_key_{req_idx:02x}). Update prod.keys and retry."
                    )
                }
                Some(_) => format!(
                    "Hint: {source_name} uses Key Generation {req_kg} (master_key_{req_idx:02x}), which is present in prod.keys — a matching title ticket (.tik) may be missing."
                ),
                None => format!(
                    "Hint: {source_name} requires Key Generation {req_kg} (master_key_{req_idx:02x}). Check prod.keys and title tickets."
                ),
            };
            detail.push('\n');
            detail.push_str(&hint);
        }

        let code_display = exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        return Err(format!(
            "NSTool failed on {source_name} (exit {code_display}).\n{detail}"
        ));
    }
    Ok(())
}

fn has_unreadable_partition(lower: &str) -> bool {
    let needle = "nca partition ";
    let mut rest = lower;
    while let Some(idx) = rest.find(needle) {
        let after = &rest[idx + needle.len()..];
        let digits = after.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 && after[digits..].starts_with(" not readable") {
            return true;
        }
        rest = after;
    }
    false
}

fn has_word_error_bracket(text: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = b"ERROR]";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let boundary_before =
                i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
            if boundary_before {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_long_hex(line: &str) -> bool {
    let mut run = 0usize;
    for b in line.bytes() {
        if b.is_ascii_hexdigit() {
            run += 1;
            if run >= 32 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

pub trait ToolRunner {
    #[allow(clippy::too_many_arguments)]
    fn run(
        &mut self,
        tool: &Path,
        keys: &Path,
        tickets: &[PathBuf],
        args: &[String],
        source: &Path,
        partition: bool,
        cancelled: &Arc<AtomicBool>,
        on_tick: &mut dyn FnMut(),
    ) -> Result<String, String>;
}

pub struct RealRunner;

impl ToolRunner for RealRunner {
    fn run(
        &mut self,
        tool: &Path,
        keys: &Path,
        tickets: &[PathBuf],
        args: &[String],
        source: &Path,
        partition: bool,
        cancelled: &Arc<AtomicBool>,
        on_tick: &mut dyn FnMut(),
    ) -> Result<String, String> {
        if cancelled.load(Ordering::SeqCst) {
            return Err("Cancelled. Partial output and working files were retained.".to_string());
        }

        let mut cmd = Command::new(tool);
        cmd.arg("-k").arg(keys);
        for ticket in tickets {
            cmd.arg("--tik").arg(ticket);
        }
        for arg in args {
            cmd.arg(arg);
        }
        cmd.arg(source);

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut capture = tempfile::tempfile()
            .map_err(|e| format!("Failed to create temporary capture file: {e}"))?;
        let stdout_file = capture
            .try_clone()
            .map_err(|e| format!("Failed to clone capture handle: {e}"))?;
        let stderr_file = capture
            .try_clone()
            .map_err(|e| format!("Failed to clone capture handle: {e}"))?;

        cmd.stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start NSTool ({}): {e}", tool.display()))?;

        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    on_tick();
                    if cancelled.load(Ordering::SeqCst) {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("Cancelled. Partial output and working files were retained."
                            .to_string());
                    }
                    thread::sleep(Duration::from_millis(150));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("Failed while waiting for NSTool: {e}"));
                }
            }
        };

        capture
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("Failed to read NSTool output: {e}"))?;
        let mut raw = Vec::new();
        capture
            .read_to_end(&mut raw)
            .map_err(|e| format!("Failed to read NSTool output: {e}"))?;
        let text = String::from_utf8_lossy(&raw).into_owned();

        let source_name = source
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| source.display().to_string());
        validate_nstool_output_with_keys(
            status.code(),
            &text,
            &source_name,
            partition,
            Some(keys),
        )?;

        if cancelled.load(Ordering::SeqCst) {
            return Err("Cancelled. Partial output and working files were retained.".to_string());
        }
        Ok(text)
    }
}

pub struct Extractor<R: ToolRunner, L: FnMut(String), P: FnMut(ProgressEvent)> {
    pub tool: PathBuf,
    pub keys: PathBuf,
    pub output: PathBuf,
    pub backend: ExtractBackend,
    pub tickets: Vec<PathBuf>,
    pub work: Option<PathBuf>,
    pub cancelled: Arc<AtomicBool>,
    pub runner: R,
    log: L,
    progress: P,
}

impl<L: FnMut(String), P: FnMut(ProgressEvent)> Extractor<RealRunner, L, P> {
    /// Construct an extractor using the pure-Rust native backend (no `nstool` required).
    pub fn new_native(
        keys: PathBuf,
        output: PathBuf,
        cancelled: Arc<AtomicBool>,
        log: L,
        progress: P,
    ) -> Self {
        Self {
            tool: PathBuf::new(),
            keys,
            output,
            backend: ExtractBackend::Native,
            tickets: Vec::new(),
            work: None,
            cancelled,
            runner: RealRunner,
            log,
            progress,
        }
    }
}

impl<R: ToolRunner, L: FnMut(String), P: FnMut(ProgressEvent)> Extractor<R, L, P> {
    pub fn new(
        tool: PathBuf,
        keys: PathBuf,
        output: PathBuf,
        cancelled: Arc<AtomicBool>,
        runner: R,
        log: L,
        progress: P,
    ) -> Self {
        Self {
            tool,
            keys,
            output,
            backend: ExtractBackend::Nstool,
            tickets: Vec::new(),
            work: None,
            cancelled,
            runner,
            log,
            progress,
        }
    }

    pub fn with_backend(mut self, backend: ExtractBackend) -> Self {
        self.backend = backend;
        self
    }

    fn check_cancelled(&self) -> Result<(), String> {
        if self.cancelled.load(Ordering::SeqCst) {
            Err("Cancelled. Partial output and working files were retained.".to_string())
        } else {
            Ok(())
        }
    }

    fn run_tool(
        &mut self,
        args: &[String],
        source: &Path,
        partition: bool,
        on_tick: &mut dyn FnMut(),
    ) -> Result<String, String> {
        self.check_cancelled()?;
        let text = self.runner.run(
            &self.tool,
            &self.keys,
            &self.tickets,
            args,
            source,
            partition,
            &self.cancelled,
            on_tick,
        )?;
        self.check_cancelled()?;
        Ok(text)
    }

    pub fn extract_files(
        &mut self,
        source: &Path,
        destination: &Path,
        stage: &str,
        base_args: &[String],
        virtual_path: Option<&str>,
        is_nca_partition: bool,
    ) -> Result<(), String> {
        (self.progress)(ProgressEvent::indeterminate(format!(
            "Counting files: {stage}"
        )));
        let mut list_args = base_args.to_vec();
        list_args.push("--fstree".to_string());
        let listing = self.run_tool(&list_args, source, is_nca_partition, &mut || {})?;
        let files = tree_files(&listing, virtual_path)?;
        if files.is_empty() {
            return Err(format!("No extractable files found for {stage}."));
        }

        let mut extract_args = base_args.to_vec();
        extract_args.push("-x".to_string());
        if let Some(vp) = virtual_path {
            extract_args.push(format!("/{vp}"));
        }
        extract_args.push(destination.to_string_lossy().into_owned());

        let mut tracker = FileProgress::new(destination.to_path_buf(), files, stage.to_string());
        tracker.poll(&mut self.progress);

        self.check_cancelled()?;
        self.runner.run(
            &self.tool,
            &self.keys,
            &self.tickets,
            &extract_args,
            source,
            is_nca_partition,
            &self.cancelled,
            &mut || tracker.poll(&mut self.progress),
        )?;
        self.check_cancelled()?;
        tracker.finish(&mut self.progress)
    }

    fn dump_partition(
        &mut self,
        content: &Content,
        number: u32,
        destination: &Path,
        base: Option<&Content>,
    ) -> Result<(), String> {
        if destination.exists() {
            return Err(format!(
                "Destination already exists: {}",
                destination.display()
            ));
        }
        fs::create_dir_all(destination)
            .map_err(|e| format!("Failed to create {}: {e}", destination.display()))?;

        let mut args = Vec::new();
        if let Some(b) = base {
            args.push("--basenca".to_string());
            args.push(b.path.to_string_lossy().into_owned());
        }

        let label = if destination.file_name().and_then(|s| s.to_str()) == Some("exefs") {
            "ExeFS"
        } else {
            "RomFS"
        };
        let parent_name = destination
            .parent()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stage = format!("{label} - {parent_name}");
        let part_str = number.to_string();
        self.extract_files(
            &content.path,
            destination,
            &stage,
            &args,
            Some(part_str.as_str()),
            true,
        )?;

        if !has_any_file(destination) {
            return Err(format!(
                "No files extracted to {}. Check keys and selected content.",
                destination.display()
            ));
        }
        Ok(())
    }

    pub fn extract(&mut self, inputs: &[PathBuf]) -> Result<(), String> {
        match classify_inputs(inputs) {
            InputBatchKind::Empty => {
                return Err("Choose at least one .nsp, .nsz, .xci, .xcz, or .nup file.".to_string());
            }
            InputBatchKind::Mixed => {
                return Err(
                    "Cannot mix .nup files with .nsp/.nsz/.xci/.xcz files in the same extraction run. Extract them separately."
                        .to_string(),
                );
            }
            InputBatchKind::Unsupported => {
                return Err("All inputs must be .nsp, .nsz, .xci, .xcz, or .nup files.".to_string());
            }
            InputBatchKind::NupOnly => {
                return crate::nup::extract_nups(
                    inputs,
                    &self.output,
                    true,
                    &self.cancelled,
                    &mut self.log,
                    &mut self.progress,
                );
            }
            InputBatchKind::SwitchPackages => {
                if self.backend == ExtractBackend::Native {
                    return crate::switch::extract::extract_switch_packages_native(
                        inputs,
                        &self.keys,
                        &self.output,
                        self.cancelled.clone(),
                        &mut self.log,
                        &mut self.progress,
                    );
                }
            }
        }
        for path in std::iter::once(&self.tool)
            .chain(std::iter::once(&self.keys))
            .chain(inputs.iter())
        {
            if !path.is_file() {
                return Err(format!("File not found: {}", path.display()));
            }
        }
        let fingerprints = fingerprint_inputs(inputs)?;
        let mut state: Option<ExtractionState> = None;

        if self.output.exists() {
            if !self.output.is_dir() {
                return Err(
                    "Choose a new or empty output folder to avoid mixing dumps.".to_string()
                );
            }
            let mut entries = fs::read_dir(&self.output)
                .map_err(|e| format!("Failed to inspect output folder: {e}"))?;
            if entries.next().is_some() {
                if let Some(existing) = load_state(&self.output) {
                    if existing.inputs == fingerprints {
                        state = Some(existing);
                    } else {
                        return Err(
                            "This folder has an incomplete extraction for different game files. Choose an empty folder or clear it first."
                                .to_string(),
                        );
                    }
                } else {
                    return Err(
                        "Choose a new or empty output folder to avoid mixing dumps.".to_string()
                    );
                }
            }
        }
        fs::create_dir_all(&self.output)
            .map_err(|e| format!("Failed to create output folder: {e}"))?;

        let (work_dir, mut state) = if let Some(existing) = state {
            let wd = resolve_safe_work_dir(&self.output, &existing.work_dir).ok_or_else(|| {
                "Checkpoint working directory is invalid or outside the output folder.".to_string()
            })?;
            (self.log)("Resuming previous extraction from checkpoint.".to_string());
            (wd, existing)
        } else {
            let wd = tempfile::Builder::new()
                .prefix("_nsp_work_")
                .tempdir_in(&self.output)
                .map_err(|e| format!("Failed to create working directory: {e}"))?
                .keep();
            let wd_name = wd
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "_nsp_work".to_string());
            let fresh = ExtractionState {
                version: STATE_VERSION,
                work_dir: wd_name,
                inputs: fingerprints,
                unpacked_nsps: Vec::new(),
                completed_targets: Vec::new(),
            };
            save_state(&self.output, &fresh)?;
            (wd, fresh)
        };
        self.work = Some(work_dir.clone());

        (self.log)(
            "Extracting Switch containers. Keep enough free space for NCAs and final files."
                .to_string(),
        );

        let mut folders = Vec::with_capacity(inputs.len());
        for (idx, source) in inputs.iter().enumerate() {
            let i = idx + 1;
            let name = source
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| source.display().to_string());
            let folder = work_dir.join(format!("pkg-{i}"));
            // Also accept legacy `nsp-{i}` folder name when resuming older checkpoints.
            let legacy_folder = work_dir.join(format!("nsp-{i}"));
            if state.unpacked_nsps.contains(&i) && (folder.is_dir() || legacy_folder.is_dir()) {
                (self.log)(format!(
                    "[{i}/{}] Skipping already unpacked {name}",
                    inputs.len()
                ));
                folders.push(if folder.is_dir() {
                    folder
                } else {
                    legacy_folder
                });
                continue;
            }
            if folder.exists() {
                let _ = fs::remove_dir_all(&folder);
            }
            let fmt_label = source
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_uppercase())
                .unwrap_or_else(|| "PKG".to_string());
            let virtual_path = if is_xci_container_path(source) {
                Some("secure")
            } else {
                None
            };
            (self.log)(format!("[{i}/{}] Unpacking {name}", inputs.len()));
            let stage = format!("{fmt_label} {i}/{} - {name}", inputs.len());
            self.extract_files(source, &folder, &stage, &[], virtual_path, false)?;

            // Decompress any .ncz files unpacked from .nsz / .xcz containers into .nca files.
            let unpacked_files = collect_files_recursive(&folder)?;
            let ncz_files: Vec<PathBuf> = unpacked_files
                .iter()
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("ncz"))
                        .unwrap_or(false)
                })
                .cloned()
                .collect();
            if !ncz_files.is_empty() {
                // Early key-generation check on .cnmt.nca before spending time decompressing .ncz files.
                let probe_args = vec!["--fstree".to_string()];
                for cnmt_nca in unpacked_files.iter().filter(|p| {
                    p.file_name()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_ascii_lowercase().ends_with(".cnmt.nca"))
                        .unwrap_or(false)
                }) {
                    self.run_tool(&probe_args, cnmt_nca, true, &mut || {})?;
                }
            }
            for (ncz_idx, ncz_path) in ncz_files.iter().enumerate() {
                self.check_cancelled()?;
                let ncz_name = ncz_path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| ncz_path.display().to_string());
                let nca_path = ncz_path.with_extension("nca");
                (self.log)(format!(
                    "  Decompressing NCZ ({}/{}): {ncz_name}",
                    ncz_idx + 1,
                    ncz_files.len()
                ));
                let decomp_stage = format!(
                    "Decompressing NCZ {}/{} - {name}",
                    ncz_idx + 1,
                    ncz_files.len()
                );
                let mut last_pct = usize::MAX;
                let progress = &mut self.progress;
                crate::ncz::decompress_ncz(ncz_path, &nca_path, &self.cancelled, |done, total| {
                    let total_mb = ((total / (1024 * 1024)).max(1)) as usize;
                    let done_mb = ((done / (1024 * 1024)) as usize).min(total_mb);
                    let pct = done.saturating_mul(100).checked_div(total).unwrap_or(0) as usize;
                    if pct != last_pct {
                        last_pct = pct;
                        progress(ProgressEvent::determinate(
                            decomp_stage.clone(),
                            done_mb,
                            total_mb,
                            ncz_name.clone(),
                            done,
                        ));
                    }
                })?;
                let _ = fs::remove_file(ncz_path);
            }

            if !state.unpacked_nsps.contains(&i) {
                state.unpacked_nsps.push(i);
            }
            save_state(&self.output, &state)?;
            folders.push(folder);
        }

        let mut tickets = Vec::new();
        let mut ncas: HashMap<String, PathBuf> = HashMap::new();
        let mut metas = Vec::new();
        for folder in &folders {
            for path in collect_files_recursive(folder)? {
                let file_name = path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let lower = file_name.to_ascii_lowercase();
                if lower.ends_with(".tik") {
                    tickets.push(path);
                } else if lower.ends_with(".nca") {
                    if let Some(stem) = file_name.split('.').next() {
                        ncas.insert(stem.to_ascii_lowercase(), path.clone());
                    }
                    if lower.ends_with(".cnmt.nca") {
                        metas.push(path);
                    }
                }
            }
        }
        self.tickets = tickets;

        if metas.is_empty() {
            return Err(
                "No .cnmt.nca metadata found. These NSPs may be incomplete or unsupported."
                    .to_string(),
            );
        }

        let mut titles = Vec::new();
        for (i, meta) in metas.iter().enumerate() {
            (self.log)(format!(
                "Reading title metadata ({}/{})",
                i + 1,
                metas.len()
            ));
            (self.progress)(ProgressEvent::indeterminate(format!(
                "Reading metadata {}/{}",
                i + 1,
                metas.len()
            )));
            let folder = work_dir.join(format!("meta-{i}"));
            if folder.exists() {
                let _ = fs::remove_dir_all(&folder);
            }
            let args = vec!["-x".to_string(), folder.to_string_lossy().into_owned()];
            self.run_tool(&args, meta, true, &mut || {})?;
            let cnmts: Vec<PathBuf> = collect_files_recursive(&folder)?
                .into_iter()
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("cnmt"))
                        .unwrap_or(false)
                })
                .collect();
            if cnmts.is_empty() {
                let meta_name = meta
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                return Err(format!("No readable CNMT in {meta_name}. Check prod.keys."));
            }
            for cnmt in cnmts {
                titles.push(parse_cnmt(&cnmt, &ncas)?);
            }
        }

        let titles = newest(titles);
        let bases: BTreeMap<u64, &Title> = titles
            .iter()
            .filter(|t| t.kind == 0x80)
            .map(|t| (t.title_id, t))
            .collect();
        let patches: BTreeMap<u64, &Title> = titles
            .iter()
            .filter(|t| t.kind == 0x81)
            .map(|t| (t.application_id, t))
            .collect();

        for &app_id in patches.keys() {
            if !bases.contains_key(&app_id) {
                return Err(format!(
                    "Update for {app_id:016X} needs its base-game package. Add it and retry."
                ));
            }
        }

        let mut results: Vec<ExtractionEntry> = Vec::new();
        for (&app_id, base_title) in &bases {
            let patch = patches.get(&app_id).copied();
            let chosen = patch.unwrap_or(base_title);
            let root = if bases.len() == 1 {
                self.output.clone()
            } else {
                self.output.join(format!("{app_id:016X}"))
            };

            let programs: BTreeMap<u8, &Content> = base_title
                .contents
                .iter()
                .filter(|c| c.kind == 1)
                .map(|c| (c.index, c))
                .collect();
            let updates: BTreeMap<u8, &Content> = patch
                .map(|p| {
                    p.contents
                        .iter()
                        .filter(|c| c.kind == 1)
                        .map(|c| (c.index, c))
                        .collect()
                })
                .unwrap_or_default();

            if programs.is_empty() {
                return Err(format!("Base {app_id:016X} has no Program NCA."));
            }
            if updates.keys().any(|k| !programs.contains_key(k)) {
                return Err("Update includes a program without matching base content.".to_string());
            }

            let suffix = if patch.is_some() {
                " (updated)"
            } else {
                " (base)"
            };
            (self.log)(format!(
                "Extracting game {app_id:016X}, version {}{suffix}",
                chosen.version
            ));

            for (&index, &original) in &programs {
                let target = if index == 0 {
                    root.clone()
                } else {
                    root.join("programs").join(index.to_string())
                };
                let updated = updates.get(&index).copied();
                let content = updated.unwrap_or(original);
                let base_content = if updated.is_some() {
                    Some(original)
                } else {
                    None
                };

                let exefs_key = format!("game:{app_id:016X}:prog:{index}:exefs");
                let exefs_dir = target.join("exefs");
                if state.completed_targets.contains(&exefs_key) && exefs_dir.join("main").is_file()
                {
                    (self.log)(format!(
                        "  Program {index}: ExeFS (already extracted, skipping)"
                    ));
                } else {
                    if exefs_dir.exists() {
                        let _ = fs::remove_dir_all(&exefs_dir);
                    }
                    (self.log)(format!("  Program {index}: ExeFS"));
                    self.dump_partition(content, 0, &exefs_dir, base_content)?;
                    if !exefs_dir.join("main").is_file() {
                        return Err(format!(
                            "Missing ExeFS main in {}. Extraction is incomplete.",
                            target.display()
                        ));
                    }
                    state.completed_targets.push(exefs_key);
                    save_state(&self.output, &state)?;
                }

                let romfs_key = format!("game:{app_id:016X}:prog:{index}:romfs");
                let romfs_dir = target.join("romfs");
                if state.completed_targets.contains(&romfs_key) && romfs_dir.is_dir() {
                    (self.log)(format!(
                        "  Program {index}: RomFS (already extracted, skipping)"
                    ));
                } else {
                    if romfs_dir.exists() {
                        let _ = fs::remove_dir_all(&romfs_dir);
                    }
                    (self.log)(format!("  Program {index}: RomFS (this can take a while)"));
                    self.dump_partition(content, 1, &romfs_dir, base_content)?;
                    state.completed_targets.push(romfs_key);
                    save_state(&self.output, &state)?;
                }
            }

            results.push(ExtractionEntry {
                title_id: format!("{app_id:016X}"),
                version: chosen.version,
                kind: "game",
                folder: Some(root.to_string_lossy().into_owned()),
                status: None,
            });
        }

        for dlc in titles.iter().filter(|t| t.kind == 0x82) {
            let mut root = self.output.clone();
            if bases.len() > 1 {
                root = root.join(format!("{:016X}", dlc.application_id));
            }
            root = root.join("DLC").join(format!("{:016X}", dlc.title_id));

            let contents: Vec<&Content> = dlc.contents.iter().filter(|c| c.kind == 2).collect();
            if contents.is_empty() {
                (self.log)(format!(
                    "DLC {:016X}: no Data NCA; entitlement only, no RomFS to extract.",
                    dlc.title_id
                ));
                results.push(ExtractionEntry {
                    title_id: format!("{:016X}", dlc.title_id),
                    version: dlc.version,
                    kind: "dlc",
                    folder: None,
                    status: Some("no extractable filesystem"),
                });
                continue;
            }

            (self.log)(format!("Extracting DLC {:016X}", dlc.title_id));
            for content in &contents {
                let target = if contents.len() == 1 {
                    root.clone()
                } else {
                    root.join(format!("content-{}", content.index))
                };
                let dlc_key = format!("dlc:{:016X}:content:{}", dlc.title_id, content.index);
                let romfs_dir = target.join("romfs");
                if state.completed_targets.contains(&dlc_key) && romfs_dir.is_dir() {
                    (self.log)(format!(
                        "  DLC {:016X} content {}: already extracted, skipping",
                        dlc.title_id, content.index
                    ));
                } else {
                    if romfs_dir.exists() {
                        let _ = fs::remove_dir_all(&romfs_dir);
                    }
                    self.dump_partition(content, 0, &romfs_dir, None)?;
                    state.completed_targets.push(dlc_key);
                    save_state(&self.output, &state)?;
                }
            }

            results.push(ExtractionEntry {
                title_id: format!("{:016X}", dlc.title_id),
                version: dlc.version,
                kind: "dlc",
                folder: Some(root.to_string_lossy().into_owned()),
                status: None,
            });
        }

        self.check_cancelled()?;
        if results.is_empty() {
            return Err("No base game or DLC content found.".to_string());
        }

        let manifest = serde_json::to_string_pretty(&results)
            .map_err(|e| format!("Failed to serialize extraction manifest: {e}"))?;
        fs::write(self.output.join("extraction.json"), manifest)
            .map_err(|e| format!("Failed to write extraction.json: {e}"))?;

        (self.progress)(ProgressEvent::indeterminate(
            "Finishing and removing temporary NCAs",
        ));
        // Only delete the unique working directory and checkpoint created by this invocation.
        let safe_work_dir =
            resolve_safe_work_dir(&self.output, &state.work_dir).ok_or_else(|| {
                "Refusing to remove working directory outside the output folder.".to_string()
            })?;
        fs::remove_dir_all(&safe_work_dir)
            .map_err(|e| format!("Failed to remove working directory: {e}"))?;
        let state_file = self.output.join(STATE_FILE_NAME);
        if state_file.is_file() {
            let _ = fs::remove_file(&state_file);
        }

        (self.log)(format!("Done. Files are in {}", self.output.display()));
        (self.progress)(ProgressEvent::determinate("Complete", 1, 1, "", 0));
        Ok(())
    }
}

fn collect_files_recursive(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = fs::read_dir(&current)
            .map_err(|e| format!("Failed to read directory {}: {e}", current.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("Failed to read entry: {e}"))?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn has_any_file(dir: &Path) -> bool {
    collect_files_recursive(dir)
        .map(|f| !f.is_empty())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    fn metadata(
        title_id: u64,
        kind: u8,
        content_id_hex: &str,
        version: u32,
        app_id: u64,
        index: u8,
    ) -> Vec<u8> {
        let extra: u16 = 16;
        let mut blob = vec![0u8; 32 + extra as usize + 56];
        blob[0..8].copy_from_slice(&title_id.to_le_bytes());
        blob[8..12].copy_from_slice(&version.to_le_bytes());
        blob[12] = kind;
        blob[14..16].copy_from_slice(&extra.to_le_bytes());
        blob[16..18].copy_from_slice(&1u16.to_le_bytes());
        blob[32..40].copy_from_slice(&app_id.to_le_bytes());
        let offset = 32 + extra as usize;
        let bytes = hex_decode(content_id_hex);
        blob[offset + 32..offset + 48].copy_from_slice(&bytes);
        blob[offset + 54] = if kind == 0x82 { 2 } else { 1 };
        blob[offset + 55] = index;
        blob
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    struct FakeRunner {
        calls: Vec<(Vec<String>, PathBuf)>,
        specs: HashMap<String, (Vec<u8>, String)>,
    }

    impl FakeRunner {
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                specs: HashMap::new(),
            }
        }

        fn add(
            &mut self,
            root: &Path,
            name: &str,
            title_id: u64,
            kind: u8,
            version: u32,
        ) -> PathBuf {
            let path = root.join(name);
            File::create(&path).unwrap();
            let number = self.specs.len() + 1;
            let content_id = format!("{number:032x}");
            let blob = metadata(title_id, kind, &content_id, version, 0x1000, 0);
            self.specs.insert(name.to_string(), (blob, content_id));
            path
        }
    }

    impl ToolRunner for FakeRunner {
        fn run(
            &mut self,
            _tool: &Path,
            _keys: &Path,
            _tickets: &[PathBuf],
            args: &[String],
            source: &Path,
            _partition: bool,
            cancelled: &Arc<AtomicBool>,
            _on_tick: &mut dyn FnMut(),
        ) -> Result<String, String> {
            if cancelled.load(Ordering::SeqCst) {
                return Err(
                    "Cancelled. Partial output and working files were retained.".to_string()
                );
            }
            self.calls.push((args.to_vec(), source.to_path_buf()));
            let source_name = source.file_name().unwrap().to_string_lossy().into_owned();
            let ext = source
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase());
            if args.iter().any(|a| a == "--fstree") {
                if matches!(ext.as_deref(), Some("nsp" | "nsz")) {
                    let (_, cid) = &self.specs[&source_name];
                    let data_ext = if ext.as_deref() == Some("nsz") {
                        "ncz"
                    } else {
                        "nca"
                    };
                    return Ok(format!(
                        "[PFS0/Tree]\n pfs:/\n  {cid}.{data_ext}\n  {cid}.cnmt.nca\n  {cid}.tik\n"
                    ));
                }
                if matches!(ext.as_deref(), Some("xci" | "xcz")) {
                    let (_, cid) = &self.specs[&source_name];
                    let data_ext = if ext.as_deref() == Some("xcz") {
                        "ncz"
                    } else {
                        "nca"
                    };
                    return Ok(format!(
                        "[PartitionFs/Tree]\n gamecard:/\n  update/\n   ignored_fw.nca\n  secure/\n   {cid}.{data_ext}\n   {cid}.cnmt.nca\n   {cid}.tik\n"
                    ));
                }
                let is_dlc = self
                    .specs
                    .values()
                    .any(|(blob, cid)| blob[12] == 0x82 && source_name == format!("{cid}.nca"));
                let zero_name = if is_dlc { "synthetic.bin" } else { "main" };
                return Ok(format!(
                    "[ContentArchive/Tree]\n program:/\n  0/\n   {zero_name}\n  1/\n   synthetic.bin\n"
                ));
            }
            let target = PathBuf::from(args.last().unwrap());
            fs::create_dir_all(&target).unwrap();
            if matches!(ext.as_deref(), Some("nsp" | "nsz" | "xci" | "xcz")) {
                let (blob, cid) = &self.specs[&source_name];
                if matches!(ext.as_deref(), Some("nsz" | "xcz")) {
                    // Build a minimal valid solid NCZ fixture (0x4000 header + NCZSECTN + zstd)
                    let mut ncz = vec![0u8; crate::ncz::NCA_HEADER_SIZE];
                    ncz.extend_from_slice(b"NCZSECTN");
                    ncz.extend_from_slice(&1u64.to_le_bytes());
                    ncz.extend_from_slice(&(crate::ncz::NCA_HEADER_SIZE as u64).to_le_bytes());
                    ncz.extend_from_slice(&64u64.to_le_bytes());
                    ncz.extend_from_slice(&1u64.to_le_bytes()); // plaintext
                    ncz.extend_from_slice(&0u64.to_le_bytes());
                    ncz.extend_from_slice(&[0u8; 16]);
                    ncz.extend_from_slice(&[0u8; 16]);
                    let comp = zstd::bulk::compress(&[0x55u8; 64], 1).unwrap();
                    ncz.extend_from_slice(&comp);
                    fs::write(target.join(format!("{cid}.ncz")), ncz).unwrap();
                } else {
                    File::create(target.join(format!("{cid}.nca"))).unwrap();
                }
                fs::write(target.join(format!("{cid}.cnmt.nca")), blob).unwrap();
                File::create(target.join(format!("{cid}.tik"))).unwrap();
            } else if source_name.ends_with(".cnmt.nca") {
                let bytes = fs::read(source).unwrap();
                fs::write(target.join("title.cnmt"), bytes).unwrap();
            } else {
                let fname = if target.file_name().and_then(|s| s.to_str()) == Some("exefs") {
                    "main"
                } else {
                    "synthetic.bin"
                };
                fs::write(target.join(fname), b"fixture").unwrap();
            }
            Ok(String::new())
        }
    }

    fn make_extractor(
        root: &Path,
        runner: FakeRunner,
    ) -> Extractor<FakeRunner, impl FnMut(String), impl FnMut(ProgressEvent)> {
        let tool = root.join("nstool");
        let keys = root.join("prod.keys");
        File::create(&tool).unwrap();
        File::create(&keys).unwrap();
        Extractor::new(
            tool,
            keys,
            root.join("out"),
            Arc::new(AtomicBool::new(false)),
            runner,
            |_| {},
            |_| {},
        )
    }

    #[test]
    fn test_base_update_and_dlc() {
        let tmp = tempfile::tempdir().unwrap();
        let mut runner = FakeRunner::new();
        let base = runner.add(tmp.path(), "base.nsp", 0x1000, 0x80, 0);
        let update = runner.add(tmp.path(), "update.nsp", 0x1800, 0x81, 2);
        let dlc = runner.add(tmp.path(), "dlc.nsp", 0x2001, 0x82, 0);
        let mut ext = make_extractor(tmp.path(), runner);
        ext.extract(&[update, dlc, base]).unwrap();

        assert!(ext.output.join("exefs/main").is_file());
        assert!(ext.output.join("romfs/synthetic.bin").is_file());
        assert!(
            ext.output
                .join("DLC/0000000000002001/romfs/synthetic.bin")
                .is_file()
        );
        let basenca_extracts = ext
            .runner
            .calls
            .iter()
            .filter(|(a, _)| a.iter().any(|x| x == "--basenca") && a.iter().any(|x| x == "-x"))
            .count();
        assert_eq!(basenca_extracts, 2);
        assert_eq!(ext.tickets.len(), 3);
        assert!(!ext.work.as_ref().unwrap().exists());
    }

    #[test]
    fn test_newest_update_selected() {
        let tmp = tempfile::tempdir().unwrap();
        let mut runner = FakeRunner::new();
        let base = runner.add(tmp.path(), "base.nsp", 0x1000, 0x80, 0);
        let new = runner.add(tmp.path(), "new.nsp", 0x1800, 0x81, 5);
        let old = runner.add(tmp.path(), "old.nsp", 0x1800, 0x81, 1);
        let mut ext = make_extractor(tmp.path(), runner);
        ext.extract(&[base, new, old]).unwrap();
        let used: Vec<String> = ext
            .runner
            .calls
            .iter()
            .filter(|(a, _)| a.iter().any(|x| x == "--basenca") && a.iter().any(|x| x == "-x"))
            .map(|(_, s)| s.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        let expected = format!("{:032x}.nca", 2);
        assert_eq!(used, vec![expected.clone(), expected]);
    }

    #[test]
    fn test_update_needs_base() {
        let tmp = tempfile::tempdir().unwrap();
        let mut runner = FakeRunner::new();
        let update = runner.add(tmp.path(), "update.nsp", 0x1800, 0x81, 0);
        let mut ext = make_extractor(tmp.path(), runner);
        let err = ext.extract(&[update]).unwrap_err();
        assert!(err.contains("base-game package"), "got: {err}");
        assert!(ext.work.as_ref().unwrap().exists());
    }

    #[test]
    fn test_dlc_only() {
        let tmp = tempfile::tempdir().unwrap();
        let mut runner = FakeRunner::new();
        let dlc = runner.add(tmp.path(), "dlc.nsp", 0x2001, 0x82, 0);
        let mut ext = make_extractor(tmp.path(), runner);
        ext.extract(&[dlc]).unwrap();
        assert!(!ext.output.join("exefs").exists());
        assert!(ext.output.join("DLC/0000000000002001/romfs").is_dir());
    }

    #[test]
    fn test_entitlement_only_dlc() {
        let tmp = tempfile::tempdir().unwrap();
        let mut runner = FakeRunner::new();
        let path = runner.add(tmp.path(), "dlc.nsp", 0x2001, 0x82, 0);
        let (blob, cid) = runner.specs.get_mut("dlc.nsp").unwrap();
        blob[16..18].copy_from_slice(&0u16.to_le_bytes());
        blob.truncate(48);
        let _ = cid;
        let mut ext = make_extractor(tmp.path(), runner);
        ext.extract(&[path]).unwrap();
        let manifest = fs::read_to_string(ext.output.join("extraction.json")).unwrap();
        assert!(manifest.contains("no extractable filesystem"));
    }

    #[test]
    fn test_zero_exit_unreadable_partition_is_failure() {
        let err = validate_nstool_output(
            Some(0),
            "[WARNING] NCA Partition 1 not readable.\n",
            "fake.nca",
            true,
        )
        .unwrap_err();
        assert!(err.contains("not readable"), "got: {err}");
    }

    #[test]
    fn test_nonempty_output_preserved() {
        let tmp = tempfile::tempdir().unwrap();
        let mut runner = FakeRunner::new();
        let base = runner.add(tmp.path(), "base.nsp", 0x1000, 0x80, 0);
        let mut ext = make_extractor(tmp.path(), runner);
        fs::create_dir_all(&ext.output).unwrap();
        let sentinel = ext.output.join("keep.txt");
        fs::write(&sentinel, "keep").unwrap();
        let err = ext.extract(&[base]).unwrap_err();
        assert!(err.contains("empty output"), "got: {err}");
        assert_eq!(fs::read_to_string(sentinel).unwrap(), "keep");
    }

    #[test]
    fn test_missing_and_truncated_cnmt_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("test.cnmt");
        let full = metadata(0x1000, 0x80, &"aa".repeat(16), 0, 0x1000, 0);
        fs::write(&path, &full).unwrap();
        let err = parse_cnmt(&path, &HashMap::new()).unwrap_err();
        assert!(err.contains("Missing content"), "got: {err}");

        fs::write(&path, &full[..full.len() - 1]).unwrap();
        let err = parse_cnmt(&path, &HashMap::new()).unwrap_err();
        assert!(err.contains("Truncated"), "got: {err}");
    }

    #[test]
    fn test_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let mut runner = FakeRunner::new();
        let base = runner.add(tmp.path(), "base.nsp", 0x1000, 0x80, 0);
        let mut ext = make_extractor(tmp.path(), runner);
        ext.cancelled.store(true, Ordering::SeqCst);
        let err = ext.extract(&[base]).unwrap_err();
        assert!(err.contains("Cancelled"), "got: {err}");
    }

    #[test]
    fn test_tree_files_and_validation() {
        let tree = "[NCA Header]\n  Content Type: Program\n[ContentArchive/Tree]\n program:/\n  0/\n   main\n   main.npdm\n  1/\n   DATA0.bin\n   a file with spaces.bin\n   patch4/\n    nested.bin\n[ContentArchive/Extract]\nSaving ignored.bin...\n";
        assert_eq!(
            tree_files(tree, Some("1")).unwrap(),
            vec![
                PathBuf::from("DATA0.bin"),
                PathBuf::from("a file with spaces.bin"),
                PathBuf::from("patch4/nested.bin"),
            ]
        );
        assert_eq!(
            tree_files(tree, Some("0")).unwrap(),
            vec![PathBuf::from("main"), PathBuf::from("main.npdm")]
        );
        let xci_tree = "[PartitionFs/Tree]\n gamecard:/\n  update/\n   fw.nca\n  secure/\n   game.nca\n   game.cnmt.nca\n";
        assert_eq!(
            tree_files(xci_tree, Some("secure")).unwrap(),
            vec![PathBuf::from("game.nca"), PathBuf::from("game.cnmt.nca")]
        );
        assert_eq!(
            tree_files(tree, None).unwrap().last().unwrap(),
            &PathBuf::from("1/patch4/nested.bin")
        );
        assert!(
            tree_files("No tree here", None)
                .unwrap_err()
                .contains("readable filesystem tree")
        );
        assert!(
            tree_files("[PFS0/Tree]\n pfs:/\n  ../\n   escaped.bin\n", None)
                .unwrap_err()
                .contains("unsafe")
        );
    }

    #[test]
    fn test_file_progress_and_percentage_rounding() {
        let tmp = tempfile::tempdir().unwrap();
        let mut events = Vec::new();
        let mut tracker = FileProgress::new(
            tmp.path().to_path_buf(),
            vec![PathBuf::from("a"), PathBuf::from("b")],
            "RomFS",
        );
        tracker.poll(&mut |e| events.push(e));
        assert_eq!(events.last().unwrap().completed, 0);
        fs::write(tmp.path().join("a"), b"1234").unwrap();
        tracker.poll(&mut |e| events.push(e));
        assert_eq!(events.last().unwrap().completed, 0);
        assert_eq!(events.last().unwrap().current_bytes, 4);
        fs::write(tmp.path().join("b"), b"12").unwrap();
        tracker.poll(&mut |e| events.push(e));
        assert_eq!(events.last().unwrap().completed, 1);
        assert_eq!(events.last().unwrap().current, "b");
        tracker.finish(&mut |e| events.push(e)).unwrap();
        assert_eq!(events.last().unwrap().completed, 2);

        let evt = ProgressEvent::determinate("RomFS", 19999, 20000, "large.bin", 1048576);
        assert_eq!(evt.percentage(), Some(99.9));
    }

    #[test]
    fn test_parse_nsp_paths_quoted_and_deduped() {
        let raw = "\"/tmp/base.nsp\"\n'/tmp/update.nsp'\n/tmp/base.nsp\n\n";
        let paths = parse_nsp_paths(raw);
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/tmp/base.nsp"),
                PathBuf::from("/tmp/update.nsp"),
            ]
        );
    }

    #[test]
    fn test_checkpoint_resume_detection() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let work = out.join("_nsp_work_test");
        fs::create_dir_all(&work).unwrap();

        let nsp_a = tmp.path().join("a.nsp");
        let nsp_b = tmp.path().join("b.nsp");
        fs::write(&nsp_a, b"game-a").unwrap();
        fs::write(&nsp_b, b"game-b").unwrap();

        // Non-empty folder without checkpoint -> None
        assert_eq!(
            check_resumable(&out, std::slice::from_ref(&nsp_a)),
            ResumeStatus::None
        );

        let state = ExtractionState {
            version: STATE_VERSION,
            work_dir: "_nsp_work_test".to_string(),
            inputs: fingerprint_inputs(std::slice::from_ref(&nsp_a)).unwrap(),
            unpacked_nsps: vec![1],
            completed_targets: vec![],
        };
        save_state(&out, &state).unwrap();

        // Matching inputs -> Resumable
        assert_eq!(
            check_resumable(&out, std::slice::from_ref(&nsp_a)),
            ResumeStatus::Resumable
        );
        // Different inputs -> DifferentInputs
        assert_eq!(
            check_resumable(&out, &[nsp_a.clone(), nsp_b.clone()]),
            ResumeStatus::DifferentInputs
        );
        // Missing work dir -> None
        fs::remove_dir_all(&work).unwrap();
        assert_eq!(check_resumable(&out, &[nsp_a]), ResumeStatus::None);
    }

    #[test]
    fn test_checkpoint_rejects_unsafe_work_dir_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let outside = tmp.path().join("important_outside");
        let sibling_non_work = out.join("not_a_work_dir");
        fs::create_dir_all(&out).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&sibling_non_work).unwrap();
        let sentinel = outside.join("keep.txt");
        fs::write(&sentinel, b"do not delete").unwrap();

        let nsp = tmp.path().join("game.nsp");
        fs::write(&nsp, b"nsp-data").unwrap();
        let inputs = fingerprint_inputs(std::slice::from_ref(&nsp)).unwrap();

        let malicious_work_dirs = [
            outside.to_string_lossy().into_owned(),
            "../important_outside".to_string(),
            "..\\important_outside".to_string(),
            ".".to_string(),
            "..".to_string(),
            "not_a_work_dir".to_string(),
            "_nsp_work_a/sub".to_string(),
            "_nsp_work_a\\sub".to_string(),
        ];

        for bad_wd in malicious_work_dirs {
            let state = ExtractionState {
                version: STATE_VERSION,
                work_dir: bad_wd.clone(),
                inputs: inputs.clone(),
                unpacked_nsps: vec![],
                completed_targets: vec![],
            };
            save_state(&out, &state).unwrap();
            assert_eq!(
                check_resumable(&out, std::slice::from_ref(&nsp)),
                ResumeStatus::None,
                "malicious work_dir {bad_wd:?} must not be resumable"
            );
            assert!(
                load_state(&out).is_none(),
                "load_state must reject malicious work_dir {bad_wd:?}"
            );
        }

        // Extractor must reject the non-empty folder instead of resuming or deleting `outside`.
        let mut runner = FakeRunner::new();
        let base = runner.add(tmp.path(), "base.nsp", 0x1000, 0x80, 0);
        let malicious = ExtractionState {
            version: STATE_VERSION,
            work_dir: outside.to_string_lossy().into_owned(),
            inputs: fingerprint_inputs(std::slice::from_ref(&base)).unwrap(),
            unpacked_nsps: vec![],
            completed_targets: vec![],
        };
        save_state(&out, &malicious).unwrap();

        let mut ext = make_extractor(tmp.path(), runner);
        let err = ext.extract(std::slice::from_ref(&base)).unwrap_err();
        assert!(err.contains("empty output"), "got: {err}");
        assert!(outside.is_dir());
        assert_eq!(fs::read(&sentinel).unwrap(), b"do not delete");
    }

    #[test]
    fn test_fingerprint_detects_same_size_same_second_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let work = out.join("_nsp_work_fp");
        fs::create_dir_all(&work).unwrap();

        let nsp = tmp.path().join("game.nsp");
        fs::write(&nsp, b"AAAA1111").unwrap();
        let fp1 = fingerprint_inputs(std::slice::from_ref(&nsp)).unwrap();

        let state = ExtractionState {
            version: STATE_VERSION,
            work_dir: "_nsp_work_fp".to_string(),
            inputs: fp1.clone(),
            unpacked_nsps: vec![],
            completed_targets: vec![],
        };
        save_state(&out, &state).unwrap();
        assert_eq!(
            check_resumable(&out, std::slice::from_ref(&nsp)),
            ResumeStatus::Resumable
        );

        // Overwrite immediately (same second, identical byte length, different content).
        fs::write(&nsp, b"BBBB2222").unwrap();
        let fp2 = fingerprint_inputs(std::slice::from_ref(&nsp)).unwrap();
        assert_eq!(fp1[0].size, fp2[0].size);
        assert_ne!(fp1[0].content_hash, fp2[0].content_hash);
        assert_eq!(
            check_resumable(&out, std::slice::from_ref(&nsp)),
            ResumeStatus::DifferentInputs
        );

        // Large file (> 3 * 64 KiB): changing middle or tail bytes must change content_hash.
        let large = tmp.path().join("large.nsp");
        let mut data = vec![0x11u8; 300 * 1024];
        fs::write(&large, &data).unwrap();
        let large_fp1 = fingerprint_inputs(std::slice::from_ref(&large)).unwrap();

        data[150 * 1024] ^= 0xFF;
        fs::write(&large, &data).unwrap();
        let large_fp2 = fingerprint_inputs(std::slice::from_ref(&large)).unwrap();
        assert_ne!(large_fp1[0].content_hash, large_fp2[0].content_hash);

        data[300 * 1024 - 1] ^= 0xFF;
        fs::write(&large, &data).unwrap();
        let large_fp3 = fingerprint_inputs(std::slice::from_ref(&large)).unwrap();
        assert_ne!(large_fp2[0].content_hash, large_fp3[0].content_hash);
    }

    #[test]
    fn test_save_state_atomic_replace_and_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let work = out.join("_nsp_work_atomic");
        fs::create_dir_all(&work).unwrap();

        let nsp = tmp.path().join("game.nsp");
        fs::write(&nsp, b"payload").unwrap();
        let inputs = fingerprint_inputs(std::slice::from_ref(&nsp)).unwrap();

        let state1 = ExtractionState {
            version: STATE_VERSION,
            work_dir: "_nsp_work_atomic".to_string(),
            inputs: inputs.clone(),
            unpacked_nsps: vec![],
            completed_targets: vec![],
        };
        save_state(&out, &state1).unwrap();

        let state2 = ExtractionState {
            version: STATE_VERSION,
            work_dir: "_nsp_work_atomic".to_string(),
            inputs,
            unpacked_nsps: vec![1],
            completed_targets: vec!["game:0000000000001000:prog:0:exefs".to_string()],
        };
        save_state(&out, &state2).unwrap();

        let loaded = load_state(&out).unwrap();
        assert_eq!(loaded.unpacked_nsps, vec![1]);
        assert_eq!(loaded.completed_targets.len(), 1);

        // No leftover temporary files in output directory.
        let mut names: Vec<String> = fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![STATE_FILE_NAME.to_string(), "_nsp_work_atomic".to_string()]
        );

        // Writing to a non-existent directory fails cleanly.
        let missing = tmp.path().join("does_not_exist");
        assert!(save_state(&missing, &state2).is_err());
    }

    #[test]
    fn test_classify_inputs_and_mixed_rejection() {
        assert_eq!(classify_inputs(&[]), InputBatchKind::Empty);
        assert_eq!(
            classify_inputs(&[
                PathBuf::from("a.nsp"),
                PathBuf::from("b.NSP"),
                PathBuf::from("c.nsz"),
                PathBuf::from("d.xci"),
                PathBuf::from("e.XCZ"),
            ]),
            InputBatchKind::SwitchPackages
        );
        assert_eq!(
            classify_inputs(&[PathBuf::from("a.nup"), PathBuf::from("b.NUP")]),
            InputBatchKind::NupOnly
        );
        assert_eq!(
            classify_inputs(&[PathBuf::from("a.nsp"), PathBuf::from("b.nup")]),
            InputBatchKind::Mixed
        );
        assert_eq!(
            classify_inputs(&[PathBuf::from("a.xci"), PathBuf::from("b.nup")]),
            InputBatchKind::Mixed
        );
        assert_eq!(
            classify_inputs(&[PathBuf::from("a.zip")]),
            InputBatchKind::Unsupported
        );

        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let nsp = tmp.path().join("game.nsp");
        let nup = tmp.path().join("game.nup");
        fs::write(&nsp, b"nsp").unwrap();
        fs::write(&nup, b"nup").unwrap();

        let mut extractor = Extractor::new(
            tmp.path().join("missing_nstool"),
            tmp.path().join("missing_prod.keys"),
            out,
            Arc::new(AtomicBool::new(false)),
            RealRunner,
            |_| {},
            |_| {},
        );
        let err = extractor.extract(&[nsp, nup]).unwrap_err();
        assert!(err.contains("Cannot mix .nup"));
    }

    #[test]
    fn test_xci_base_with_nsz_update_and_xcz_dlc() {
        let tmp = tempfile::tempdir().unwrap();
        let mut runner = FakeRunner::new();
        let base = runner.add(tmp.path(), "base.xci", 0x1000, 0x80, 0);
        let update = runner.add(tmp.path(), "update.nsz", 0x1800, 0x81, 2);
        let dlc = runner.add(tmp.path(), "dlc.xcz", 0x2001, 0x82, 0);
        let mut ext = make_extractor(tmp.path(), runner);
        ext.extract(&[base, update, dlc]).unwrap();

        assert!(ext.output.join("exefs/main").is_file());
        assert!(ext.output.join("romfs/synthetic.bin").is_file());
        assert!(
            ext.output
                .join("DLC/0000000000002001/romfs/synthetic.bin")
                .is_file()
        );
        // Verify XCI and XCZ used -x /secure
        let secure_calls = ext
            .runner
            .calls
            .iter()
            .filter(|(a, _)| a.iter().any(|x| x == "/secure"))
            .count();
        assert_eq!(secure_calls, 2);
    }

    #[test]
    fn test_key_generation_detection_and_hints() {
        let nstool_out = "[NCA Header]\n  Format Type:     NCA3\n  Key Generation:  22\n  SdkAddon Ver.:   22.2.0\n[WARNING] NCA Partition 0 not readable. (AES-CTR Key was not determined)\n";
        assert_eq!(parse_nca_key_generation(nstool_out), Some(22));
        assert_eq!(
            parse_max_key_generation_from_keys_str(
                "master_key_00 = 00\nmaster_key_12 = 12\nkey_area_key_application_12 = 12\n"
            ),
            Some(19)
        );

        let tmp = tempfile::tempdir().unwrap();
        let old_keys = tmp.path().join("old_prod.keys");
        fs::write(&old_keys, "master_key_12 = 00\n").unwrap();
        let err_old = validate_nstool_output_with_keys(
            Some(0),
            nstool_out,
            "meta.cnmt.nca",
            true,
            Some(&old_keys),
        )
        .unwrap_err();
        assert!(
            err_old.contains("Key Generation 19 (master_key_12)"),
            "got: {err_old}"
        );
        assert!(
            err_old.contains("Key Generation 22 (master_key_15)"),
            "got: {err_old}"
        );
        assert!(err_old.contains("Update prod.keys"), "got: {err_old}");

        let new_keys = tmp.path().join("new_prod.keys");
        fs::write(&new_keys, "master_key_16 = 00\n").unwrap();
        let err_new = validate_nstool_output_with_keys(
            Some(0),
            nstool_out,
            "prog.nca",
            true,
            Some(&new_keys),
        )
        .unwrap_err();
        assert!(err_new.contains("present in prod.keys"), "got: {err_new}");
        assert!(err_new.contains("title ticket (.tik)"), "got: {err_new}");
    }
}
