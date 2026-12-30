use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const STATE_FILE_NAME: &str = ".nxtract-state.json";
pub const STATE_VERSION: u32 = 3;
const FINGERPRINT_SAMPLE_BYTES: u64 = 64 * 1024;

pub const APP_NAME: &str = "NXtract";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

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

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn fingerprint_file_content(path: &Path, size: u64) -> Result<String, String> {
    let mut file = File::open(path)
        .map_err(|e| format!("Failed to open {} for fingerprinting: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; FINGERPRINT_SAMPLE_BYTES as usize];

    if size <= FINGERPRINT_SAMPLE_BYTES * 3 {
        loop {
            let n = file.read(&mut buf).map_err(|e| {
                format!("Failed to read {} for fingerprinting: {e}", path.display())
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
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
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.contains('\0')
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

#[derive(Debug, Clone)]
pub struct ProgressEvent {
    pub stage: String,
    pub completed: usize,
    pub total: Option<usize>,
    pub current: String,
    pub current_bytes: u64,
    /// When `Some((done, total))`, progress represents byte counts rather than files.
    pub byte_progress: Option<(u64, u64)>,
}

impl ProgressEvent {
    pub fn indeterminate(stage: impl Into<String>) -> Self {
        Self {
            stage: stage.into(),
            completed: 0,
            total: None,
            current: String::new(),
            current_bytes: 0,
            byte_progress: None,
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
            byte_progress: None,
        }
    }

    pub fn bytes(
        stage: impl Into<String>,
        completed_bytes: u64,
        total_bytes: u64,
        current: impl Into<String>,
    ) -> Self {
        Self {
            stage: stage.into(),
            completed: 0,
            total: None,
            current: current.into(),
            current_bytes: completed_bytes,
            byte_progress: Some((completed_bytes, total_bytes)),
        }
    }

    pub fn percentage(&self) -> Option<f64> {
        if let Some((done, total)) = self.byte_progress {
            if total == 0 {
                return None;
            }
            if done >= total {
                return Some(100.0);
            }
            let raw = 100.0 * (done as f64) / (total as f64);
            return Some((raw * 10.0).floor() / 10.0);
        }
        let total = self.total?;
        if total == 0 {
            return Some(100.0);
        }
        if self.completed >= total {
            return Some(100.0);
        }
        let raw = 100.0 * (self.completed as f64) / (total as f64);
        Some((raw * 10.0).floor() / 10.0)
    }
}

pub fn detect_prod_keys() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".switch").join("prod.keys"));
    }
    if let Some(appimage) = std::env::var_os("APPIMAGE")
        && let Some(dir) = PathBuf::from(appimage).parent()
    {
        candidates.push(dir.join("prod.keys"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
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
    NxOnly,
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

pub fn is_nx_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("nx"))
        .unwrap_or(false)
}

pub fn classify_inputs(inputs: &[PathBuf]) -> InputBatchKind {
    if inputs.is_empty() {
        return InputBatchKind::Empty;
    }
    let mut has_switch_pkg = false;
    let mut has_nup = false;
    let mut has_nx = false;
    for path in inputs {
        if is_switch_package_path(path) {
            has_switch_pkg = true;
        } else if is_nup_path(path) {
            has_nup = true;
        } else if is_nx_path(path) {
            has_nx = true;
        } else {
            return InputBatchKind::Unsupported;
        }
    }
    match (has_switch_pkg, has_nup, has_nx) {
        (true, false, false) => InputBatchKind::SwitchPackages,
        (false, true, false) => InputBatchKind::NupOnly,
        (false, false, true) => InputBatchKind::NxOnly,
        (false, false, false) => InputBatchKind::Empty,
        _ => InputBatchKind::Mixed,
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

/// Pure-Rust Switch package (`.nsp`, `.nsz`, `.xci`, `.xcz`), `.nup`, and `.nx` extractor.
pub struct Extractor<L: FnMut(String), P: FnMut(ProgressEvent)> {
    pub keys: PathBuf,
    pub output: PathBuf,
    pub cancelled: Arc<AtomicBool>,
    log: L,
    progress: P,
}

impl<L: FnMut(String), P: FnMut(ProgressEvent)> Extractor<L, P> {
    pub fn new(
        keys: PathBuf,
        output: PathBuf,
        cancelled: Arc<AtomicBool>,
        log: L,
        progress: P,
    ) -> Self {
        Self {
            keys,
            output,
            cancelled,
            log,
            progress,
        }
    }

    pub fn extract(&mut self, inputs: &[PathBuf]) -> Result<(), String> {
        match classify_inputs(inputs) {
            InputBatchKind::Empty => {
                Err("Choose at least one .nsp, .nsz, .xci, .xcz, .nup, or .nx file.".to_string())
            }
            InputBatchKind::Mixed => Err(
                "Cannot mix .nsp/.nsz/.xci/.xcz, .nup, and .nx files in the same extraction run. Extract them separately."
                    .to_string(),
            ),
            InputBatchKind::Unsupported => {
                Err("All inputs must be .nsp, .nsz, .xci, .xcz, .nup, or .nx files.".to_string())
            }
            InputBatchKind::NupOnly => crate::nup::extract_nups(
                inputs,
                &self.output,
                true,
                &self.cancelled,
                &mut self.log,
                &mut self.progress,
            ),
            InputBatchKind::NxOnly => crate::nx::extract_nx_archives(
                inputs,
                &self.output,
                true,
                &self.cancelled,
                &mut self.log,
                &mut self.progress,
            ),
            InputBatchKind::SwitchPackages => {
                crate::switch::extract::extract_switch_packages_native(
                    inputs,
                    &self.keys,
                    &self.output,
                    self.cancelled.clone(),
                    &mut self.log,
                    &mut self.progress,
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_inputs_and_mixed_rejection() {
        assert_eq!(classify_inputs(&[]), InputBatchKind::Empty);
        assert_eq!(
            classify_inputs(&[PathBuf::from("game.nsp"), PathBuf::from("upd.nsz")]),
            InputBatchKind::SwitchPackages
        );
        assert_eq!(
            classify_inputs(&[PathBuf::from("game.nup")]),
            InputBatchKind::NupOnly
        );
        assert_eq!(
            classify_inputs(&[PathBuf::from("game.nx")]),
            InputBatchKind::NxOnly
        );
        assert_eq!(
            classify_inputs(&[PathBuf::from("game.nsp"), PathBuf::from("game.nup")]),
            InputBatchKind::Mixed
        );
        assert_eq!(
            classify_inputs(&[PathBuf::from("game.nup"), PathBuf::from("game.nx")]),
            InputBatchKind::Mixed
        );
        assert_eq!(
            classify_inputs(&[PathBuf::from("game.nsp"), PathBuf::from("game.nx")]),
            InputBatchKind::Mixed
        );
        assert_eq!(
            classify_inputs(&[PathBuf::from("readme.txt")]),
            InputBatchKind::Unsupported
        );
    }

    #[test]
    fn test_file_progress_and_percentage_rounding() {
        let ev = ProgressEvent {
            stage: "RomFS".into(),
            completed: 1,
            total: Some(3),
            current: "a.bin".into(),
            current_bytes: 10,
            byte_progress: None,
        };
        assert_eq!(ev.percentage(), Some(33.3));
        assert_eq!(ProgressEvent::indeterminate("Working").percentage(), None);
        let byte_ev = ProgressEvent::bytes("Decompressing NCZ", 256, 1024, "a.ncz");
        assert_eq!(byte_ev.percentage(), Some(25.0));
        assert_eq!(byte_ev.byte_progress, Some((256, 1024)));
        let overflow_ev = ProgressEvent::bytes("Decompressing NCZ", 1500, 1000, "a.ncz");
        assert_eq!(overflow_ev.percentage(), Some(100.0));
        let zero_byte_ev = ProgressEvent::bytes("Decompressing NCZ", 0, 0, "");
        assert_eq!(zero_byte_ev.percentage(), None);
    }

    #[test]
    fn test_parse_nsp_paths_quoted_and_deduped() {
        let raw = "\n  \"/tmp/a.nsp\" \n '/tmp/b.xci' \n /tmp/a.nsp \n";
        let paths = parse_nsp_paths(raw);
        assert_eq!(
            paths,
            vec![PathBuf::from("/tmp/a.nsp"), PathBuf::from("/tmp/b.xci")]
        );
    }

    #[test]
    fn test_missing_and_truncated_cnmt_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("test.cnmt");
        assert!(parse_cnmt(&path, &HashMap::new()).is_err());
        fs::write(&path, [0u8; 8]).unwrap();
        assert!(parse_cnmt(&path, &HashMap::new()).is_err());
    }

    #[test]
    fn test_key_generation_parsing() {
        let raw = "# comment\nmaster_key_00 = 00\nmaster_key_12 = 12\n";
        assert_eq!(parse_max_key_generation_from_keys_str(raw), Some(19));
    }

    #[test]
    fn test_checkpoint_resume_and_safe_work_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let input = tmp.path().join("game.nsp");
        let out = tmp.path().join("out");
        fs::write(&input, b"fake-nsp-payload").unwrap();
        fs::create_dir_all(&out).unwrap();

        let fp = fingerprint_inputs(std::slice::from_ref(&input)).unwrap();
        let state = ExtractionState {
            version: STATE_VERSION,
            work_dir: String::new(),
            inputs: fp,
            unpacked_nsps: Vec::new(),
            completed_targets: vec!["game:0100:prog:0:exefs".into()],
        };
        save_state(&out, &state).unwrap();
        assert_eq!(
            check_resumable(&out, std::slice::from_ref(&input)),
            ResumeStatus::Resumable
        );

        // Unsafe traversal work_dir must be rejected.
        let bad = ExtractionState {
            work_dir: "../escape".into(),
            ..state
        };
        save_state(&out, &bad).unwrap();
        assert_eq!(check_resumable(&out, &[input]), ResumeStatus::None);
    }

    #[test]
    fn test_fingerprint_detects_same_size_content_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("a.nsp");
        fs::write(&p, b"AAAA").unwrap();
        let fp1 = fingerprint_inputs(std::slice::from_ref(&p)).unwrap();
        fs::write(&p, b"BBBB").unwrap();
        let fp2 = fingerprint_inputs(std::slice::from_ref(&p)).unwrap();
        assert_ne!(fp1, fp2);
    }

    #[test]
    fn test_newest_update_selected() {
        let t1 = Title {
            title_id: 1,
            version: 65536,
            kind: 0x81,
            application_id: 0,
            contents: Vec::new(),
        };
        let t2 = Title {
            title_id: 1,
            version: 131072,
            kind: 0x81,
            application_id: 0,
            contents: Vec::new(),
        };
        let picked = newest(vec![t1, t2]);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].version, 131072);
    }
}
