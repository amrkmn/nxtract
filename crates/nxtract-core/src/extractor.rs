use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::switch::io::{chk, hex_lower};

pub const STATE_FILE_NAME: &str = ".nxtract-state.json";
pub const STATE_VERSION: u32 = 3;
const SAMPLE: u64 = 64 * 1024;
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

fn fingerprint_content(path: &Path, size: u64) -> Result<String, String> {
    let mut file = File::open(path).map_err(|err| format!("open {}: {err}", path.display()))?;
    let (mut hasher, mut buf) = (Sha256::new(), vec![0u8; SAMPLE as usize]);
    if size <= SAMPLE * 3 {
        loop {
            let read_len = file.read(&mut buf).map_err(|err| format!("read: {err}"))?;
            if read_len == 0 {
                break;
            }
            hasher.update(&buf[..read_len]);
        }
    } else {
        for offset in [0, (size - SAMPLE) / 2, size - SAMPLE] {
            file.seek(SeekFrom::Start(offset))
                .and_then(|_| file.read_exact(&mut buf))
                .map_err(|err| format!("fingerprint: {err}"))?;
            hasher.update(&buf);
        }
    }
    Ok(hex_lower(&hasher.finalize()))
}

pub fn fingerprint_inputs(inputs: &[PathBuf]) -> Result<Vec<InputFingerprint>, String> {
    inputs
        .iter()
        .map(|path| {
            let meta =
                fs::metadata(path).map_err(|err| format!("stat {}: {err}", path.display()))?;
            let (modified_secs, modified_nanos) = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map_or((0, 0), |dur| (dur.as_secs(), dur.subsec_nanos()));
            let size = meta.len();
            let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
            Ok(InputFingerprint {
                path: canonical.to_string_lossy().into_owned(),
                size,
                modified_secs,
                modified_nanos,
                content_hash: fingerprint_content(path, size)?,
            })
        })
        .collect()
}

pub(crate) fn resolve_safe_work_dir(output: &Path, name: &str) -> Option<PathBuf> {
    if !name.starts_with("_nsp_work")
        || name.chars().any(|ch| matches!(ch, '/' | '\\' | ':' | '\0'))
    {
        return None;
    }
    let mut comps = Path::new(name).components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return None;
    }
    let candidate = output.join(name);
    let meta = fs::symlink_metadata(&candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return None;
    }
    let (canon_out, canon_cand) = (
        fs::canonicalize(output).ok()?,
        fs::canonicalize(&candidate).ok()?,
    );
    (canon_cand != canon_out && canon_cand.starts_with(&canon_out)).then_some(candidate)
}

pub(crate) fn load_state(output: &Path) -> Option<ExtractionState> {
    let state: ExtractionState =
        serde_json::from_str(&fs::read_to_string(output.join(STATE_FILE_NAME)).ok()?).ok()?;
    if state.version != STATE_VERSION {
        return None;
    }
    if !state.work_dir.is_empty() {
        resolve_safe_work_dir(output, &state.work_dir)?;
    }
    Some(state)
}

pub(crate) fn save_state(output: &Path, state: &ExtractionState) -> Result<(), String> {
    let raw =
        serde_json::to_string_pretty(state).map_err(|err| format!("serialize state: {err}"))?;
    let mut tmp =
        tempfile::NamedTempFile::new_in(output).map_err(|err| format!("tmp state: {err}"))?;
    tmp.write_all(raw.as_bytes())
        .and_then(|_| tmp.flush())
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|err| format!("write state: {err}"))?;
    tmp.persist(output.join(STATE_FILE_NAME))
        .map_err(|err| format!("persist state: {}", err.error))?;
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
        Ok(fingerprints) if fingerprints == state.inputs => ResumeStatus::Resumable,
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
        done: u64,
        total: u64,
        current: impl Into<String>,
    ) -> Self {
        Self {
            stage: stage.into(),
            completed: 0,
            total: None,
            current: current.into(),
            current_bytes: done,
            byte_progress: Some((done, total)),
        }
    }
    pub fn percentage(&self) -> Option<f64> {
        let (num, den) = match self.byte_progress {
            Some((_, 0)) => return None,
            Some((d, t)) => (d, t),
            None => match self.total? {
                0 => return Some(100.0),
                t => (self.completed as u64, t as u64),
            },
        };
        if num >= den {
            return Some(100.0);
        }
        Some(((1000.0 * num as f64) / den as f64).floor() / 10.0)
    }
}

pub fn detect_prod_keys() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".switch/prod.keys"));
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
    for base in [dirs::config_dir(), dirs::data_dir()].into_iter().flatten() {
        for sub in [
            "Ryujinx/system/prod.keys",
            "yuzu/keys/prod.keys",
            "suyu/keys/prod.keys",
            "eden/keys/prod.keys",
        ] {
            candidates.push(base.join(sub));
        }
    }
    candidates.into_iter().find(|path| path.is_file())
}

pub fn expand_user_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim().trim_matches(['"', '\'']);
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    if trimmed == "~"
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

fn has_ext(path: &Path, ext: &str) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

pub fn is_nsp_path(p: &Path) -> bool {
    has_ext(p, "nsp")
}
pub fn is_nsz_path(p: &Path) -> bool {
    has_ext(p, "nsz")
}
pub fn is_xci_path(p: &Path) -> bool {
    has_ext(p, "xci")
}
pub fn is_xcz_path(p: &Path) -> bool {
    has_ext(p, "xcz")
}
pub fn is_xci_container_path(p: &Path) -> bool {
    is_xci_path(p) || is_xcz_path(p)
}
pub fn is_switch_package_path(p: &Path) -> bool {
    is_nsp_path(p) || is_nsz_path(p) || is_xci_container_path(p)
}
pub fn is_nup_path(p: &Path) -> bool {
    has_ext(p, "nup")
}
pub fn is_nx_path(p: &Path) -> bool {
    has_ext(p, "nx")
}

pub fn classify_inputs(inputs: &[PathBuf]) -> InputBatchKind {
    if inputs.is_empty() {
        return InputBatchKind::Empty;
    }
    let (mut sw, mut nup, mut nx) = (false, false, false);
    for p in inputs {
        if is_switch_package_path(p) {
            sw = true;
        } else if is_nup_path(p) {
            nup = true;
        } else if is_nx_path(p) {
            nx = true;
        } else {
            return InputBatchKind::Unsupported;
        }
    }
    match (sw, nup, nx) {
        (true, false, false) => InputBatchKind::SwitchPackages,
        (false, true, false) => InputBatchKind::NupOnly,
        (false, false, true) => InputBatchKind::NxOnly,
        _ => InputBatchKind::Mixed,
    }
}

pub fn parse_nsp_paths(raw: &str) -> Vec<PathBuf> {
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let p = expand_user_path(line);
        if seen.insert(p.clone()) {
            out.push(p);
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
    chk(
        (0x80..=0x82).contains(&kind),
        &format!("Unsupported title metadata type 0x{kind:02X} in {name}"),
    )?;
    let application_id = cnmt
        .application_id
        .ok_or_else(|| format!("Missing application ID: {name}"))?;
    let mut contents = Vec::new();
    for entry in &cnmt.contents {
        let content_kind = entry.content_type.as_u8();
        if content_kind == 1 || content_kind == 2 {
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
        if !selected
            .get(&title.title_id)
            .is_some_and(|existing| existing.version >= title.version)
        {
            selected.insert(title.title_id, title);
        }
    }
    selected.into_values().collect()
}

pub fn parse_max_key_generation_from_keys_str(raw: &str) -> Option<u32> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(['#', ';']))
        .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim()))
        .filter_map(|k| {
            k.strip_prefix("master_key_")
                .or_else(|| k.strip_prefix("key_area_key_application_"))
        })
        .filter_map(|hx| u32::from_str_radix(hx, 16).ok())
        .max()
        .map(|i| i.saturating_add(1))
}

pub fn max_key_generation_in_keys(keys_path: &Path) -> Option<u32> {
    parse_max_key_generation_from_keys_str(&fs::read_to_string(keys_path).ok()?)
}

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
                Err("Choose at least one .nsp, .nsz, .xci, .xcz, .nup, or .nx file.".into())
            }
            InputBatchKind::Mixed => {
                Err("Cannot mix .nsp/.nsz/.xci/.xcz, .nup, and .nx files in one run.".into())
            }
            InputBatchKind::Unsupported => {
                Err("All inputs must be .nsp, .nsz, .xci, .xcz, .nup, or .nx files.".into())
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
    fn test_classify_progress_paths_and_keys() {
        assert_eq!(classify_inputs(&[]), InputBatchKind::Empty);
        assert_eq!(
            classify_inputs(&["g.nsp".into(), "u.nsz".into()]),
            InputBatchKind::SwitchPackages
        );
        assert_eq!(classify_inputs(&["g.nup".into()]), InputBatchKind::NupOnly);
        assert_eq!(classify_inputs(&["g.nx".into()]), InputBatchKind::NxOnly);
        assert_eq!(
            classify_inputs(&["g.nsp".into(), "g.nup".into()]),
            InputBatchKind::Mixed
        );
        assert_eq!(
            classify_inputs(&["g.nup".into(), "g.nx".into()]),
            InputBatchKind::Mixed
        );
        assert_eq!(
            classify_inputs(&["g.nsp".into(), "g.nx".into()]),
            InputBatchKind::Mixed
        );
        assert_eq!(
            classify_inputs(&["a.txt".into()]),
            InputBatchKind::Unsupported
        );

        assert_eq!(
            ProgressEvent::determinate("R", 1, 3, "a", 10).percentage(),
            Some(33.3)
        );
        assert_eq!(ProgressEvent::indeterminate("W").percentage(), None);
        assert_eq!(
            ProgressEvent::bytes("D", 256, 1024, "a").percentage(),
            Some(25.0)
        );
        assert_eq!(
            ProgressEvent::bytes("D", 1500, 1000, "a").percentage(),
            Some(100.0)
        );
        assert_eq!(ProgressEvent::bytes("D", 0, 0, "").percentage(), None);
        assert_eq!(
            parse_nsp_paths("\n \"/tmp/a.nsp\" \n '/tmp/b.xci' \n /tmp/a.nsp \n"),
            vec![PathBuf::from("/tmp/a.nsp"), PathBuf::from("/tmp/b.xci")]
        );
        assert_eq!(
            parse_max_key_generation_from_keys_str("# c\nmaster_key_00 = 00\nmaster_key_12 = 12\n"),
            Some(19)
        );

        let t = |ver| Title {
            title_id: 1,
            version: ver,
            kind: 0x81,
            application_id: 0,
            contents: vec![],
        };
        assert_eq!(newest(vec![t(65536), t(131072)])[0].version, 131072);
    }

    #[test]
    fn test_cnmt_checkpoint_and_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let cnmt = tmp.path().join("t.cnmt");
        assert!(parse_cnmt(&cnmt, &HashMap::new()).is_err());
        fs::write(&cnmt, [0u8; 8]).unwrap();
        assert!(parse_cnmt(&cnmt, &HashMap::new()).is_err());

        let (inp, out) = (tmp.path().join("g.nsp"), tmp.path().join("out"));
        fs::write(&inp, b"AAAA").unwrap();
        fs::create_dir_all(&out).unwrap();
        let fp1 = fingerprint_inputs(std::slice::from_ref(&inp)).unwrap();
        let st = ExtractionState {
            version: STATE_VERSION,
            work_dir: String::new(),
            inputs: fp1.clone(),
            unpacked_nsps: vec![],
            completed_targets: vec!["x".into()],
        };
        save_state(&out, &st).unwrap();
        assert_eq!(
            check_resumable(&out, std::slice::from_ref(&inp)),
            ResumeStatus::Resumable
        );

        fs::write(&inp, b"BBBB").unwrap();
        assert_ne!(fingerprint_inputs(std::slice::from_ref(&inp)).unwrap(), fp1);

        save_state(
            &out,
            &ExtractionState {
                work_dir: "../escape".into(),
                ..st
            },
        )
        .unwrap();
        assert_eq!(check_resumable(&out, &[inp]), ResumeStatus::None);
    }
}
