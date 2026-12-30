use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::extractor::{
    ExtractionState, ProgressEvent, STATE_FILE_NAME, STATE_VERSION, fingerprint_inputs, load_state,
    resolve_safe_work_dir, save_state,
};
use crate::ncz::{decompress_ncz_reader, peek_ncz_decompressed_size};
use crate::nup::format_size;
use crate::switch::cnmt::{Cnmt, ContentMetaType, ContentType};
use crate::switch::io::SubReader;
use crate::switch::keys::KeySet;
use crate::switch::nacp::Nacp;
use crate::switch::nca::{EncryptionType, FsType, Nca};
use crate::switch::pfs::Pfs0;
use crate::switch::romfs::extract_romfs_entries_parallel_with_callback;
use crate::switch::ticket::TitleKeyStore;
use crate::switch::xci::Xci;
use crate::switch::{FormatKind, detect_format};

const PARALLEL_ROMFS_MIN_FILES: usize = 4;
const PARALLEL_ROMFS_MIN_BYTES: u64 = 1024 * 1024;
const VERBOSE_FILE_LIMIT: usize = 32;
const NCZ_PROGRESS_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, PartialEq, Eq)]
enum NczJobPhase {
    Queued,
    Decompressing,
    Done,
}

enum NczWorkerMsg {
    Progress(ProgressEvent),
    Log(String),
}

struct NczJobProgress {
    name: String,
    phase: NczJobPhase,
    decomp_done: u64,
    decomp_total: u64,
}

impl NczJobProgress {
    fn active_summary(&self) -> Option<String> {
        match self.phase {
            NczJobPhase::Decompressing => {
                let total = self.decomp_total.max(self.decomp_done).max(1);
                let pct = (self.decomp_done.saturating_mul(100))
                    .checked_div(total)
                    .unwrap_or(0)
                    .min(100);
                Some(format!("{} ({pct}%)", self.name))
            }
            NczJobPhase::Queued | NczJobPhase::Done => None,
        }
    }
}

struct NczProgressState {
    jobs: Vec<NczJobProgress>,
}

impl NczProgressState {
    fn new(jobs: Vec<(String, u64)>) -> Self {
        Self {
            jobs: jobs
                .into_iter()
                .map(|(name, compressed_len)| NczJobProgress {
                    name,
                    phase: NczJobPhase::Queued,
                    decomp_done: 0,
                    decomp_total: compressed_len,
                })
                .collect(),
        }
    }

    fn snapshot(&self) -> ProgressEvent {
        let total_jobs = self.jobs.len();
        let done_jobs = self
            .jobs
            .iter()
            .filter(|j| j.phase == NczJobPhase::Done)
            .count();
        let active_summaries: Vec<String> = self
            .jobs
            .iter()
            .filter_map(NczJobProgress::active_summary)
            .collect();
        let current = active_summaries.join(" · ");
        let current_job_num = done_jobs.saturating_add(1).min(total_jobs);
        let decomp_done = self
            .jobs
            .iter()
            .fold(0u64, |acc, j| acc.saturating_add(j.decomp_done));
        let decomp_total = self.jobs.iter().fold(0u64, |acc, j| {
            acc.saturating_add(j.decomp_total.max(j.decomp_done))
        });
        let stage = if total_jobs > 1 {
            format!("Decompressing NCZ ({current_job_num}/{total_jobs})")
        } else {
            "Decompressing NCZ".to_string()
        };
        ProgressEvent::bytes(stage, decomp_done, decomp_total, current)
    }
}

struct PartitionLogState {
    label: String,
    total_files: usize,
    total_bytes: u64,
    next_percent_milestone: usize,
    verbose_files: bool,
}

impl PartitionLogState {
    fn start<L: FnMut(String)>(
        label: impl Into<String>,
        total_files: usize,
        total_bytes: u64,
        note: Option<&str>,
        log: &mut L,
    ) -> Self {
        let label = label.into();
        let note_suffix = note.map(|n| format!(", {n}")).unwrap_or_default();
        log(format!(
            "  [{label}] {total_files} {} ({}{note_suffix})",
            if total_files == 1 { "file" } else { "files" },
            format_size(total_bytes),
        ));
        Self {
            label,
            total_files,
            total_bytes,
            next_percent_milestone: 10,
            verbose_files: total_files <= VERBOSE_FILE_LIMIT,
        }
    }

    fn on_file<L: FnMut(String)>(
        &mut self,
        rel_path: &str,
        file_size: u64,
        done_files: usize,
        done_bytes: u64,
        log: &mut L,
    ) {
        if self.verbose_files {
            let normalized = rel_path.replace('\\', "/");
            let size_desc = if file_size == 0 {
                "empty, 0 B".to_string()
            } else {
                format_size(file_size)
            };
            log(format!("    {}/{normalized} ({size_desc})", self.label));
        } else if let Some(pct) = (done_files * 100).checked_div(self.total_files)
            && pct >= self.next_percent_milestone
            && self.next_percent_milestone < 100
        {
            log(format!(
                "  [{}] {}% · {} / {} files ({} / {})",
                self.label,
                pct,
                done_files,
                self.total_files,
                format_size(done_bytes),
                format_size(self.total_bytes),
            ));
            self.next_percent_milestone = ((pct / 10) + 1) * 10;
        }
    }

    fn finish<L: FnMut(String)>(&self, done_files: usize, done_bytes: u64, log: &mut L) {
        if !self.verbose_files && self.total_files > 0 {
            log(format!(
                "  [{}] done · {} files ({})",
                self.label,
                done_files,
                format_size(done_bytes),
            ));
        }
    }
}

fn container_label(path: &Path, kind: FormatKind) -> &'static str {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("nsz") {
            return "NSZ";
        }
        if ext.eq_ignore_ascii_case("xcz") {
            return "XCZ";
        }
        if ext.eq_ignore_ascii_case("nsp") {
            return "NSP";
        }
        if ext.eq_ignore_ascii_case("xci") {
            return "XCI";
        }
    }
    match kind {
        FormatKind::Pfs0 => "NSP",
        FormatKind::Xci => "XCI",
        other => other.label(),
    }
}

fn read_control_nacp(
    cnmt: &Cnmt,
    nca_sources: &HashMap<String, NcaSource>,
    keyset: &KeySet,
    title_keys: &TitleKeyStore,
) -> Option<Nacp> {
    let cid = cnmt
        .contents
        .iter()
        .find(|c| c.content_type == ContentType::Control)
        .map(|c| c.content_id_hex())?;
    let src = nca_sources.get(&cid)?;
    let mut nca = Nca::open(src.open().ok()?, keyset, title_keys).ok()?;
    let mut romfs = nca.open_romfs_section(0).ok()?;
    let idx = romfs.files().iter().position(|f| {
        f.rel_path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("control.nacp"))
    })?;
    let mut sub = romfs.open_file(idx).ok()?;
    let mut buf = Vec::new();
    sub.read_to_end(&mut buf).ok()?;
    Nacp::parse(&buf).ok()
}

fn format_nacp_meta_suffix(nacp: Option<&Nacp>) -> String {
    let Some(nacp) = nacp else {
        return String::new();
    };
    let mut parts = Vec::new();
    if let Some((name, _)) = nacp.primary_title()
        && !name.is_empty()
    {
        parts.push(name.to_string());
    }
    if !nacp.display_version.is_empty() {
        let dv = &nacp.display_version;
        if dv.starts_with('v') || dv.starts_with('V') {
            parts.push(dv.clone());
        } else {
            parts.push(format!("v{dv}"));
        }
    }
    if let Some((_, publisher)) = nacp.primary_title()
        && !publisher.is_empty()
    {
        parts.push(publisher.to_string());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" · {}", parts.join(" · "))
    }
}

#[derive(Serialize)]
struct NativeExtractionEntry {
    title_id: String,
    version: u32,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
}

/// Location of a content NCA: either a zero-copy byte range inside an `.nsp`/`.xci`,
/// or a standalone file on disk (e.g. a decompressed `.ncz` temp file).
#[derive(Debug, Clone)]
enum NcaSource {
    Slice {
        container_path: PathBuf,
        offset: u64,
        len: u64,
    },
    File(PathBuf),
}

impl NcaSource {
    fn open(&self) -> Result<SubReader<File>, String> {
        match self {
            Self::Slice {
                container_path,
                offset,
                len,
            } => {
                let file = File::open(container_path)
                    .map_err(|e| format!("Failed to open {}: {e}", container_path.display()))?;
                SubReader::new(file, *offset, *len).map_err(|e| {
                    format!("Failed to slice NCA in {}: {e}", container_path.display())
                })
            }
            Self::File(path) => {
                let file = File::open(path)
                    .map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
                let len = file
                    .metadata()
                    .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?
                    .len();
                SubReader::new(file, 0, len)
                    .map_err(|e| format!("Failed to open {}: {e}", path.display()))
            }
        }
    }
}

fn nca_content_id_from_name(name: &str) -> Option<(String, bool)> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".cnmt.nca") || lower.ends_with(".cnmt.ncz") {
        return None;
    }
    if let Some(stem) = lower.strip_suffix(".nca") {
        Some((stem.to_string(), false))
    } else {
        lower
            .strip_suffix(".ncz")
            .map(|stem| (stem.to_string(), true))
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_standalone_romfs<L: FnMut(String), P: FnMut(ProgressEvent)>(
    src: &NcaSource,
    sec_idx: usize,
    keyset: &KeySet,
    title_keys: &TitleKeyStore,
    romfs_dir: &Path,
    stage: &str,
    part_label: &str,
    cancelled: &AtomicBool,
    log: &mut L,
    progress: &mut P,
) -> Result<(usize, u64), String> {
    let mut nca = Nca::open(src.open()?, keyset, title_keys)?;
    let comp_table = nca.read_compression_table(sec_idx)?;
    let mut romfs = nca.open_romfs_section(sec_idx)?;
    let total_files = romfs.files().len();
    let total_bytes = romfs.total_bytes();
    let mut part = PartitionLogState::start(part_label, total_files, total_bytes, None, log);
    let (done_files, done_bytes) =
        if total_files >= PARALLEL_ROMFS_MIN_FILES && total_bytes >= PARALLEL_ROMFS_MIN_BYTES {
            let dirs = romfs.dirs().to_vec();
            let files = romfs.files().to_vec();
            drop(romfs);
            drop(nca);
            extract_romfs_entries_parallel_with_callback(
                &dirs,
                &files,
                romfs_dir,
                stage,
                || {
                    let worker_nca = Nca::open(src.open()?, keyset, title_keys)?;
                    worker_nca.into_section_data_reader(sec_idx, comp_table.clone())
                },
                cancelled,
                progress,
                &mut |rel, sz, done, bytes| part.on_file(rel, sz, done, bytes, log),
            )?
        } else {
            romfs.extract_all_with_callback(
                romfs_dir,
                stage,
                cancelled,
                progress,
                &mut |rel, sz, done, bytes| part.on_file(rel, sz, done, bytes, log),
            )?
        };
    part.finish(done_files, done_bytes, log);
    Ok((done_files, done_bytes))
}

#[allow(clippy::too_many_arguments)]
fn extract_patched_romfs<L: FnMut(String), P: FnMut(ProgressEvent)>(
    patch_src: &NcaSource,
    patch_idx: usize,
    base_src: &NcaSource,
    base_idx: usize,
    keyset: &KeySet,
    title_keys: &TitleKeyStore,
    romfs_dir: &Path,
    stage: &str,
    part_label: &str,
    cancelled: &AtomicBool,
    log: &mut L,
    progress: &mut P,
) -> Result<(usize, u64), String> {
    let mut patch_nca = Nca::open(patch_src.open()?, keyset, title_keys)?;
    let (relocation, subsection) = patch_nca.read_bktr_tables(patch_idx)?;
    let mut base_nca = Nca::open(base_src.open()?, keyset, title_keys)?;
    let comp_table = patch_nca.read_patched_compression_table(
        patch_idx,
        &mut base_nca,
        base_idx,
        relocation.clone(),
        subsection.clone(),
    )?;

    let (dirs, files, total_bytes) = {
        let romfs = patch_nca.open_patched_romfs_section(patch_idx, &mut base_nca, base_idx)?;
        (
            romfs.dirs().to_vec(),
            romfs.files().to_vec(),
            romfs.total_bytes(),
        )
    };
    drop(base_nca);
    drop(patch_nca);

    let mut part = PartitionLogState::start(
        part_label,
        files.len(),
        total_bytes,
        Some("BKTR patched"),
        log,
    );
    let (done_files, done_bytes) =
        if files.len() >= PARALLEL_ROMFS_MIN_FILES && total_bytes >= PARALLEL_ROMFS_MIN_BYTES {
            extract_romfs_entries_parallel_with_callback(
                &dirs,
                &files,
                romfs_dir,
                stage,
                || {
                    let w_patch = Nca::open(patch_src.open()?, keyset, title_keys)?;
                    let w_base = Nca::open(base_src.open()?, keyset, title_keys)?;
                    w_patch.into_patched_romfs_data(
                        patch_idx,
                        w_base,
                        base_idx,
                        relocation.clone(),
                        subsection.clone(),
                        comp_table.clone(),
                    )
                },
                cancelled,
                progress,
                &mut |rel, sz, done, bytes| part.on_file(rel, sz, done, bytes, log),
            )?
        } else {
            let mut p_nca = Nca::open(patch_src.open()?, keyset, title_keys)?;
            let mut b_nca = Nca::open(base_src.open()?, keyset, title_keys)?;
            let mut romfs = p_nca.open_patched_romfs_section(patch_idx, &mut b_nca, base_idx)?;
            romfs.extract_all_with_callback(
                romfs_dir,
                stage,
                cancelled,
                progress,
                &mut |rel, sz, done, bytes| part.on_file(rel, sz, done, bytes, log),
            )?
        };
    part.finish(done_files, done_bytes, log);
    Ok((done_files, done_bytes))
}

/// Pure-Rust streaming extraction for `.nsp`, `.nsz`, `.xci`, and `.xcz` packages.
///
/// - Streams `.nsp` and `.xci` NCAs directly from their containers (zero temp NCA copies).
/// - Uses multi-threaded RomFS extraction and parallel `.ncz` decompression.
/// - Supports `STATE_VERSION = 3` atomic checkpointing and resume.
pub fn extract_switch_packages_native<L, P>(
    inputs: &[PathBuf],
    keys_path: &Path,
    out_dir: &Path,
    cancelled: Arc<AtomicBool>,
    log: &mut L,
    progress: &mut P,
) -> Result<(), String>
where
    L: FnMut(String),
    P: FnMut(ProgressEvent),
{
    if inputs.is_empty() {
        return Err("Choose at least one .nsp, .nsz, .xci, or .xcz file.".to_string());
    }
    if cancelled.load(Ordering::SeqCst) {
        return Err("Extraction cancelled.".to_string());
    }
    for path in std::iter::once(keys_path).chain(inputs.iter().map(PathBuf::as_path)) {
        if !path.is_file() {
            return Err(format!("File not found: {}", path.display()));
        }
    }

    let fingerprints = fingerprint_inputs(inputs)?;
    let mut resumed_state: Option<ExtractionState> = None;

    if out_dir.exists() {
        if !out_dir.is_dir() {
            return Err("Choose a new or empty output folder to avoid mixing dumps.".to_string());
        }
        let mut entries =
            fs::read_dir(out_dir).map_err(|e| format!("Failed to inspect output folder: {e}"))?;
        if entries.next().is_some() {
            if let Some(existing) = load_state(out_dir) {
                if existing.inputs == fingerprints {
                    resumed_state = Some(existing);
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

    fs::create_dir_all(out_dir).map_err(|e| format!("Failed to create output folder: {e}"))?;

    let mut state = if let Some(existing) = resumed_state {
        log("Resuming previous extraction from checkpoint.".to_string());
        existing
    } else {
        let fresh = ExtractionState {
            version: STATE_VERSION,
            work_dir: String::new(),
            inputs: fingerprints,
            unpacked_nsps: Vec::new(),
            completed_targets: Vec::new(),
        };
        save_state(out_dir, &fresh)?;
        fresh
    };

    let keyset = KeySet::from_file(keys_path)?;
    let mut title_keys = TitleKeyStore::from_keyset(&keyset);
    let mut nca_sources: HashMap<String, NcaSource> = HashMap::new();
    let mut cnmt_sources: Vec<(String, NcaSource)> = Vec::new();
    let mut pending_ncz: Vec<(String, PathBuf, u64, u64)> = Vec::new();

    // Pass 1: Index all containers, load tickets, and collect .cnmt.nca + content NCAs.
    let total_inputs = inputs.len();
    let total_input_bytes: u64 = inputs
        .iter()
        .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
        .sum();
    if total_inputs > 1 {
        log(format!(
            "[Switch] {total_inputs} containers ({}, streaming)",
            format_size(total_input_bytes)
        ));
    }
    for (input_idx, input) in inputs.iter().enumerate() {
        if cancelled.load(Ordering::SeqCst) {
            return Err("Cancelled. Partial output was retained for resume.".to_string());
        }
        let file_name = input
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| input.display().to_string());
        let file_size = fs::metadata(input).map(|m| m.len()).unwrap_or(0);
        let mut file =
            File::open(input).map_err(|e| format!("Failed to open {}: {e}", input.display()))?;
        let kind = detect_format(&mut file)
            .map_err(|e| format!("Failed to detect format of {}: {e}", input.display()))?;
        let label = container_label(input, kind);
        if total_inputs == 1 {
            log(format!(
                "[{label}] {file_name} ({}, streaming)",
                format_size(file_size)
            ));
        } else {
            log(format!(
                "  [{}/{}] {label} · {file_name} ({})",
                input_idx + 1,
                total_inputs,
                format_size(file_size)
            ));
        }

        match kind {
            FormatKind::Pfs0 => {
                let mut pfs = Pfs0::open(file)?;
                let entries = pfs.entries().to_vec();
                for (idx, entry) in entries.iter().enumerate() {
                    let lower = entry.name.to_ascii_lowercase();
                    if lower.ends_with(".tik") {
                        let mut sub = pfs.open_index(idx)?;
                        let mut buf = Vec::new();
                        sub.read_to_end(&mut buf)
                            .map_err(|e| format!("Failed to read {}: {e}", entry.name))?;
                        title_keys.add_ticket_bytes(&buf, &keyset)?;
                    } else if lower.ends_with(".cnmt.nca") {
                        cnmt_sources.push((
                            entry.name.clone(),
                            NcaSource::Slice {
                                container_path: input.clone(),
                                offset: entry.abs_offset,
                                len: entry.size,
                            },
                        ));
                    } else if let Some((cid, is_ncz)) = nca_content_id_from_name(&entry.name) {
                        if is_ncz {
                            pending_ncz.push((cid, input.clone(), entry.abs_offset, entry.size));
                        } else {
                            nca_sources.insert(
                                cid,
                                NcaSource::Slice {
                                    container_path: input.clone(),
                                    offset: entry.abs_offset,
                                    len: entry.size,
                                },
                            );
                        }
                    }
                }
            }
            FormatKind::Xci => {
                let mut xci = Xci::open(file)?;
                let root_offset = xci.header().root_hfs0_offset;
                let secure_entry = xci
                    .root_entries()
                    .iter()
                    .find(|e| e.name == "secure")
                    .cloned()
                    .ok_or_else(|| format!("XCI {} has no secure partition", input.display()))?;
                let secure_abs_base = root_offset
                    .checked_add(secure_entry.abs_offset)
                    .ok_or_else(|| "XCI secure partition offset overflow".to_string())?;
                let mut secure = xci.partition("secure")?;
                let entries = secure.entries().to_vec();
                for (idx, entry) in entries.iter().enumerate() {
                    let abs_offset = secure_abs_base
                        .checked_add(entry.abs_offset)
                        .ok_or_else(|| format!("XCI entry {:?} offset overflow", entry.name))?;
                    let lower = entry.name.to_ascii_lowercase();
                    if lower.ends_with(".tik") {
                        let mut sub = secure.open_index(idx)?;
                        let mut buf = Vec::new();
                        sub.read_to_end(&mut buf)
                            .map_err(|e| format!("Failed to read {}: {e}", entry.name))?;
                        title_keys.add_ticket_bytes(&buf, &keyset)?;
                    } else if lower.ends_with(".cnmt.nca") {
                        cnmt_sources.push((
                            entry.name.clone(),
                            NcaSource::Slice {
                                container_path: input.clone(),
                                offset: abs_offset,
                                len: entry.size,
                            },
                        ));
                    } else if let Some((cid, is_ncz)) = nca_content_id_from_name(&entry.name) {
                        if is_ncz {
                            pending_ncz.push((cid, input.clone(), abs_offset, entry.size));
                        } else {
                            nca_sources.insert(
                                cid,
                                NcaSource::Slice {
                                    container_path: input.clone(),
                                    offset: abs_offset,
                                    len: entry.size,
                                },
                            );
                        }
                    }
                }
            }
            other => {
                return Err(format!(
                    "Unsupported container format ({}) for {}",
                    other.label(),
                    input.display()
                ));
            }
        }
    }

    if cnmt_sources.is_empty() {
        return Err("No .cnmt.nca metadata found in input packages.".to_string());
    }

    // Pass 2: Decrypt and parse all .cnmt.nca files in memory (early keygen check).
    progress(ProgressEvent::indeterminate("Reading metadata…"));
    let mut raw_titles: Vec<Cnmt> = Vec::new();
    for (name, src) in &cnmt_sources {
        let sub = src.open()?;
        let mut nca = Nca::open(sub, &keyset, &title_keys)
            .map_err(|e| format!("Failed to open {name}: {e}"))?;
        let cnmt = nca
            .read_cnmt()
            .map_err(|e| format!("Failed to read CNMT from {name}: {e}"))?;
        if matches!(
            cnmt.meta_type,
            ContentMetaType::Application | ContentMetaType::Patch | ContentMetaType::AddOnContent
        ) {
            raw_titles.push(cnmt);
        }
    }

    // Keep newest version per title_id.
    let mut newest_map: BTreeMap<u64, Cnmt> = BTreeMap::new();
    for cnmt in raw_titles {
        match newest_map.get(&cnmt.title_id) {
            Some(existing) if existing.version >= cnmt.version => {}
            _ => {
                newest_map.insert(cnmt.title_id, cnmt);
            }
        }
    }
    let titles: Vec<Cnmt> = newest_map.into_values().collect();

    let bases: BTreeMap<u64, &Cnmt> = titles
        .iter()
        .filter(|t| t.meta_type == ContentMetaType::Application)
        .map(|t| (t.title_id, t))
        .collect();
    let mut patches: HashMap<u64, &Cnmt> = HashMap::new();
    for patch in titles
        .iter()
        .filter(|t| t.meta_type == ContentMetaType::Patch)
    {
        let app_id = patch
            .application_id
            .ok_or_else(|| format!("Patch {:016X} missing application_id", patch.title_id))?;
        if !bases.contains_key(&app_id) {
            return Err(format!(
                "Update {:016X} requires base game {:016X}.",
                patch.title_id, app_id
            ));
        }
        patches.insert(app_id, patch);
    }

    let dlcs: Vec<&Cnmt> = titles
        .iter()
        .filter(|t| t.meta_type == ContentMetaType::AddOnContent)
        .collect();

    // Best-effort Control NACP lookup for game titles (title name, display version, publisher).
    let mut base_nacps: HashMap<u64, Nacp> = HashMap::new();
    for (&app_id, &base) in &bases {
        let nacp = patches
            .get(&app_id)
            .and_then(|p| read_control_nacp(p, &nca_sources, &keyset, &title_keys))
            .or_else(|| read_control_nacp(base, &nca_sources, &keyset, &title_keys));
        if let Some(n) = nacp {
            base_nacps.insert(app_id, n);
        }
    }

    // Emit NUP-style metadata summary for all discovered titles.
    let total_plan_titles = bases.len() + dlcs.len();
    let mut kind_parts = Vec::new();
    if !bases.is_empty() {
        kind_parts.push(format!(
            "{} {}",
            bases.len(),
            if bases.len() == 1 { "game" } else { "games" }
        ));
    }
    if !dlcs.is_empty() {
        kind_parts.push(format!(
            "{} {}",
            dlcs.len(),
            if dlcs.len() == 1 { "DLC" } else { "DLCs" }
        ));
    }
    let total_ncas = nca_sources.len() + pending_ncz.len();
    log(format!(
        "[Switch] Metadata verified · {} {} ({}), {} {}",
        total_plan_titles,
        if total_plan_titles == 1 {
            "title"
        } else {
            "titles"
        },
        kind_parts.join(", "),
        total_ncas,
        if total_ncas == 1 { "NCA" } else { "NCAs" }
    ));
    let mut plan_idx = 0usize;
    for (&app_id, &base) in &bases {
        plan_idx += 1;
        let patch = patches.get(&app_id).copied();
        let chosen_ver = patch.map_or(base.version, |p| p.version);
        let root = if bases.len() > 1 {
            out_dir.join(format!("{app_id:016X}"))
        } else {
            out_dir.to_path_buf()
        };
        let meta_suffix = format_nacp_meta_suffix(base_nacps.get(&app_id));
        let flag_suffix = if patch.is_some() { " [updated]" } else { "" };
        log(format!(
            "  [Title {plan_idx}/{total_plan_titles}] Base {app_id:016X} v{chosen_ver}{meta_suffix}{flag_suffix} -> {}",
            root.display()
        ));
    }
    for &dlc in &dlcs {
        plan_idx += 1;
        let mut root = out_dir.to_path_buf();
        if bases.len() > 1
            && let Some(app_id) = dlc.application_id
        {
            root = root.join(format!("{app_id:016X}"));
        }
        root = root.join("DLC").join(format!("{:016X}", dlc.title_id));
        log(format!(
            "  [Title {plan_idx}/{total_plan_titles}] DLC {:016X} v{} -> {}",
            dlc.title_id,
            dlc.version,
            root.display()
        ));
    }

    // Pass 3: Decompress needed .ncz files in parallel into a persistent _nsp_work_* dir (for resume).
    let mut work_dir_path: Option<PathBuf> = if !state.work_dir.is_empty() {
        resolve_safe_work_dir(out_dir, &state.work_dir)
    } else {
        None
    };

    if !pending_ncz.is_empty() {
        let needed_ids: HashSet<String> = titles
            .iter()
            .flat_map(|t| t.contents.iter())
            .filter(|c| matches!(c.content_type, ContentType::Program | ContentType::Data))
            .map(|c| c.content_id_hex())
            .collect();

        let to_decompress: Vec<_> = pending_ncz
            .into_iter()
            .filter(|(cid, _, _, _)| needed_ids.contains(cid))
            .collect();

        if !to_decompress.is_empty() {
            let wd = if let Some(existing) = work_dir_path.clone() {
                existing
            } else {
                let created = tempfile::Builder::new()
                    .prefix("_nsp_work_")
                    .tempdir_in(out_dir)
                    .map_err(|e| format!("Failed to create working directory for NCZ: {e}"))?
                    .keep();
                let wd_name = created
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "_nsp_work".to_string());
                state.work_dir = wd_name;
                save_state(out_dir, &state)?;
                work_dir_path = Some(created.clone());
                created
            };

            let mut cid_roles: HashMap<String, &'static str> = HashMap::new();
            for t in &titles {
                let role = match t.meta_type {
                    ContentMetaType::Application => "Base",
                    ContentMetaType::Patch => "Update",
                    ContentMetaType::AddOnContent => "DLC",
                    _ => "Content",
                };
                for c in &t.contents {
                    if matches!(c.content_type, ContentType::Program | ContentType::Data) {
                        cid_roles.entry(c.content_id_hex()).or_insert(role);
                    }
                }
            }

            let mut jobs = Vec::new();
            for (cid, container_path, offset, len) in to_decompress {
                let nca_path = wd.join(format!("{cid}.nca"));
                let done_key = format!("ncz:{cid}");
                if state.completed_targets.contains(&done_key) && nca_path.is_file() {
                    log(format!("Skipping already-decompressed {cid}.ncz"));
                    nca_sources.insert(cid, NcaSource::File(nca_path));
                } else {
                    let role = cid_roles.get(&cid).copied().unwrap_or("Content");
                    jobs.push((cid, role, container_path, offset, len, nca_path, done_key));
                }
            }

            if !jobs.is_empty() {
                let mut role_counts: HashMap<&'static str, usize> = HashMap::new();
                for (_, role, _, _, _, _, _) in &jobs {
                    *role_counts.entry(*role).or_insert(0) += 1;
                }
                let display_names: Vec<String> = jobs
                    .iter()
                    .map(|(cid, role, _, _, _, _, _)| {
                        if role_counts.get(role).copied().unwrap_or(0) > 1 {
                            format!("{role} {}", &cid[..cid.len().min(8)])
                        } else {
                            (*role).to_string()
                        }
                    })
                    .collect();

                let ncz_workers = std::thread::available_parallelism()
                    .map(usize::from)
                    .unwrap_or(2)
                    .saturating_sub(2)
                    .clamp(1, 2)
                    .min(jobs.len());
                if jobs.len() > 1 {
                    log(format!(
                        "[NCZ] Decompressing {} files ({ncz_workers} parallel)",
                        jobs.len()
                    ));
                }
                let next_job = AtomicUsize::new(0);
                let aborted = AtomicBool::new(false);
                let first_err: Mutex<Option<String>> = Mutex::new(None);
                let completed_keys: Mutex<Vec<(String, PathBuf, String)>> = Mutex::new(Vec::new());
                let initial_totals: Vec<(String, u64)> = jobs
                    .iter()
                    .zip(&display_names)
                    .map(|((_, _, container_path, offset, len, _, _), label)| {
                        let estimated = File::open(container_path)
                            .ok()
                            .and_then(|file| SubReader::new(file, *offset, *len).ok())
                            .and_then(|sub| peek_ncz_decompressed_size(sub, Some(*len)).ok())
                            .unwrap_or(*len);
                        (label.clone(), estimated)
                    })
                    .collect();
                let prog_state = Mutex::new(NczProgressState::new(initial_totals));
                progress(prog_state.lock().unwrap().snapshot());

                std::thread::scope(|scope| {
                    let (msg_tx, msg_rx) = mpsc::channel::<NczWorkerMsg>();
                    for _ in 0..ncz_workers {
                        let cancelled = cancelled.clone();
                        let jobs_ref = &jobs;
                        let next_job_ref = &next_job;
                        let aborted_ref = &aborted;
                        let first_err_ref = &first_err;
                        let completed_ref = &completed_keys;
                        let prog_state_ref = &prog_state;
                        let msg_tx = msg_tx.clone();
                        scope.spawn(move || {
                            loop {
                                if cancelled.load(Ordering::SeqCst)
                                    || aborted_ref.load(Ordering::SeqCst)
                                {
                                    if cancelled.load(Ordering::SeqCst) {
                                        let mut g = first_err_ref.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some("Extraction cancelled.".to_string());
                                        }
                                    }
                                    return;
                                }
                                let idx = next_job_ref.fetch_add(1, Ordering::Relaxed);
                                if idx >= jobs_ref.len() {
                                    return;
                                }
                                let (cid, role, container_path, offset, len, nca_path, done_key) =
                                    &jobs_ref[idx];
                                let _ = msg_tx.send(NczWorkerMsg::Log(format!(
                                    "  Decompressing {role} ({cid}.ncz, {})...",
                                    format_size(*len)
                                )));
                                let res: Result<(), String> = (|| {
                                    let file = File::open(container_path).map_err(|e| {
                                        format!("Failed to open {}: {e}", container_path.display())
                                    })?;
                                    let sub = SubReader::new(file, *offset, *len)
                                        .map_err(|e| format!("Failed to slice {cid}.ncz: {e}"))?;
                                    {
                                        let ev = {
                                            let mut st = prog_state_ref.lock().unwrap();
                                            st.jobs[idx].phase = NczJobPhase::Decompressing;
                                            st.snapshot()
                                        };
                                        let _ = msg_tx.send(NczWorkerMsg::Progress(ev));
                                    }

                                    let mut last_emit = Instant::now();
                                    let out_size = decompress_ncz_reader(
                                        sub,
                                        Some(*len),
                                        nca_path,
                                        &cancelled,
                                        |done, total| {
                                            if last_emit.elapsed() >= NCZ_PROGRESS_INTERVAL {
                                                let ev = {
                                                    let mut st = prog_state_ref.lock().unwrap();
                                                    st.jobs[idx].decomp_done = done;
                                                    st.jobs[idx].decomp_total = total.max(done);
                                                    st.snapshot()
                                                };
                                                let _ = msg_tx.send(NczWorkerMsg::Progress(ev));
                                                last_emit = Instant::now();
                                            }
                                        },
                                    )?;
                                    let ev = {
                                        let mut st = prog_state_ref.lock().unwrap();
                                        st.jobs[idx].phase = NczJobPhase::Done;
                                        st.jobs[idx].decomp_done = out_size;
                                        st.jobs[idx].decomp_total = out_size;
                                        st.snapshot()
                                    };
                                    let _ = msg_tx.send(NczWorkerMsg::Progress(ev));
                                    let _ = msg_tx.send(NczWorkerMsg::Log(format!(
                                        "  Decompressed {role} ({cid}.ncz) -> {}",
                                        format_size(out_size)
                                    )));
                                    Ok(())
                                })();
                                match res {
                                    Ok(()) => {
                                        completed_ref.lock().unwrap().push((
                                            cid.clone(),
                                            nca_path.clone(),
                                            done_key.clone(),
                                        ));
                                    }
                                    Err(e) => {
                                        aborted_ref.store(true, Ordering::SeqCst);
                                        let mut g = first_err_ref.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some(e);
                                        }
                                        return;
                                    }
                                }
                            }
                        });
                    }
                    drop(msg_tx);
                    for msg in msg_rx {
                        match msg {
                            NczWorkerMsg::Progress(ev) => progress(ev),
                            NczWorkerMsg::Log(line) => log(line),
                        }
                    }
                });

                for (cid, nca_path, done_key) in completed_keys.into_inner().unwrap() {
                    nca_sources.insert(cid, NcaSource::File(nca_path));
                    state.completed_targets.push(done_key);
                }
                save_state(out_dir, &state)?;

                if let Some(err) = first_err.into_inner().unwrap() {
                    return Err(err);
                }
            }
        }
    }

    // Pass 4: Extract Base (+ Update via BKTR) Programs.
    let mut results: Vec<NativeExtractionEntry> = Vec::new();
    let mut grand_files = 0usize;
    let mut grand_bytes = 0u64;
    for (&app_id, &base) in &bases {
        let patch = patches.get(&app_id).copied();
        let root = if bases.len() > 1 {
            out_dir.join(format!("{app_id:016X}"))
        } else {
            out_dir.to_path_buf()
        };

        let base_progs: BTreeMap<u8, String> = base
            .contents
            .iter()
            .filter(|c| c.content_type == ContentType::Program)
            .map(|c| (c.id_offset, c.content_id_hex()))
            .collect();
        let patch_progs: BTreeMap<u8, String> = patch
            .map(|p| {
                p.contents
                    .iter()
                    .filter(|c| c.content_type == ContentType::Program)
                    .map(|c| (c.id_offset, c.content_id_hex()))
                    .collect()
            })
            .unwrap_or_default();

        if base_progs.is_empty() {
            return Err(format!("Base {app_id:016X} has no Program NCA."));
        }
        if patch_progs.keys().any(|k| !base_progs.contains_key(k)) {
            return Err("Update includes a program without matching base content.".to_string());
        }

        let chosen_ver = patch.map_or(base.version, |p| p.version);
        let title_suffix = base_nacps
            .get(&app_id)
            .and_then(|n| n.primary_title())
            .map(|(name, _)| format!(" ({name})"))
            .unwrap_or_default();
        let flag_suffix = if patch.is_some() { " [updated]" } else { "" };
        log(format!(
            "Extracting Base {app_id:016X} v{chosen_ver}{title_suffix}{flag_suffix} -> {}",
            root.display()
        ));

        let multi_prog = base_progs.len() > 1;
        for (&index, base_cid) in &base_progs {
            let target = if index == 0 {
                root.clone()
            } else {
                root.join("programs").join(index.to_string())
            };
            let patch_cid = patch_progs.get(&index);
            let active_cid = patch_cid.unwrap_or(base_cid);
            let active_src = nca_sources
                .get(active_cid)
                .ok_or_else(|| format!("Missing Program NCA {active_cid}.nca"))?;

            let mut active_nca = Nca::open(active_src.open()?, &keyset, &title_keys)?;
            let has_exefs = active_nca
                .header()
                .fs_headers
                .first()
                .and_then(|h| h.as_ref())
                .is_some_and(|h| h.fs_type == FsType::PartitionFs);
            let sec1_info = active_nca
                .header()
                .fs_headers
                .get(1)
                .and_then(|h| h.as_ref())
                .cloned();

            let exefs_label = if multi_prog {
                format!("program {index} / exefs")
            } else {
                "exefs".to_string()
            };
            let romfs_label = if multi_prog {
                format!("program {index} / romfs")
            } else {
                "romfs".to_string()
            };

            // Section 0: ExeFS (PFS0)
            if has_exefs {
                let exefs_key = format!("game:{app_id:016X}:prog:{index}:exefs");
                let exefs_dir = target.join("exefs");
                if state.completed_targets.contains(&exefs_key) && exefs_dir.join("main").is_file()
                {
                    log(format!("  [{exefs_label}] already extracted, skipping"));
                } else {
                    if exefs_dir.exists() {
                        let _ = fs::remove_dir_all(&exefs_dir);
                    }
                    let mut exefs = active_nca.open_pfs0_section(0)?;
                    let exefs_files = exefs.entries().len();
                    let exefs_bytes: u64 = exefs.entries().iter().map(|e| e.size).sum();
                    progress(ProgressEvent::bytes(
                        "Extracting ExeFS…",
                        0,
                        exefs_bytes,
                        String::new(),
                    ));
                    let mut part = PartitionLogState::start(
                        &exefs_label,
                        exefs_files,
                        exefs_bytes,
                        None,
                        log,
                    );
                    let (done_files, done_bytes) = exefs.extract_all_with_callback(
                        &exefs_dir,
                        &cancelled,
                        &mut |name, sz, done, bytes| {
                            progress(ProgressEvent::bytes(
                                "Extracting ExeFS…",
                                bytes,
                                exefs_bytes.max(bytes),
                                format!("exefs/{name}"),
                            ));
                            part.on_file(name, sz, done, bytes, log);
                        },
                    )?;
                    part.finish(done_files, done_bytes, log);
                    grand_files = grand_files.saturating_add(done_files);
                    grand_bytes = grand_bytes.saturating_add(done_bytes);
                    state.completed_targets.push(exefs_key);
                    save_state(out_dir, &state)?;
                }
            }
            drop(active_nca);

            // Section 1: RomFS (standalone or BKTR-patched, multi-threaded)
            if let Some(fs1) = sec1_info
                && fs1.fs_type == FsType::RomFs
            {
                let romfs_key = format!("game:{app_id:016X}:prog:{index}:romfs");
                let romfs_dir = target.join("romfs");
                if state.completed_targets.contains(&romfs_key) && romfs_dir.is_dir() {
                    log(format!("  [{romfs_label}] already extracted, skipping"));
                } else {
                    if romfs_dir.exists() {
                        let _ = fs::remove_dir_all(&romfs_dir);
                    }
                    let stage = "Extracting RomFS…";
                    let (done_files, done_bytes) = if fs1.encryption_type == EncryptionType::AesCtrEx
                    {
                        let base_src = nca_sources
                            .get(base_cid)
                            .ok_or_else(|| format!("Missing base Program NCA {base_cid}.nca"))?;
                        extract_patched_romfs(
                            active_src,
                            1,
                            base_src,
                            1,
                            &keyset,
                            &title_keys,
                            &romfs_dir,
                            stage,
                            &romfs_label,
                            &cancelled,
                            log,
                            progress,
                        )?
                    } else {
                        extract_standalone_romfs(
                            active_src,
                            1,
                            &keyset,
                            &title_keys,
                            &romfs_dir,
                            stage,
                            &romfs_label,
                            &cancelled,
                            log,
                            progress,
                        )?
                    };
                    grand_files = grand_files.saturating_add(done_files);
                    grand_bytes = grand_bytes.saturating_add(done_bytes);
                    state.completed_targets.push(romfs_key);
                    save_state(out_dir, &state)?;
                }
            }
        }

        results.push(NativeExtractionEntry {
            title_id: format!("{app_id:016X}"),
            version: chosen_ver,
            kind: "game",
            folder: Some(root.to_string_lossy().into_owned()),
            status: None,
        });
    }

    // Pass 5: Extract DLCs.
    for &dlc in &dlcs {
        let mut root = out_dir.to_path_buf();
        if bases.len() > 1
            && let Some(app_id) = dlc.application_id
        {
            root = root.join(format!("{app_id:016X}"));
        }
        root = root.join("DLC").join(format!("{:016X}", dlc.title_id));

        let data_entries: Vec<_> = dlc
            .contents
            .iter()
            .filter(|c| c.content_type == ContentType::Data)
            .collect();
        if data_entries.is_empty() {
            log(format!(
                "DLC {:016X} v{}: no Data NCA (entitlement only, no RomFS to extract)",
                dlc.title_id, dlc.version
            ));
            results.push(NativeExtractionEntry {
                title_id: format!("{:016X}", dlc.title_id),
                version: dlc.version,
                kind: "dlc",
                folder: None,
                status: Some("no extractable filesystem"),
            });
            continue;
        }

        log(format!(
            "Extracting DLC {:016X} v{} -> {}",
            dlc.title_id,
            dlc.version,
            root.display()
        ));
        let multi_data = data_entries.len() > 1;
        for entry in &data_entries {
            let cid = entry.content_id_hex();
            let target = if !multi_data {
                root.clone()
            } else {
                root.join(format!("content-{}", entry.id_offset))
            };
            let part_label = if !multi_data {
                "romfs".to_string()
            } else {
                format!("content-{} / romfs", entry.id_offset)
            };
            let dlc_key = format!("dlc:{:016X}:content:{}", dlc.title_id, entry.id_offset);
            let romfs_dir = target.join("romfs");
            if state.completed_targets.contains(&dlc_key) && romfs_dir.is_dir() {
                log(format!("  [{part_label}] already extracted, skipping"));
                continue;
            }
            if romfs_dir.exists() {
                let _ = fs::remove_dir_all(&romfs_dir);
            }
            let src = nca_sources
                .get(&cid)
                .ok_or_else(|| format!("Missing DLC Data NCA {cid}.nca"))?;
            let stage = "Extracting DLC…";
            let (done_files, done_bytes) = extract_standalone_romfs(
                src,
                0,
                &keyset,
                &title_keys,
                &romfs_dir,
                stage,
                &part_label,
                &cancelled,
                log,
                progress,
            )?;
            grand_files = grand_files.saturating_add(done_files);
            grand_bytes = grand_bytes.saturating_add(done_bytes);
            state.completed_targets.push(dlc_key);
            save_state(out_dir, &state)?;
        }

        results.push(NativeExtractionEntry {
            title_id: format!("{:016X}", dlc.title_id),
            version: dlc.version,
            kind: "dlc",
            folder: Some(root.to_string_lossy().into_owned()),
            status: None,
        });
    }

    if cancelled.load(Ordering::SeqCst) {
        return Err("Cancelled. Partial output was retained for resume.".to_string());
    }
    if results.is_empty() {
        return Err("No base game or DLC content found.".to_string());
    }

    let manifest = serde_json::to_string_pretty(&results)
        .map_err(|e| format!("Failed to serialize extraction manifest: {e}"))?;
    fs::write(out_dir.join("extraction.json"), manifest)
        .map_err(|e| format!("Failed to write extraction.json: {e}"))?;

    // Extraction succeeded: clean up checkpoint and any NCZ working directory.
    let _ = fs::remove_file(out_dir.join(STATE_FILE_NAME));
    if let Some(wd) = work_dir_path {
        let _ = fs::remove_dir_all(wd);
    }

    log(format!(
        "Done. Extracted {grand_files} files ({}) to {}.",
        format_size(grand_bytes),
        out_dir.display()
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ncz_progress_state_transitions() {
        let mut st = NczProgressState::new(vec![
            ("Base".to_string(), 100),
            ("Update".to_string(), 200),
        ]);

        let ev = st.snapshot();
        assert_eq!(ev.stage, "Decompressing NCZ (1/2)");
        assert_eq!(ev.byte_progress, Some((0, 300)));
        assert_eq!(ev.current, "");

        st.jobs[0].phase = NczJobPhase::Decompressing;
        st.jobs[0].decomp_done = 100;
        st.jobs[0].decomp_total = 400;
        st.jobs[1].phase = NczJobPhase::Decompressing;
        st.jobs[1].decomp_done = 100;
        st.jobs[1].decomp_total = 500;
        let ev = st.snapshot();
        assert_eq!(ev.stage, "Decompressing NCZ (1/2)");
        assert_eq!(ev.byte_progress, Some((200, 900)));
        assert_eq!(ev.current, "Base (25%) · Update (20%)");

        st.jobs[1].phase = NczJobPhase::Done;
        st.jobs[1].decomp_done = 500;
        st.jobs[1].decomp_total = 500;
        let ev = st.snapshot();
        assert_eq!(ev.stage, "Decompressing NCZ (2/2)");
        assert_eq!(ev.byte_progress, Some((600, 900)));
        assert_eq!(ev.current, "Base (25%)");

        st.jobs[0].phase = NczJobPhase::Done;
        st.jobs[0].decomp_done = 400;
        st.jobs[0].decomp_total = 400;
        let ev = st.snapshot();
        assert_eq!(ev.stage, "Decompressing NCZ (2/2)");
        assert_eq!(ev.byte_progress, Some((900, 900)));
        assert_eq!(ev.percentage(), Some(100.0));
        assert_eq!(ev.current, "");
    }
}
