use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;

use crate::extractor::{
    ExtractionState, ProgressEvent, STATE_FILE_NAME, STATE_VERSION, fingerprint_inputs, load_state,
    resolve_safe_work_dir, save_state,
};
use crate::ncz::decompress_ncz;
use crate::switch::cnmt::{Cnmt, ContentMetaType, ContentType};
use crate::switch::io::SubReader;
use crate::switch::keys::KeySet;
use crate::switch::nca::{EncryptionType, FsType, Nca};
use crate::switch::pfs::Pfs0;
use crate::switch::romfs::extract_romfs_entries_parallel;
use crate::switch::ticket::TitleKeyStore;
use crate::switch::xci::Xci;
use crate::switch::{FormatKind, detect_format};

const PARALLEL_ROMFS_MIN_FILES: usize = 4;
const PARALLEL_ROMFS_MIN_BYTES: u64 = 1024 * 1024;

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
fn extract_standalone_romfs<P: FnMut(ProgressEvent)>(
    src: &NcaSource,
    sec_idx: usize,
    keyset: &KeySet,
    title_keys: &TitleKeyStore,
    romfs_dir: &Path,
    stage: &str,
    cancelled: &AtomicBool,
    progress: &mut P,
) -> Result<(), String> {
    let mut nca = Nca::open(src.open()?, keyset, title_keys)?;
    let comp_table = nca.read_compression_table(sec_idx)?;
    let mut romfs = nca.open_romfs_section(sec_idx)?;
    if romfs.files().len() >= PARALLEL_ROMFS_MIN_FILES
        && romfs.total_bytes() >= PARALLEL_ROMFS_MIN_BYTES
    {
        let dirs = romfs.dirs().to_vec();
        let files = romfs.files().to_vec();
        drop(romfs);
        drop(nca);
        extract_romfs_entries_parallel(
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
        )?;
    } else {
        romfs.extract_all(romfs_dir, stage, cancelled, progress)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_patched_romfs<P: FnMut(ProgressEvent)>(
    patch_src: &NcaSource,
    patch_idx: usize,
    base_src: &NcaSource,
    base_idx: usize,
    keyset: &KeySet,
    title_keys: &TitleKeyStore,
    romfs_dir: &Path,
    stage: &str,
    cancelled: &AtomicBool,
    progress: &mut P,
) -> Result<(), String> {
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

    if files.len() >= PARALLEL_ROMFS_MIN_FILES && total_bytes >= PARALLEL_ROMFS_MIN_BYTES {
        extract_romfs_entries_parallel(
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
        )?;
    } else {
        let mut p_nca = Nca::open(patch_src.open()?, keyset, title_keys)?;
        let mut b_nca = Nca::open(base_src.open()?, keyset, title_keys)?;
        let mut romfs = p_nca.open_patched_romfs_section(patch_idx, &mut b_nca, base_idx)?;
        romfs.extract_all(romfs_dir, stage, cancelled, progress)?;
    }
    Ok(())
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
    log("Scanning Switch containers (pure-Rust streaming, no temporary NCA copies).".to_string());
    let total_inputs = inputs.len();
    for (input_idx, input) in inputs.iter().enumerate() {
        if cancelled.load(Ordering::SeqCst) {
            return Err("Cancelled. Partial output was retained for resume.".to_string());
        }
        let file_name = input
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| input.display().to_string());
        log(format!(
            "[{}/{}] Indexing {file_name}",
            input_idx + 1,
            total_inputs
        ));
        let mut file =
            File::open(input).map_err(|e| format!("Failed to open {}: {e}", input.display()))?;
        let kind = detect_format(&mut file)
            .map_err(|e| format!("Failed to detect format of {}: {e}", input.display()))?;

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
    let mut raw_titles: Vec<Cnmt> = Vec::new();
    let total_cnmts = cnmt_sources.len();
    for (cnmt_idx, (name, src)) in cnmt_sources.iter().enumerate() {
        log(format!(
            "Reading title metadata ({}/{})",
            cnmt_idx + 1,
            total_cnmts
        ));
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

            let mut jobs = Vec::new();
            for (cid, container_path, offset, len) in to_decompress {
                let nca_path = wd.join(format!("{cid}.nca"));
                let done_key = format!("ncz:{cid}");
                if state.completed_targets.contains(&done_key) && nca_path.is_file() {
                    log(format!("Skipping already-decompressed {cid}.ncz"));
                    nca_sources.insert(cid, NcaSource::File(nca_path));
                } else {
                    log(format!("Decompressing {cid}.ncz..."));
                    jobs.push((cid, container_path, offset, len, nca_path, done_key));
                }
            }

            if !jobs.is_empty() {
                let ncz_workers = std::thread::available_parallelism()
                    .map(usize::from)
                    .unwrap_or(2)
                    .saturating_sub(2)
                    .clamp(1, 2)
                    .min(jobs.len());
                let next_job = AtomicUsize::new(0);
                let aborted = AtomicBool::new(false);
                let first_err: Mutex<Option<String>> = Mutex::new(None);
                let completed_keys: Mutex<Vec<(String, PathBuf, String)>> = Mutex::new(Vec::new());

                std::thread::scope(|scope| {
                    for _ in 0..ncz_workers {
                        let cancelled = cancelled.clone();
                        let wd_ref = &wd;
                        let jobs_ref = &jobs;
                        let next_job_ref = &next_job;
                        let aborted_ref = &aborted;
                        let first_err_ref = &first_err;
                        let completed_ref = &completed_keys;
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
                                let (cid, container_path, offset, len, nca_path, done_key) =
                                    &jobs_ref[idx];
                                let res: Result<(), String> = (|| {
                                    let ncz_tmp = wd_ref.join(format!("{cid}.ncz"));
                                    {
                                        let file = File::open(container_path).map_err(|e| {
                                            format!(
                                                "Failed to open {}: {e}",
                                                container_path.display()
                                            )
                                        })?;
                                        let mut sub =
                                            SubReader::new(file, *offset, *len).map_err(|e| {
                                                format!("Failed to slice {cid}.ncz: {e}")
                                            })?;
                                        let mut out_f = File::create(&ncz_tmp).map_err(|e| {
                                            format!("Failed to create temp NCZ {cid}: {e}")
                                        })?;
                                        std::io::copy(&mut sub, &mut out_f).map_err(|e| {
                                            format!("Failed to copy temp NCZ {cid}: {e}")
                                        })?;
                                    }
                                    let decomp =
                                        decompress_ncz(&ncz_tmp, nca_path, &cancelled, |_, _| {});
                                    let _ = fs::remove_file(&ncz_tmp);
                                    decomp.map(|_| ())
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
        let suffix = if patch.is_some() {
            " (updated)"
        } else {
            " (base)"
        };
        log(format!(
            "Extracting game {app_id:016X}, version {chosen_ver}{suffix}"
        ));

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

            // Section 0: ExeFS (PFS0)
            if has_exefs {
                let exefs_key = format!("game:{app_id:016X}:prog:{index}:exefs");
                let exefs_dir = target.join("exefs");
                if state.completed_targets.contains(&exefs_key) && exefs_dir.join("main").is_file()
                {
                    log(format!(
                        "  Program {index}: ExeFS (already extracted, skipping)"
                    ));
                } else {
                    if exefs_dir.exists() {
                        let _ = fs::remove_dir_all(&exefs_dir);
                    }
                    log(format!("  Program {index}: ExeFS"));
                    let mut exefs = active_nca.open_pfs0_section(0)?;
                    exefs.extract_all(&exefs_dir, &cancelled)?;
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
                    log(format!(
                        "  Program {index}: RomFS (already extracted, skipping)"
                    ));
                } else {
                    if romfs_dir.exists() {
                        let _ = fs::remove_dir_all(&romfs_dir);
                    }
                    let stage = format!("Program {index}: RomFS");
                    log(format!("  {stage}"));
                    if fs1.encryption_type == EncryptionType::AesCtrEx {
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
                            &stage,
                            &cancelled,
                            progress,
                        )?;
                    } else {
                        extract_standalone_romfs(
                            active_src,
                            1,
                            &keyset,
                            &title_keys,
                            &romfs_dir,
                            &stage,
                            &cancelled,
                            progress,
                        )?;
                    }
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
    for dlc in titles
        .iter()
        .filter(|t| t.meta_type == ContentMetaType::AddOnContent)
    {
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
                "DLC {:016X}: no Data NCA; entitlement only, no RomFS to extract.",
                dlc.title_id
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

        log(format!("Extracting DLC {:016X}", dlc.title_id));
        for entry in &data_entries {
            let cid = entry.content_id_hex();
            let target = if data_entries.len() == 1 {
                root.clone()
            } else {
                root.join(format!("content-{}", entry.id_offset))
            };
            let dlc_key = format!("dlc:{:016X}:content:{}", dlc.title_id, entry.id_offset);
            let romfs_dir = target.join("romfs");
            if state.completed_targets.contains(&dlc_key) && romfs_dir.is_dir() {
                log(format!(
                    "  DLC {:016X} content {}: already extracted, skipping",
                    dlc.title_id, entry.id_offset
                ));
                continue;
            }
            if romfs_dir.exists() {
                let _ = fs::remove_dir_all(&romfs_dir);
            }
            let src = nca_sources
                .get(&cid)
                .ok_or_else(|| format!("Missing DLC Data NCA {cid}.nca"))?;
            let stage = format!("DLC {:016X} RomFS", dlc.title_id);
            extract_standalone_romfs(
                src,
                0,
                &keyset,
                &title_keys,
                &romfs_dir,
                &stage,
                &cancelled,
                progress,
            )?;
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

    log(format!("Done. Files are in {}", out_dir.display()));
    Ok(())
}
