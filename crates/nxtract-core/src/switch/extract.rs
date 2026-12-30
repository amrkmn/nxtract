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
use crate::switch::cnmt::{Cnmt, CnmtContentEntry, ContentMetaType, ContentType};
use crate::switch::io::{BoolErr, PartitionLog, StrErr, SubReader, format_size};
use crate::switch::keys::KeySet;
use crate::switch::nacp::Nacp;
use crate::switch::nca::{EncryptionType, FsType, Nca};
use crate::switch::pfs::Pfs0;
use crate::switch::romfs::extract_romfs_entries_parallel_with_callback;
use crate::switch::ticket::TitleKeyStore;
use crate::switch::xci::Xci;
use crate::switch::{FormatKind, detect_format};

const PARALLEL_MIN_FILES: usize = 4;
const PARALLEL_MIN_BYTES: u64 = 1024 * 1024;
const NCZ_PROGRESS_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, PartialEq, Eq)]
enum NczPhase {
    Queued,
    Decompressing,
    Done,
}

struct NczJobProgress {
    label: String,
    phase: NczPhase,
    done: u64,
    total: u64,
}

struct NczProgressState(Vec<NczJobProgress>);

impl NczProgressState {
    fn new(jobs: Vec<(String, u64)>) -> Self {
        Self(
            jobs.into_iter()
                .map(|(label, total)| NczJobProgress {
                    label,
                    phase: NczPhase::Queued,
                    done: 0,
                    total,
                })
                .collect(),
        )
    }

    fn snapshot(&self) -> ProgressEvent {
        let total_jobs = self.0.len();
        let done_jobs = self
            .0
            .iter()
            .filter(|job| job.phase == NczPhase::Done)
            .count();
        let active: Vec<_> = self
            .0
            .iter()
            .filter(|job| job.phase == NczPhase::Decompressing)
            .map(|job| {
                let pct = job
                    .done
                    .saturating_mul(100)
                    .checked_div(job.total.max(job.done).max(1))
                    .unwrap_or(0)
                    .min(100);
                format!("{} ({pct}%)", job.label)
            })
            .collect();
        let (done_bytes, total_bytes) = self.0.iter().fold((0u64, 0u64), |(done, total), job| {
            (done + job.done, total + job.total.max(job.done))
        });
        let stage = if total_jobs > 1 {
            format!(
                "Decompressing NCZ ({}/{total_jobs})",
                done_jobs.saturating_add(1).min(total_jobs)
            )
        } else {
            "Decompressing NCZ".into()
        };
        ProgressEvent::bytes(stage, done_bytes, total_bytes, active.join(" · "))
    }
}

fn start_partition_log(
    label: &str,
    file_count: usize,
    total_bytes: u64,
    note: Option<&str>,
    log: &mut impl FnMut(String),
) -> PartitionLog {
    let note_suffix = note.map_or(String::new(), |text| format!(", {text}"));
    let unit = if file_count == 1 { "file" } else { "files" };
    log(format!(
        "  [{label}] {file_count} {unit} ({}{note_suffix})",
        format_size(total_bytes)
    ));
    PartitionLog::new(label, file_count, total_bytes)
}

fn container_label(path: &Path, kind: FormatKind) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("nsz") => "NSZ",
        Some("xcz") => "XCZ",
        Some("nsp") => "NSP",
        Some("xci") => "XCI",
        _ => match kind {
            FormatKind::Pfs0 => "NSP",
            FormatKind::Xci => "XCI",
            other => other.label(),
        },
    }
}

fn read_control_nacp(
    cnmt: &Cnmt,
    sources: &HashMap<String, NcaSource>,
    keyset: &KeySet,
    title_keys: &TitleKeyStore,
) -> Option<Nacp> {
    let control_id = cnmt
        .contents
        .iter()
        .find(|entry| entry.content_type == ContentType::Control)?
        .content_id_hex();
    let mut nca = Nca::open(sources.get(&control_id)?.open().ok()?, keyset, title_keys).ok()?;
    let mut romfs = nca.open_romfs_section(0).ok()?;
    let file_idx = romfs.files().iter().position(|file| {
        file.rel_path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("control.nacp"))
    })?;
    let mut buf = Vec::new();
    romfs.open_file(file_idx).ok()?.read_to_end(&mut buf).ok()?;
    Nacp::parse(&buf).ok()
}

fn format_nacp_suffix(nacp: Option<&Nacp>) -> String {
    let Some(nacp) = nacp else {
        return String::new();
    };
    let mut parts = Vec::new();
    if let Some((title, _)) = nacp.primary_title()
        && !title.is_empty()
    {
        parts.push(title.to_string());
    }
    if !nacp.display_version.is_empty() {
        parts.push(if nacp.display_version.starts_with(['v', 'V']) {
            nacp.display_version.clone()
        } else {
            format!("v{}", nacp.display_version)
        });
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
struct NativeEntry {
    title_id: String,
    version: u32,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
}

#[derive(Debug, Clone)]
enum NcaSource {
    Slice {
        path: PathBuf,
        offset: u64,
        len: u64,
    },
    File(PathBuf),
}

impl NcaSource {
    fn open(&self) -> Result<SubReader<File>, String> {
        match self {
            Self::Slice { path, offset, len } => {
                SubReader::new(File::open(path).ctx("open container")?, *offset, *len)
                    .ctx("slice NCA")
            }
            Self::File(path) => {
                let file = File::open(path).ctx("open NCA")?;
                let len = file.metadata().ctx("stat NCA")?.len();
                SubReader::new(file, 0, len).ctx("open NCA")
            }
        }
    }
}

fn nca_content_id_from_name(name: &str) -> Option<(String, bool)> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".cnmt.nca") || lower.ends_with(".cnmt.ncz") {
        return None;
    }
    lower
        .strip_suffix(".nca")
        .map(|id| (id.into(), false))
        .or_else(|| lower.strip_suffix(".ncz").map(|id| (id.into(), true)))
}

struct ExtractCtx<'a, L: FnMut(String), P: FnMut(ProgressEvent)> {
    keyset: &'a KeySet,
    title_keys: &'a TitleKeyStore,
    cancelled: &'a AtomicBool,
    log: &'a mut L,
    on_progress: &'a mut P,
}

fn extract_romfs<L: FnMut(String), P: FnMut(ProgressEvent)>(
    source: &NcaSource,
    section_idx: usize,
    base: Option<(&NcaSource, usize)>,
    out_dir: &Path,
    stage: &str,
    label: &str,
    ctx: &mut ExtractCtx<'_, L, P>,
) -> Result<(usize, u64), String> {
    let (keyset, title_keys) = (ctx.keyset, ctx.title_keys);
    let (mut partition_log, result);
    if let Some((base_src, base_sec)) = base {
        let mut patch_nca = Nca::open(source.open()?, keyset, title_keys)?;
        let (reloc, subsec) = patch_nca.read_bktr_tables(section_idx)?;
        let mut base_nca = Nca::open(base_src.open()?, keyset, title_keys)?;
        let comp_table = patch_nca.read_patched_compression_table(
            section_idx,
            &mut base_nca,
            base_sec,
            reloc.clone(),
            subsec.clone(),
        )?;
        let (dirs, files, total_bytes) = {
            let romfs =
                patch_nca.open_patched_romfs_section(section_idx, &mut base_nca, base_sec)?;
            (
                romfs.dirs().to_vec(),
                romfs.files().to_vec(),
                romfs.total_bytes(),
            )
        };
        drop((base_nca, patch_nca));
        partition_log = start_partition_log(
            label,
            files.len(),
            total_bytes,
            Some("BKTR patched"),
            ctx.log,
        );
        let mut on_file = |rel: &str, size, _: usize, _: u64| {
            partition_log.record(
                &format!("{label}/{}", rel.replace('\\', "/")),
                size,
                false,
                "",
                ctx.log,
            );
        };
        result = if files.len() >= PARALLEL_MIN_FILES && total_bytes >= PARALLEL_MIN_BYTES {
            extract_romfs_entries_parallel_with_callback(
                &dirs,
                &files,
                out_dir,
                stage,
                || {
                    Nca::open(source.open()?, keyset, title_keys)?.into_patched_romfs_data(
                        section_idx,
                        Nca::open(base_src.open()?, keyset, title_keys)?,
                        base_sec,
                        reloc.clone(),
                        subsec.clone(),
                        comp_table.clone(),
                    )
                },
                ctx.cancelled,
                ctx.on_progress,
                &mut on_file,
            )?
        } else {
            let (mut patch_nca, mut base_nca) = (
                Nca::open(source.open()?, keyset, title_keys)?,
                Nca::open(base_src.open()?, keyset, title_keys)?,
            );
            patch_nca
                .open_patched_romfs_section(section_idx, &mut base_nca, base_sec)?
                .extract_all_with_callback(
                    out_dir,
                    stage,
                    ctx.cancelled,
                    ctx.on_progress,
                    &mut on_file,
                )?
        };
    } else {
        let mut nca = Nca::open(source.open()?, keyset, title_keys)?;
        let comp_table = nca.read_compression_table(section_idx)?;
        let mut romfs = nca.open_romfs_section(section_idx)?;
        let (file_count, total_bytes) = (romfs.files().len(), romfs.total_bytes());
        partition_log = start_partition_log(label, file_count, total_bytes, None, ctx.log);
        let mut on_file = |rel: &str, size, _: usize, _: u64| {
            partition_log.record(
                &format!("{label}/{}", rel.replace('\\', "/")),
                size,
                false,
                "",
                ctx.log,
            );
        };
        result = if file_count >= PARALLEL_MIN_FILES && total_bytes >= PARALLEL_MIN_BYTES {
            let (dirs, files) = (romfs.dirs().to_vec(), romfs.files().to_vec());
            drop(romfs);
            drop(nca);
            extract_romfs_entries_parallel_with_callback(
                &dirs,
                &files,
                out_dir,
                stage,
                || {
                    Nca::open(source.open()?, keyset, title_keys)?
                        .into_section_data_reader(section_idx, comp_table.clone())
                },
                ctx.cancelled,
                ctx.on_progress,
                &mut on_file,
            )?
        } else {
            romfs.extract_all_with_callback(
                out_dir,
                stage,
                ctx.cancelled,
                ctx.on_progress,
                &mut on_file,
            )?
        };
    }
    partition_log.finish("", ctx.log);
    Ok(result)
}

pub fn extract_switch_packages_native<L: FnMut(String), P: FnMut(ProgressEvent)>(
    inputs: &[PathBuf],
    keys_path: &Path,
    out_dir: &Path,
    cancelled: Arc<AtomicBool>,
    log: &mut L,
    progress: &mut P,
) -> Result<(), String> {
    (!inputs.is_empty()).or_err("Choose at least one .nsp, .nsz, .xci, or .xcz file.")?;
    (!cancelled.load(Ordering::SeqCst)).or_err("Extraction cancelled.")?;
    for path in std::iter::once(keys_path).chain(inputs.iter().map(PathBuf::as_path)) {
        path.is_file()
            .or_err(&format!("File not found: {}", path.display()))?;
    }

    let fingerprints = fingerprint_inputs(inputs)?;
    let mut resumed = None;
    if out_dir.exists() {
        out_dir
            .is_dir()
            .or_err("Choose a new or empty output folder to avoid mixing dumps.")?;
        if fs::read_dir(out_dir).ctx("inspect out")?.next().is_some() {
            let existing = load_state(out_dir)
                .ctx("Choose a new or empty output folder to avoid mixing dumps.")?;
            (existing.inputs == fingerprints).or_err(
                "Incomplete extraction for different game files. Choose an empty folder.",
            )?;
            resumed = Some(existing);
        }
    }
    fs::create_dir_all(out_dir).ctx("create output folder")?;
    let mut state = match resumed {
        Some(existing) => {
            log("Resuming previous extraction from checkpoint.".into());
            existing
        }
        None => {
            let fresh = ExtractionState {
                version: STATE_VERSION,
                work_dir: String::new(),
                inputs: fingerprints,
                unpacked_nsps: vec![],
                completed_targets: vec![],
            };
            save_state(out_dir, &fresh)?;
            fresh
        }
    };

    let keyset = KeySet::from_file(keys_path)?;
    let mut title_keys = TitleKeyStore::from_keyset(&keyset);
    let (mut nca_sources, mut cnmt_sources, mut pending_ncz) =
        (HashMap::new(), Vec::new(), Vec::new());

    // Pass 1: index containers.
    let total_input_bytes: u64 = inputs
        .iter()
        .filter_map(|path| fs::metadata(path).ok().map(|meta| meta.len()))
        .sum();
    if inputs.len() > 1 {
        log(format!(
            "[Switch] {} containers ({}, streaming)",
            inputs.len(),
            format_size(total_input_bytes)
        ));
    }
    for (input_idx, input_path) in inputs.iter().enumerate() {
        (!cancelled.load(Ordering::SeqCst))
            .or_err("Cancelled. Partial output was retained for resume.")?;
        let file_name = input_path.file_name().map_or_else(
            || input_path.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        );
        let file_size = fs::metadata(input_path).map_or(0, |meta| meta.len());
        let mut file = File::open(input_path).ctx("open input")?;
        let kind = detect_format(&mut file).ctx("detect format")?;
        let label = container_label(input_path, kind);
        if inputs.len() == 1 {
            log(format!(
                "[{label}] {file_name} ({}, streaming)",
                format_size(file_size)
            ));
        } else {
            log(format!(
                "  [{}/{}] {label} · {file_name} ({})",
                input_idx + 1,
                inputs.len(),
                format_size(file_size)
            ));
        }

        let mut register_entry = |name: String,
                                  abs_offset: u64,
                                  size: u64,
                                  ticket_bytes: Option<Vec<u8>>|
         -> Result<(), String> {
            if let Some(raw_ticket) = ticket_bytes {
                title_keys.add_ticket_bytes(&raw_ticket, &keyset)?;
            } else if name.to_ascii_lowercase().ends_with(".cnmt.nca") {
                cnmt_sources.push((
                    name,
                    NcaSource::Slice {
                        path: input_path.clone(),
                        offset: abs_offset,
                        len: size,
                    },
                ));
            } else if let Some((content_id, is_ncz)) = nca_content_id_from_name(&name) {
                if is_ncz {
                    pending_ncz.push((content_id, input_path.clone(), abs_offset, size));
                } else {
                    nca_sources.insert(
                        content_id,
                        NcaSource::Slice {
                            path: input_path.clone(),
                            offset: abs_offset,
                            len: size,
                        },
                    );
                }
            }
            Ok(())
        };

        match kind {
            FormatKind::Pfs0 => {
                let mut pfs = Pfs0::open(file)?;
                for (entry_idx, entry) in pfs.entries().to_vec().into_iter().enumerate() {
                    let ticket_bytes = entry
                        .name
                        .to_ascii_lowercase()
                        .ends_with(".tik")
                        .then(|| {
                            let mut buf = Vec::new();
                            pfs.open_index(entry_idx)?
                                .read_to_end(&mut buf)
                                .ctx("read tik")?;
                            Ok::<_, String>(buf)
                        })
                        .transpose()?;
                    register_entry(entry.name, entry.abs_offset, entry.size, ticket_bytes)?;
                }
            }
            FormatKind::Xci => {
                let mut xci = Xci::open(file)?;
                let secure_entry = xci
                    .root_entries()
                    .iter()
                    .find(|entry| entry.name == "secure")
                    .cloned()
                    .ctx("XCI missing secure partition")?;
                let base_offset = xci
                    .header()
                    .root_hfs0_offset
                    .checked_add(secure_entry.abs_offset)
                    .ctx("XCI offset overflow")?;
                let mut secure = xci.partition("secure")?;
                for (entry_idx, entry) in secure.entries().to_vec().into_iter().enumerate() {
                    let abs_offset = base_offset
                        .checked_add(entry.abs_offset)
                        .ctx("XCI entry overflow")?;
                    let ticket_bytes = entry
                        .name
                        .to_ascii_lowercase()
                        .ends_with(".tik")
                        .then(|| {
                            let mut buf = Vec::new();
                            secure
                                .open_index(entry_idx)?
                                .read_to_end(&mut buf)
                                .ctx("read tik")?;
                            Ok::<_, String>(buf)
                        })
                        .transpose()?;
                    register_entry(entry.name, abs_offset, entry.size, ticket_bytes)?;
                }
            }
            other => {
                return Err(format!(
                    "Unsupported container ({}) for {}",
                    other.label(),
                    input_path.display()
                ));
            }
        }
    }
    (!cnmt_sources.is_empty()).or_err("No .cnmt.nca metadata found in input packages.")?;

    // Pass 2: parse CNMTs, keep newest version per title_id.
    progress(ProgressEvent::indeterminate("Reading metadata…"));
    let mut newest_titles: BTreeMap<u64, Cnmt> = BTreeMap::new();
    for (name, source) in &cnmt_sources {
        let cnmt = Nca::open(source.open()?, &keyset, &title_keys)
            .map_err(|err| format!("Failed to open {name}: {err}"))?
            .read_cnmt()
            .map_err(|err| format!("Failed to read CNMT {name}: {err}"))?;
        if matches!(
            cnmt.meta_type,
            ContentMetaType::Application | ContentMetaType::Patch | ContentMetaType::AddOnContent
        ) && !newest_titles
            .get(&cnmt.title_id)
            .is_some_and(|existing| existing.version >= cnmt.version)
        {
            newest_titles.insert(cnmt.title_id, cnmt);
        }
    }
    let titles: Vec<Cnmt> = newest_titles.into_values().collect();
    let bases: BTreeMap<u64, &Cnmt> = titles
        .iter()
        .filter(|title| title.meta_type == ContentMetaType::Application)
        .map(|title| (title.title_id, title))
        .collect();
    let mut patches = HashMap::new();
    for patch in titles
        .iter()
        .filter(|title| title.meta_type == ContentMetaType::Patch)
    {
        let app_id = patch.application_id.ctx("Patch missing application_id")?;
        bases.contains_key(&app_id).or_err(&format!(
            "Update {:016X} requires base game {app_id:016X}.",
            patch.title_id
        ))?;
        patches.insert(app_id, patch);
    }
    let dlcs: Vec<&Cnmt> = titles
        .iter()
        .filter(|title| title.meta_type == ContentMetaType::AddOnContent)
        .collect();
    let nacps: HashMap<u64, Nacp> = bases
        .iter()
        .filter_map(|(&app_id, &base)| {
            patches
                .get(&app_id)
                .and_then(|patch| read_control_nacp(patch, &nca_sources, &keyset, &title_keys))
                .or_else(|| read_control_nacp(base, &nca_sources, &keyset, &title_keys))
                .map(|nacp| (app_id, nacp))
        })
        .collect();

    let (total_titles, total_ncas) = (
        bases.len() + dlcs.len(),
        nca_sources.len() + pending_ncz.len(),
    );
    let mut summary_parts = Vec::new();
    if !bases.is_empty() {
        summary_parts.push(format!(
            "{} {}",
            bases.len(),
            if bases.len() == 1 { "game" } else { "games" }
        ));
    }
    if !dlcs.is_empty() {
        summary_parts.push(format!(
            "{} {}",
            dlcs.len(),
            if dlcs.len() == 1 { "DLC" } else { "DLCs" }
        ));
    }
    log(format!(
        "[Switch] Metadata verified · {total_titles} {} ({}), {total_ncas} {}",
        if total_titles == 1 { "title" } else { "titles" },
        summary_parts.join(", "),
        if total_ncas == 1 { "NCA" } else { "NCAs" }
    ));

    let mut plan_idx = 0usize;
    for (&app_id, &base) in &bases {
        plan_idx += 1;
        let patch = patches.get(&app_id).copied();
        let root = if bases.len() > 1 {
            out_dir.join(format!("{app_id:016X}"))
        } else {
            out_dir.to_path_buf()
        };
        let version = patch.map_or(base.version, |p| p.version);
        let suffix = format_nacp_suffix(nacps.get(&app_id));
        let updated_tag = if patch.is_some() { " [updated]" } else { "" };
        log(format!(
            "  [Title {plan_idx}/{total_titles}] Base {app_id:016X} v{version}{suffix}{updated_tag} -> {}",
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
        log(format!(
            "  [Title {plan_idx}/{total_titles}] DLC {:016X} v{} -> {}",
            dlc.title_id,
            dlc.version,
            root.join("DLC")
                .join(format!("{:016X}", dlc.title_id))
                .display()
        ));
    }

    // Pass 3: parallel NCZ decompression.
    let mut work_dir = (!state.work_dir.is_empty())
        .then(|| resolve_safe_work_dir(out_dir, &state.work_dir))
        .flatten();
    if !pending_ncz.is_empty() {
        let needed_ids: HashSet<String> = titles
            .iter()
            .flat_map(|title| &title.contents)
            .filter(|entry| matches!(entry.content_type, ContentType::Program | ContentType::Data))
            .map(CnmtContentEntry::content_id_hex)
            .collect();
        let to_decompress: Vec<_> = pending_ncz
            .into_iter()
            .filter(|(cid, _, _, _)| needed_ids.contains(cid))
            .collect();
        if !to_decompress.is_empty() {
            let active_work_dir = match work_dir.clone() {
                Some(existing) => existing,
                None => {
                    let created = tempfile::Builder::new()
                        .prefix("_nsp_work_")
                        .tempdir_in(out_dir)
                        .ctx("mk workdir")?
                        .keep();
                    state.work_dir = created
                        .file_name()
                        .map_or_else(|| "_nsp_work".into(), |s| s.to_string_lossy().into_owned());
                    save_state(out_dir, &state)?;
                    work_dir = Some(created.clone());
                    created
                }
            };
            let mut roles = HashMap::new();
            for title in &titles {
                let role = match title.meta_type {
                    ContentMetaType::Application => "Base",
                    ContentMetaType::Patch => "Update",
                    ContentMetaType::AddOnContent => "DLC",
                    _ => "Content",
                };
                for entry in title.contents.iter().filter(|entry| {
                    matches!(entry.content_type, ContentType::Program | ContentType::Data)
                }) {
                    roles.entry(entry.content_id_hex()).or_insert(role);
                }
            }
            let mut jobs = Vec::new();
            for (content_id, path, offset, len) in to_decompress {
                let nca_path = active_work_dir.join(format!("{content_id}.nca"));
                let done_key = format!("ncz:{content_id}");
                if state.completed_targets.contains(&done_key) && nca_path.is_file() {
                    log(format!("Skipping already-decompressed {content_id}.ncz"));
                    nca_sources.insert(content_id, NcaSource::File(nca_path));
                } else {
                    let role = roles.get(&content_id).copied().unwrap_or("Content");
                    jobs.push((content_id, role, path, offset, len, nca_path, done_key));
                }
            }
            if !jobs.is_empty() {
                let mut role_counts: HashMap<&str, usize> = HashMap::new();
                for job in &jobs {
                    *role_counts.entry(job.1).or_default() += 1;
                }
                let workers = std::thread::available_parallelism()
                    .map(usize::from)
                    .unwrap_or(2)
                    .saturating_sub(2)
                    .clamp(1, 2)
                    .min(jobs.len());
                if jobs.len() > 1 {
                    log(format!(
                        "[NCZ] Decompressing {} files ({workers} parallel)",
                        jobs.len()
                    ));
                }
                let initial_jobs: Vec<_> = jobs
                    .iter()
                    .map(|(cid, role, path, offset, len, _, _)| {
                        let label = if role_counts[role] > 1 {
                            format!("{role} {}", &cid[..cid.len().min(8)])
                        } else {
                            (*role).into()
                        };
                        let est = File::open(path)
                            .ok()
                            .and_then(|f| SubReader::new(f, *offset, *len).ok())
                            .and_then(|sub| peek_ncz_decompressed_size(sub, Some(*len)).ok())
                            .unwrap_or(*len);
                        (label, est)
                    })
                    .collect();
                let next_job = AtomicUsize::new(0);
                let aborted = AtomicBool::new(false);
                let first_err = Mutex::new(None::<String>);
                let completed = Mutex::new(Vec::new());
                let prog_state = Mutex::new(NczProgressState::new(initial_jobs));
                progress(prog_state.lock().unwrap().snapshot());
                enum Msg {
                    Progress(ProgressEvent),
                    Log(String),
                }
                std::thread::scope(|scope| {
                    let (tx, rx) = mpsc::channel::<Msg>();
                    for _ in 0..workers {
                        let (cancel, tx) = (cancelled.clone(), tx.clone());
                        let (jobs, next_job, aborted, first_err, completed, prog_state) = (
                            &jobs,
                            &next_job,
                            &aborted,
                            &first_err,
                            &completed,
                            &prog_state,
                        );
                        scope.spawn(move || {
                            loop {
                                if cancel.load(Ordering::SeqCst) {
                                    first_err
                                        .lock()
                                        .unwrap()
                                        .get_or_insert("Extraction cancelled.".into());
                                    return;
                                }
                                if aborted.load(Ordering::SeqCst) {
                                    return;
                                }
                                let idx = next_job.fetch_add(1, Ordering::Relaxed);
                                let Some((cid, role, path, offset, len, nca_path, done_key)) =
                                    jobs.get(idx)
                                else {
                                    return;
                                };
                                let _ = tx.send(Msg::Log(format!(
                                    "  Decompressing {role} ({cid}.ncz, {})...",
                                    format_size(*len)
                                )));
                                let res: Result<(), String> = (|| {
                                    let sub = SubReader::new(
                                        File::open(path).ctx("open")?,
                                        *offset,
                                        *len,
                                    )
                                    .ctx("slice ncz")?;
                                    {
                                        let mut guard = prog_state.lock().unwrap();
                                        guard.0[idx].phase = NczPhase::Decompressing;
                                        let _ = tx.send(Msg::Progress(guard.snapshot()));
                                    }
                                    let mut last_emit = Instant::now();
                                    let out_size = decompress_ncz_reader(
                                        sub,
                                        Some(*len),
                                        nca_path,
                                        &cancel,
                                        |done, total| {
                                            if last_emit.elapsed() >= NCZ_PROGRESS_INTERVAL {
                                                let mut guard = prog_state.lock().unwrap();
                                                guard.0[idx].done = done;
                                                guard.0[idx].total = total.max(done);
                                                let _ = tx.send(Msg::Progress(guard.snapshot()));
                                                last_emit = Instant::now();
                                            }
                                        },
                                    )?;
                                    {
                                        let mut guard = prog_state.lock().unwrap();
                                        guard.0[idx].phase = NczPhase::Done;
                                        guard.0[idx].done = out_size;
                                        guard.0[idx].total = out_size;
                                        let _ = tx.send(Msg::Progress(guard.snapshot()));
                                    }
                                    let _ = tx.send(Msg::Log(format!(
                                        "  Decompressed {role} ({cid}.ncz) -> {}",
                                        format_size(out_size)
                                    )));
                                    Ok(())
                                })();
                                match res {
                                    Ok(()) => completed.lock().unwrap().push((
                                        cid.clone(),
                                        nca_path.clone(),
                                        done_key.clone(),
                                    )),
                                    Err(err) => {
                                        aborted.store(true, Ordering::SeqCst);
                                        first_err.lock().unwrap().get_or_insert(err);
                                        return;
                                    }
                                }
                            }
                        });
                    }
                    drop(tx);
                    for msg in rx {
                        match msg {
                            Msg::Progress(event) => progress(event),
                            Msg::Log(line) => log(line),
                        }
                    }
                });
                for (cid, nca_path, done_key) in completed.into_inner().unwrap() {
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

    // Pass 4: Base (+ Update BKTR) programs.
    let (mut results, mut total_files, mut total_bytes) = (Vec::new(), 0usize, 0u64);
    let mut ctx = ExtractCtx {
        keyset: &keyset,
        title_keys: &title_keys,
        cancelled: &cancelled,
        log,
        on_progress: progress,
    };
    for (&app_id, &base) in &bases {
        let patch = patches.get(&app_id).copied();
        let root = if bases.len() > 1 {
            out_dir.join(format!("{app_id:016X}"))
        } else {
            out_dir.to_path_buf()
        };
        let programs_of = |cnmt: &Cnmt| -> BTreeMap<u8, String> {
            cnmt.contents
                .iter()
                .filter(|entry| entry.content_type == ContentType::Program)
                .map(|entry| (entry.id_offset, entry.content_id_hex()))
                .collect()
        };
        let (base_programs, patch_programs) = (
            programs_of(base),
            patch.map(programs_of).unwrap_or_default(),
        );
        (!base_programs.is_empty()).or_err(&format!("Base {app_id:016X} has no Program NCA."))?;
        (!patch_programs
            .keys()
            .any(|idx| !base_programs.contains_key(idx)))
        .or_err("Update program missing matching base content.")?;
        let version = patch.map_or(base.version, |p| p.version);
        let title_suffix = nacps
            .get(&app_id)
            .and_then(|n| n.primary_title())
            .map_or(String::new(), |(name, _)| format!(" ({name})"));
        let updated_tag = if patch.is_some() { " [updated]" } else { "" };
        (ctx.log)(format!(
            "Extracting Base {app_id:016X} v{version}{title_suffix}{updated_tag} -> {}",
            root.display()
        ));

        for (&prog_idx, base_cid) in &base_programs {
            let target_dir = if prog_idx == 0 {
                root.clone()
            } else {
                root.join("programs").join(prog_idx.to_string())
            };
            let active_source = nca_sources
                .get(patch_programs.get(&prog_idx).unwrap_or(base_cid))
                .ctx("Missing Program NCA")?;
            let mut active_nca = Nca::open(active_source.open()?, ctx.keyset, ctx.title_keys)?;
            let has_exefs = active_nca.header().fs_headers[0]
                .as_ref()
                .is_some_and(|hdr| hdr.fs_type == FsType::PartitionFs);
            let sec1_header = active_nca.header().fs_headers[1].clone();
            let (exefs_label, romfs_label) = if base_programs.len() > 1 {
                (
                    format!("program {prog_idx} / exefs"),
                    format!("program {prog_idx} / romfs"),
                )
            } else {
                ("exefs".into(), "romfs".into())
            };

            if has_exefs {
                let target_key = format!("game:{app_id:016X}:prog:{prog_idx}:exefs");
                let exefs_dir = target_dir.join("exefs");
                if state.completed_targets.contains(&target_key) && exefs_dir.join("main").is_file()
                {
                    (ctx.log)(format!("  [{exefs_label}] already extracted, skipping"));
                } else {
                    if exefs_dir.exists() {
                        let _ = fs::remove_dir_all(&exefs_dir);
                    }
                    let mut exefs = active_nca.open_pfs0_section(0)?;
                    let exefs_bytes: u64 = exefs.entries().iter().map(|entry| entry.size).sum();
                    (ctx.on_progress)(ProgressEvent::bytes(
                        "Extracting ExeFS…",
                        0,
                        exefs_bytes,
                        "",
                    ));
                    let mut partition_log = start_partition_log(
                        &exefs_label,
                        exefs.entries().len(),
                        exefs_bytes,
                        None,
                        ctx.log,
                    );
                    let (files, bytes) = exefs.extract_all_with_callback(
                        &exefs_dir,
                        ctx.cancelled,
                        &mut |name, size, _, written| {
                            (ctx.on_progress)(ProgressEvent::bytes(
                                "Extracting ExeFS…",
                                written,
                                exefs_bytes.max(written),
                                format!("exefs/{name}"),
                            ));
                            partition_log.record(
                                &format!("{exefs_label}/{name}"),
                                size,
                                false,
                                "",
                                ctx.log,
                            );
                        },
                    )?;
                    partition_log.finish("", ctx.log);
                    total_files += files;
                    total_bytes += bytes;
                    state.completed_targets.push(target_key);
                    save_state(out_dir, &state)?;
                }
            }
            drop(active_nca);

            if let Some(fs1) = sec1_header
                && fs1.fs_type == FsType::RomFs
            {
                let target_key = format!("game:{app_id:016X}:prog:{prog_idx}:romfs");
                let romfs_dir = target_dir.join("romfs");
                if state.completed_targets.contains(&target_key) && romfs_dir.is_dir() {
                    (ctx.log)(format!("  [{romfs_label}] already extracted, skipping"));
                } else {
                    if romfs_dir.exists() {
                        let _ = fs::remove_dir_all(&romfs_dir);
                    }
                    let base_arg = (fs1.encryption_type == EncryptionType::AesCtrEx)
                        .then(|| {
                            nca_sources
                                .get(base_cid)
                                .ctx("Missing base Program NCA")
                                .map(|src| (src, 1))
                        })
                        .transpose()?;
                    let (files, bytes) = extract_romfs(
                        active_source,
                        1,
                        base_arg,
                        &romfs_dir,
                        "Extracting RomFS…",
                        &romfs_label,
                        &mut ctx,
                    )?;
                    total_files += files;
                    total_bytes += bytes;
                    state.completed_targets.push(target_key);
                    save_state(out_dir, &state)?;
                }
            }
        }
        results.push(NativeEntry {
            title_id: format!("{app_id:016X}"),
            version,
            kind: "game",
            folder: Some(root.to_string_lossy().into_owned()),
            status: None,
        });
    }

    // Pass 5: DLCs.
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
            .filter(|entry| entry.content_type == ContentType::Data)
            .collect();
        if data_entries.is_empty() {
            (ctx.log)(format!(
                "DLC {:016X} v{}: no Data NCA (entitlement only, no RomFS to extract)",
                dlc.title_id, dlc.version
            ));
            results.push(NativeEntry {
                title_id: format!("{:016X}", dlc.title_id),
                version: dlc.version,
                kind: "dlc",
                folder: None,
                status: Some("no extractable filesystem"),
            });
            continue;
        }
        (ctx.log)(format!(
            "Extracting DLC {:016X} v{} -> {}",
            dlc.title_id,
            dlc.version,
            root.display()
        ));
        for entry in &data_entries {
            let target_dir = if data_entries.len() == 1 {
                root.clone()
            } else {
                root.join(format!("content-{}", entry.id_offset))
            };
            let part_label = if data_entries.len() == 1 {
                "romfs".into()
            } else {
                format!("content-{} / romfs", entry.id_offset)
            };
            let target_key = format!("dlc:{:016X}:content:{}", dlc.title_id, entry.id_offset);
            let romfs_dir = target_dir.join("romfs");
            if state.completed_targets.contains(&target_key) && romfs_dir.is_dir() {
                (ctx.log)(format!("  [{part_label}] already extracted, skipping"));
                continue;
            }
            if romfs_dir.exists() {
                let _ = fs::remove_dir_all(&romfs_dir);
            }
            let source = nca_sources
                .get(&entry.content_id_hex())
                .ctx("Missing DLC Data NCA")?;
            let (files, bytes) = extract_romfs(
                source,
                0,
                None,
                &romfs_dir,
                "Extracting DLC…",
                &part_label,
                &mut ctx,
            )?;
            total_files += files;
            total_bytes += bytes;
            state.completed_targets.push(target_key);
            save_state(out_dir, &state)?;
        }
        results.push(NativeEntry {
            title_id: format!("{:016X}", dlc.title_id),
            version: dlc.version,
            kind: "dlc",
            folder: Some(root.to_string_lossy().into_owned()),
            status: None,
        });
    }

    (!ctx.cancelled.load(Ordering::SeqCst))
        .or_err("Cancelled. Partial output was retained for resume.")?;
    (!results.is_empty()).or_err("No base game or DLC content found.")?;
    fs::write(
        out_dir.join("extraction.json"),
        serde_json::to_string_pretty(&results).ctx("serialize manifest")?,
    )
    .ctx("write extraction.json")?;
    let _ = fs::remove_file(out_dir.join(STATE_FILE_NAME));
    if let Some(dir) = work_dir {
        let _ = fs::remove_dir_all(dir);
    }
    (ctx.log)(format!(
        "Done. Extracted {total_files} files ({}) to {}.",
        format_size(total_bytes),
        out_dir.display()
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ncz_progress_state_transitions() {
        let mut state = NczProgressState::new(vec![("Base".into(), 100), ("Update".into(), 200)]);
        let ev = state.snapshot();
        assert_eq!(
            (ev.stage.as_str(), ev.byte_progress, ev.current.as_str()),
            ("Decompressing NCZ (1/2)", Some((0, 300)), "")
        );
        state.0 = vec![
            NczJobProgress {
                label: "Base".into(),
                phase: NczPhase::Decompressing,
                done: 100,
                total: 400,
            },
            NczJobProgress {
                label: "Update".into(),
                phase: NczPhase::Decompressing,
                done: 100,
                total: 500,
            },
        ];
        let ev = state.snapshot();
        assert_eq!(
            (ev.byte_progress, ev.current.as_str()),
            (Some((200, 900)), "Base (25%) · Update (20%)")
        );
        state.0[1].phase = NczPhase::Done;
        state.0[1].done = 500;
        let ev = state.snapshot();
        assert_eq!(
            (ev.stage.as_str(), ev.byte_progress, ev.current.as_str()),
            ("Decompressing NCZ (2/2)", Some((600, 900)), "Base (25%)")
        );
        state.0[0].phase = NczPhase::Done;
        state.0[0].done = 400;
        let ev = state.snapshot();
        assert_eq!(
            (ev.byte_progress, ev.percentage(), ev.current.as_str()),
            (Some((900, 900)), Some(100.0), "")
        );
    }
}
