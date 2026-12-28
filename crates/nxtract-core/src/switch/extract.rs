use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::extractor::ProgressEvent;
use crate::ncz::decompress_ncz;
use crate::switch::cnmt::{Cnmt, ContentMetaType, ContentType};
use crate::switch::io::SubReader;
use crate::switch::keys::KeySet;
use crate::switch::nca::{EncryptionType, FsType, Nca};
use crate::switch::pfs::Pfs0;
use crate::switch::ticket::TitleKeyStore;
use crate::switch::xci::Xci;
use crate::switch::{FormatKind, detect_format};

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

/// Pure-Rust streaming extraction for `.nsp`, `.nsz`, `.xci`, and `.xcz` packages.
///
/// Streams `.nsp` and `.xci` NCAs directly from their containers without copying NCAs to disk.
/// `.ncz` entries inside `.nsz`/`.xcz` are decompressed to a temporary directory that is
/// automatically removed when extraction completes or fails.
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

    let keyset = KeySet::from_file(keys_path)?;
    let mut title_keys = TitleKeyStore::from_keyset(&keyset);
    let mut nca_sources: HashMap<String, NcaSource> = HashMap::new();
    let mut cnmt_sources: Vec<(String, NcaSource)> = Vec::new();

    // Temp dir used only if any input contains .ncz entries.
    let mut ncz_temp_dir: Option<tempfile::TempDir> = None;
    let mut pending_ncz: Vec<(String, PathBuf, u64, u64)> = Vec::new();

    // Pass 1: Index all containers, load tickets, and collect .cnmt.nca + content NCAs.
    for input in inputs {
        if cancelled.load(Ordering::SeqCst) {
            return Err("Extraction cancelled.".to_string());
        }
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

    // Pass 2: Decrypt and parse all .cnmt.nca files in memory (also acts as early keygen check).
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

    fs::create_dir_all(out_dir)
        .map_err(|e| format!("Failed to create output dir {}: {e}", out_dir.display()))?;

    // Pass 3: Decompress only needed .ncz files (if any) into a temp dir inside out_dir.
    if !pending_ncz.is_empty() {
        let needed_ids: std::collections::HashSet<String> = titles
            .iter()
            .flat_map(|t| t.contents.iter())
            .filter(|c| matches!(c.content_type, ContentType::Program | ContentType::Data))
            .map(|c| c.content_id_hex())
            .collect();

        let td = tempfile::tempdir_in(out_dir)
            .map_err(|e| format!("Failed to create temp dir for NCZ decompression: {e}"))?;
        for (cid, container_path, offset, len) in pending_ncz {
            if !needed_ids.contains(&cid) {
                continue;
            }
            if cancelled.load(Ordering::SeqCst) {
                return Err("Extraction cancelled.".to_string());
            }
            let ncz_tmp = td.path().join(format!("{cid}.ncz"));
            let nca_tmp = td.path().join(format!("{cid}.nca"));
            log(format!("Decompressing {cid}.ncz..."));
            {
                let file = File::open(&container_path)
                    .map_err(|e| format!("Failed to open {}: {e}", container_path.display()))?;
                let mut sub = SubReader::new(file, offset, len)
                    .map_err(|e| format!("Failed to slice {cid}.ncz: {e}"))?;
                let mut out_f = File::create(&ncz_tmp)
                    .map_err(|e| format!("Failed to create temp NCZ {cid}: {e}"))?;
                std::io::copy(&mut sub, &mut out_f)
                    .map_err(|e| format!("Failed to copy temp NCZ {cid}: {e}"))?;
            }
            decompress_ncz(&ncz_tmp, &nca_tmp, &cancelled, |_, _| {})?;
            let _ = fs::remove_file(&ncz_tmp);
            nca_sources.insert(cid, NcaSource::File(nca_tmp));
        }
        ncz_temp_dir = Some(td);
    }

    // Pass 4: Extract Base (+ Update via BKTR) Programs.
    let mut extracted_any = false;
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

            // Section 0: ExeFS (PFS0)
            if active_nca
                .header()
                .fs_headers
                .first()
                .and_then(|h| h.as_ref())
                .is_some_and(|h| h.fs_type == FsType::PartitionFs)
            {
                let exefs_dir = target.join("exefs");
                log(format!("  Program {index}: ExeFS"));
                let mut exefs = active_nca.open_pfs0_section(0)?;
                exefs.extract_all(&exefs_dir, &cancelled)?;
            }

            // Section 1: RomFS (standalone or BKTR-patched)
            if let Some(fs1) = active_nca
                .header()
                .fs_headers
                .get(1)
                .and_then(|h| h.as_ref())
                .cloned()
                && fs1.fs_type == FsType::RomFs
            {
                let romfs_dir = target.join("romfs");
                let stage = format!("Program {index}: RomFS");
                log(format!("  {stage}"));
                if fs1.encryption_type == EncryptionType::AesCtrEx {
                    let base_src = nca_sources
                        .get(base_cid)
                        .ok_or_else(|| format!("Missing base Program NCA {base_cid}.nca"))?;
                    let mut base_nca = Nca::open(base_src.open()?, &keyset, &title_keys)?;
                    let mut romfs = active_nca.open_patched_romfs_section(1, &mut base_nca, 1)?;
                    romfs.extract_all(&romfs_dir, &stage, &cancelled, progress)?;
                } else {
                    let mut romfs = active_nca.open_romfs_section(1)?;
                    romfs.extract_all(&romfs_dir, &stage, &cancelled, progress)?;
                }
            }
            extracted_any = true;
        }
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
            extracted_any = true;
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
            let romfs_dir = target.join("romfs");
            let src = nca_sources
                .get(&cid)
                .ok_or_else(|| format!("Missing DLC Data NCA {cid}.nca"))?;
            let mut nca = Nca::open(src.open()?, &keyset, &title_keys)?;
            let stage = format!("DLC {:016X} RomFS", dlc.title_id);
            let mut romfs = nca.open_romfs_section(0)?;
            romfs.extract_all(&romfs_dir, &stage, &cancelled, progress)?;
            extracted_any = true;
        }
    }

    drop(ncz_temp_dir);

    if !extracted_any {
        return Err("No base game or DLC content found.".to_string());
    }
    Ok(())
}
