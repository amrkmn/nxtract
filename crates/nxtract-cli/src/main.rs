mod completions;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::completions::Shell;
use indicatif::{ProgressBar, ProgressStyle};

use nxtract_core::config::{config_path, load_config};
use nxtract_core::extractor::{
    APP_NAME, APP_VERSION, InputBatchKind, ProgressEvent, ResumeStatus, check_resumable,
    classify_inputs, detect_prod_keys, expand_user_path, is_nup_path, is_nx_path,
    max_key_generation_in_keys,
};
use nxtract_core::nup::{NupContainer, extract_nups};
use nxtract_core::nx::{NxArchive, extract_nx_archives};
use nxtract_core::switch::{
    FormatKind,
    cert::parse_cert_chain,
    cnmt::{Cnmt, ContentType},
    detect_format_with_path,
    exec::{NroHeader, NsoHeader},
    extract::extract_switch_packages_native,
    firmware::{Ini1, Kip1Header, Pk11Header, Pk21Header},
    keys::KeySet,
    nacp::Nacp,
    nax0::Nax0Header,
    nca::Nca,
    npdm::Npdm,
    pfs::{Hfs0, Pfs0},
    romfs::RomFs,
    save::SaveHeader,
    ticket::{Ticket, TitleKeyStore},
    xci::Xci,
};
const VERIFY_BUF_SIZE: usize = 1024 * 1024;
const VERIFY_PROGRESS_BATCH: u64 = 2 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum CliCommand {
    Help,
    Version,
    Detect {
        keys: Option<PathBuf>,
    },
    Inspect {
        inputs: Vec<PathBuf>,
        keys: Option<PathBuf>,
    },
    Status {
        output: PathBuf,
        inputs: Vec<PathBuf>,
    },
    Extract {
        inputs: Vec<PathBuf>,
        output: PathBuf,
        keys: Option<PathBuf>,
        partition: Option<String>,
        verify: bool,
        quiet: bool,
    },
    Verify {
        dir_a: PathBuf,
        dir_b: PathBuf,
        ignore_meta: bool,
        jobs: Option<usize>,
        quiet: bool,
    },
    Completions {
        shell: Option<Shell>,
    },
}

fn print_help() {
    println!(
        "{APP_NAME} CLI {APP_VERSION}
Headless CLI for extracting and inspecting Nintendo Switch packages.

USAGE:
    nxtract-cli <COMMAND> [OPTIONS]

COMMANDS:
    extract <INPUT>... -o <OUTPUT>
        Extract supported Switch package files.
        Options:
            -o, --output <DIR>    Output directory (must be new, empty, or resumable)
            --partition <NAME>    Extract XCI partition(s) directly (update, normal, secure, logo, or all)
            --keys <PATH>         Override path to prod.keys
            --no-verify           Skip SHA-256 verification for NUP/NX extraction
            -q, --quiet           Suppress progress updates (still prints errors)

    inspect <INPUT>...
        Inspect supported Switch containers, archives, and asset files.
        Options:
            --keys <PATH>         Path to prod.keys (decrypts CNMT/NACP/NCA metadata)

    detect
        Show detected config.json, prod.keys, and max key generation.
        (Never prints secret key values.)
        Options:
            --keys <PATH>         Check a specific prod.keys file

    status <OUTPUT> <INPUT>...
        Check checkpoint resume status for an output folder and input list.

    verify <DIR_A> <DIR_B>
        Compare two extracted directory trees (relative paths, sizes, byte-for-byte contents).
        Options:
            --ignore-meta         Skip .nxtract-state.json, extraction.json, and _nsp_work_*
            -j, --jobs <N>        Number of parallel comparison workers (default: up to 4)
            -q, --quiet           Suppress progress updates (still prints errors)

    completions <SHELL>
        Print shell completion script to stdout (bash, zsh, fish, powershell).

    help, -h, --help              Print this help message
    version, -V, --version        Print version information"
    );
}

fn parse_args(args: &[String]) -> Result<CliCommand, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(CliCommand::Help);
    };

    match first {
        "-h" | "--help" | "help" => Ok(CliCommand::Help),
        "-V" | "--version" | "version" => Ok(CliCommand::Version),
        "detect" => parse_detect(&args[1..]),
        "inspect" => parse_inspect(&args[1..]),
        "status" => parse_status(&args[1..]),
        "extract" => parse_extract(&args[1..]),
        "verify" => parse_verify(&args[1..]),
        "completions" => parse_completions(&args[1..]),
        other => Err(format!(
            "Unknown command: {other}\nRun `nxtract-cli --help` for usage."
        )),
    }
}

fn take_value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("Option {flag} requires a value."))
}

fn parse_detect(args: &[String]) -> Result<CliCommand, String> {
    let mut keys = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--keys" => keys = Some(expand_user_path(take_value(args, &mut i, "--keys")?)),
            "-h" | "--help" => return Ok(CliCommand::Help),
            other => return Err(format!("Unexpected argument for detect: {other}")),
        }
        i += 1;
    }
    Ok(CliCommand::Detect { keys })
}

fn parse_inspect(args: &[String]) -> Result<CliCommand, String> {
    let mut inputs = Vec::new();
    let mut keys = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--keys" => keys = Some(expand_user_path(take_value(args, &mut i, "--keys")?)),
            "--native" | "--tree" => {}
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--" => {
                for rem in &args[i + 1..] {
                    inputs.push(expand_user_path(rem));
                }
                break;
            }
            s if s.starts_with('-') => {
                return Err(format!("Unknown option for inspect: {s}"));
            }
            path => inputs.push(expand_user_path(path)),
        }
        i += 1;
    }
    if inputs.is_empty() {
        return Err("inspect requires at least one input file.".to_string());
    }
    Ok(CliCommand::Inspect { inputs, keys })
}

fn parse_status(args: &[String]) -> Result<CliCommand, String> {
    let mut positional = Vec::new();
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            _ => positional.push(expand_user_path(a)),
        }
    }
    if positional.len() < 2 {
        return Err("status requires <OUTPUT> and at least one <INPUT>.".to_string());
    }
    let output = positional.remove(0);
    Ok(CliCommand::Status {
        output,
        inputs: positional,
    })
}

fn parse_extract(args: &[String]) -> Result<CliCommand, String> {
    let mut inputs = Vec::new();
    let mut output = None;
    let mut keys = None;
    let mut partition = None;
    let mut verify = true;
    let mut quiet = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                output = Some(expand_user_path(take_value(args, &mut i, "--output")?));
            }
            "--partition" => {
                partition = Some(take_value(args, &mut i, "--partition")?.to_string());
            }
            "--keys" => keys = Some(expand_user_path(take_value(args, &mut i, "--keys")?)),
            "--no-verify" => verify = false,
            "-q" | "--quiet" => quiet = true,
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--" => {
                for rem in &args[i + 1..] {
                    inputs.push(expand_user_path(rem));
                }
                break;
            }
            s if s.starts_with('-') => {
                return Err(format!("Unknown option for extract: {s}"));
            }
            path => inputs.push(expand_user_path(path)),
        }
        i += 1;
    }
    if inputs.is_empty() {
        return Err("extract requires at least one input file.".to_string());
    }
    let output = output.ok_or_else(|| "extract requires -o/--output <DIR>.".to_string())?;
    Ok(CliCommand::Extract {
        inputs,
        output,
        keys,
        partition,
        verify,
        quiet,
    })
}

fn parse_verify(args: &[String]) -> Result<CliCommand, String> {
    let mut positional = Vec::new();
    let mut ignore_meta = false;
    let mut jobs = None;
    let mut quiet = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ignore-meta" => ignore_meta = true,
            "-j" | "--jobs" => {
                let raw = take_value(args, &mut i, "--jobs")?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("Invalid value for --jobs: {raw} (expected >= 1)"))?;
                if parsed == 0 {
                    return Err("Invalid value for --jobs: 0 (expected >= 1)".to_string());
                }
                jobs = Some(parsed);
            }
            "-q" | "--quiet" => quiet = true,
            "-h" | "--help" => return Ok(CliCommand::Help),
            s if s.starts_with('-') => return Err(format!("Unknown option for verify: {s}")),
            path => positional.push(expand_user_path(path)),
        }
        i += 1;
    }
    if positional.len() != 2 {
        return Err("verify requires exactly two directories: <DIR_A> <DIR_B>.".to_string());
    }
    let dir_b = positional.pop().unwrap();
    let dir_a = positional.pop().unwrap();
    Ok(CliCommand::Verify {
        dir_a,
        dir_b,
        ignore_meta,
        jobs,
        quiet,
    })
}

fn print_completions_help() {
    println!(
        "Generate shell completion scripts for nxtract-cli.

USAGE:
    nxtract-cli completions <SHELL>

SHELLS:
    bash          Bash completion script
    zsh           Zsh completion script
    fish          Fish completion script
    powershell    PowerShell completion script (alias: pwsh)

EXAMPLES:
    nxtract-cli completions bash > ~/.local/share/bash-completion/completions/nxtract-cli
    nxtract-cli completions zsh > ~/.zfunc/_nxtract-cli
    nxtract-cli completions fish > ~/.config/fish/completions/nxtract-cli.fish
    nxtract-cli completions powershell | Out-String | Invoke-Expression"
    );
}

fn parse_completions(args: &[String]) -> Result<CliCommand, String> {
    let mut shell_arg: Option<&str> = None;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return Ok(CliCommand::Completions { shell: None }),
            s if s.starts_with('-') => {
                return Err(format!("Unknown option for completions: {s}"));
            }
            val => {
                if shell_arg.is_some() {
                    return Err(format!("Unexpected argument for completions: {val}"));
                }
                shell_arg = Some(val);
            }
        }
    }
    let Some(name) = shell_arg else {
        return Ok(CliCommand::Completions { shell: None });
    };
    Ok(CliCommand::Completions {
        shell: Some(Shell::parse(name)?),
    })
}

fn resolve_keys(keys_override: Option<&Path>) -> Option<PathBuf> {
    let cfg = load_config();
    keys_override
        .map(Path::to_path_buf)
        .or_else(|| {
            cfg.keys_path
                .as_deref()
                .map(expand_user_path)
                .filter(|p| p.is_file())
        })
        .or_else(detect_prod_keys)
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut unit = 0usize;
    while val >= 1024.0 && unit + 1 < UNITS.len() {
        val /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[unit])
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn cmd_detect(keys_override: Option<&Path>) -> Result<(), String> {
    let cfg_path = config_path();
    let keys = resolve_keys(keys_override);

    println!(
        "config.json: {}",
        cfg_path
            .as_ref()
            .map(|p| {
                if p.is_file() {
                    format!("{}", p.display())
                } else {
                    format!("{} (not created)", p.display())
                }
            })
            .unwrap_or_else(|| "(unavailable)".to_string())
    );
    println!("backend:     built-in");
    match keys {
        Some(ref p) if p.is_file() => {
            let kg = max_key_generation_in_keys(p)
                .map(|g| {
                    format!(
                        "max Key Generation {g} (master_key_{:02x})",
                        g.saturating_sub(1)
                    )
                })
                .unwrap_or_else(|| "key generation unknown".to_string());
            println!("prod.keys:   {} ({kg})", p.display());
        }
        Some(ref p) => println!("prod.keys:   {} (not found)", p.display()),
        None => println!("prod.keys:   (not found)"),
    }
    Ok(())
}

fn print_cnmt_summary(name: &str, cnmt: &nxtract_core::switch::cnmt::Cnmt) {
    println!("[CNMT] {name}");
    println!("  TitleId:       {:016x}", cnmt.title_id);
    println!("  Version:       {}", cnmt.version);
    println!("  Type:          {}", cnmt.meta_type.label());
    if let Some(app_id) = cnmt.application_id {
        println!("  ApplicationId: {app_id:016x}");
    }
    println!("  Contents:      {}", cnmt.contents.len());
    for entry in &cnmt.contents {
        println!(
            "    - {:<16} {} ({})",
            entry.content_type.label(),
            entry.content_id_hex(),
            format_bytes(entry.size)
        );
    }
}

fn print_nacp_summary(nacp: &Nacp) {
    println!("[NACP]");
    if let Some((name, publisher)) = nacp.primary_title() {
        println!("  Title:          {name}");
        if !publisher.is_empty() {
            println!("  Publisher:      {publisher}");
        }
    }
    if !nacp.display_version.is_empty() {
        println!("  DisplayVersion: {}", nacp.display_version);
    }
    if !nacp.product_code.is_empty() {
        println!("  ProductCode:    {}", nacp.product_code);
    }
    println!("  Languages:      {}", nacp.titles.len());
}

fn try_print_control_nacp<R: Read + std::io::Seek>(
    nca_reader: R,
    ks: &KeySet,
    tks: &TitleKeyStore,
) {
    let Ok(mut nca) = Nca::open(nca_reader, ks, tks) else {
        return;
    };
    let Ok(mut romfs) = nca.open_romfs_section(0) else {
        return;
    };
    let Some(idx) = romfs.files().iter().position(|f| {
        f.rel_path
            .to_string_lossy()
            .eq_ignore_ascii_case("control.nacp")
    }) else {
        return;
    };
    if let Ok(mut sub) = romfs.open_file(idx) {
        let mut buf = Vec::new();
        if sub.read_to_end(&mut buf).is_ok()
            && let Ok(nacp) = Nacp::parse(&buf)
        {
            print_nacp_summary(&nacp);
        }
    }
}

fn inspect_native_container(path: &Path, keys_path: Option<&Path>) -> Result<(), String> {
    let mut file =
        File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    let kind = detect_format_with_path(&mut file, path)
        .map_err(|e| format!("Failed to detect format of {}: {e}", path.display()))?;

    let keyset = match keys_path {
        Some(kp) => Some(KeySet::from_file(kp)?),
        None => None,
    };

    match kind {
        FormatKind::Pfs0 => {
            let mut pfs = Pfs0::open(file)?;
            println!("[PartitionFs]");
            println!("  Type:        PFS0");
            println!("  FileNum:     {}", pfs.entries().len());
            println!("[PartitionFs/Tree]");
            println!(" Root:/");
            for entry in pfs.entries() {
                println!("  {}", entry.name);
            }
            if let Some(ref ks) = keyset {
                let mut tks = TitleKeyStore::from_keyset(ks);
                let names: Vec<String> = pfs.entries().iter().map(|e| e.name.clone()).collect();
                for name in &names {
                    if name.to_ascii_lowercase().ends_with(".tik") {
                        let mut sub = pfs.open_entry(name)?;
                        let mut buf = Vec::new();
                        sub.read_to_end(&mut buf)
                            .map_err(|e| format!("Failed to read {name}: {e}"))?;
                        tks.add_ticket_bytes(&buf, ks)?;
                    }
                }
                let mut control_ids = Vec::new();
                for name in &names {
                    if name.to_ascii_lowercase().ends_with(".cnmt.nca") {
                        let sub = pfs.open_entry(name)?;
                        let mut nca = Nca::open(sub, ks, &tks)?;
                        let cnmt = nca.read_cnmt()?;
                        for c in &cnmt.contents {
                            if c.content_type == ContentType::Control {
                                control_ids.push(format!("{}.nca", c.content_id_hex()));
                            }
                        }
                        print_cnmt_summary(name, &cnmt);
                    }
                }
                for ctrl_name in control_ids {
                    if pfs.find_entry(&ctrl_name).is_some()
                        && let Ok(sub) = pfs.open_entry(&ctrl_name)
                    {
                        try_print_control_nacp(sub, ks, &tks);
                    }
                }
            }
            Ok(())
        }
        FormatKind::Hfs0 => {
            let hfs = Hfs0::open(file)?;
            println!("[PartitionFs]");
            println!("  Type:        HFS0");
            println!("  FileNum:     {}", hfs.entries().len());
            println!("[PartitionFs/Tree]");
            println!(" Root:/");
            for entry in hfs.entries() {
                println!("  {}", entry.name);
            }
            Ok(())
        }
        FormatKind::Xci => {
            let mut xci = Xci::open(file)?;
            let header = xci.header().clone();
            let part_names: Vec<String> =
                xci.root_entries().iter().map(|e| e.name.clone()).collect();
            let mut partitions = Vec::with_capacity(part_names.len());
            let mut total_files = 0usize;
            for name in &part_names {
                let part = xci.partition(name)?;
                let names: Vec<String> = part.entries().iter().map(|e| e.name.clone()).collect();
                total_files += names.len();
                partitions.push((name.clone(), names));
            }

            println!("[GameCard/Header]");
            println!("  CardHeaderVersion:      {}", header.card_header_version);
            println!("  PackageId:              0x{:016x}", header.package_id);
            println!("  Flags:                  0x{:02x}", header.flags);
            println!("[PartitionFs]");
            println!("  Type:      Nested HFS0");
            println!("  DirNum:    {}", partitions.len());
            println!("  FileNum:   {total_files}");
            println!("[PartitionFs/Tree]");
            println!(" gamecard:/");
            for (part_name, files) in &partitions {
                println!("  {part_name}/");
                for name in files {
                    println!("   {name}");
                }
            }

            if let Some(ref ks) = keyset
                && xci.root_entries().iter().any(|e| e.name == "secure")
            {
                let mut secure = xci.partition("secure")?;
                let mut tks = TitleKeyStore::from_keyset(ks);
                let sec_names: Vec<String> =
                    secure.entries().iter().map(|e| e.name.clone()).collect();
                for name in &sec_names {
                    if name.to_ascii_lowercase().ends_with(".tik") {
                        let mut sub = secure.open_entry(name)?;
                        let mut buf = Vec::new();
                        sub.read_to_end(&mut buf)
                            .map_err(|e| format!("Failed to read {name}: {e}"))?;
                        tks.add_ticket_bytes(&buf, ks)?;
                    }
                }
                let mut control_ids = Vec::new();
                for name in &sec_names {
                    if name.to_ascii_lowercase().ends_with(".cnmt.nca") {
                        let sub = secure.open_entry(name)?;
                        let mut nca = Nca::open(sub, ks, &tks)?;
                        let cnmt = nca.read_cnmt()?;
                        for c in &cnmt.contents {
                            if c.content_type == ContentType::Control {
                                control_ids.push(format!("{}.nca", c.content_id_hex()));
                            }
                        }
                        print_cnmt_summary(name, &cnmt);
                    }
                }
                for ctrl_name in control_ids {
                    if secure.find_entry(&ctrl_name).is_some()
                        && let Ok(sub) = secure.open_entry(&ctrl_name)
                    {
                        try_print_control_nacp(sub, ks, &tks);
                    }
                }
            }
            Ok(())
        }
        FormatKind::Nacp => {
            let nacp = Nacp::from_file(path)?;
            print_nacp_summary(&nacp);
            Ok(())
        }
        FormatKind::Cert => {
            let raw =
                fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            let certs = parse_cert_chain(&raw)?;
            println!("[CertChain] {} certificate(s)", certs.len());
            for (i, c) in certs.iter().enumerate() {
                println!(
                    "  [{i}] {} (issuer={}, key={})",
                    c.name,
                    c.issuer,
                    c.key_type.label()
                );
            }
            Ok(())
        }
        FormatKind::Tik => {
            let raw =
                fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            let tik = Ticket::parse(&raw)?;
            println!("[Ticket]");
            println!("  Issuer:       {}", tik.issuer);
            println!("  FormatVer:    {}", tik.format_version);
            println!("  TitleKeyType: {:?}", tik.title_key_type);
            println!("  MasterKeyRev: 0x{:02x}", tik.master_key_revision);
            println!("  RightsId:     {}", tik.rights_id_hex());
            Ok(())
        }
        FormatKind::Cnmt => {
            let cnmt = Cnmt::from_file(path)?;
            print_cnmt_summary(&path.display().to_string(), &cnmt);
            Ok(())
        }
        FormatKind::Npdm => {
            let npdm = Npdm::from_file(path)?;
            println!("[NPDM]");
            println!("  Name:       {}", npdm.name);
            println!("  64-bit:     {}", npdm.is_64bit);
            if let Some(pid) = npdm.program_id {
                println!("  ProgramId:  {pid:016x}");
            }
            println!("  Priority:   {}", npdm.main_thread_priority);
            println!("  StackSize:  0x{:x}", npdm.main_thread_stack_size);
            Ok(())
        }
        FormatKind::Nso0 => {
            let raw =
                fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            let nso = NsoHeader::parse(&raw)?;
            println!("[NSO0]");
            println!("  ModuleId:   {}", nso.module_id_hex());
            println!(
                "  .text:      {} (compressed={})",
                format_bytes(u64::from(nso.text.decompressed_size)),
                nso.text.compressed
            );
            println!(
                "  .ro:        {} (compressed={})",
                format_bytes(u64::from(nso.ro.decompressed_size)),
                nso.ro.compressed
            );
            println!(
                "  .data:      {} (compressed={})",
                format_bytes(u64::from(nso.data.decompressed_size)),
                nso.data.compressed
            );
            println!("  .bss:       {}", format_bytes(u64::from(nso.bss_size)));
            Ok(())
        }
        FormatKind::Nro0 => {
            let raw =
                fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            let nro = NroHeader::parse(&raw)?;
            println!("[NRO0]");
            println!("  BuildId:    {}", nro.build_id_hex());
            println!("  Size:       {}", format_bytes(u64::from(nro.size)));
            println!("  HasASET:    {}", nro.aset.is_some());
            if let Some(nacp) = nro.aset_nacp(&raw)? {
                print_nacp_summary(&nacp);
            }
            Ok(())
        }
        FormatKind::Ini1 => {
            let raw =
                fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            let ini = Ini1::parse(&raw)?;
            println!("[INI1] {} KIP1 process(es)", ini.entries.len());
            for e in &ini.entries {
                println!(
                    "  - {:<12} {:016x} ({})",
                    e.header.name,
                    e.header.title_id,
                    format_bytes(e.header.total_size as u64)
                );
            }
            Ok(())
        }
        FormatKind::Kip1 => {
            let raw =
                fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            let kip = Kip1Header::parse(&raw)?;
            println!("[KIP1]");
            println!("  Name:       {}", kip.name);
            println!("  TitleId:    {:016x}", kip.title_id);
            println!("  Priority:   {}", kip.main_thread_priority);
            println!("  TotalSize:  {}", format_bytes(kip.total_size as u64));
            Ok(())
        }
        FormatKind::Pk11 => {
            let raw =
                fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            let pk11 = Pk11Header::parse(&raw)?;
            println!("[PK11]");
            println!(
                "  Warmboot:   {}",
                format_bytes(u64::from(pk11.warmboot_size))
            );
            println!(
                "  Bootloader: {}",
                format_bytes(u64::from(pk11.bootloader_size))
            );
            println!(
                "  SecMon:     {}",
                format_bytes(u64::from(pk11.secure_monitor_size))
            );
            Ok(())
        }
        FormatKind::Pk21 => {
            let raw =
                fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            let pk21 = Pk21Header::parse_decrypted(&raw)?;
            println!("[PK21]");
            println!("  Version:    {}", pk21.version);
            for (i, &sz) in pk21.section_sizes.iter().enumerate() {
                if sz > 0 {
                    println!("  Section {i}:  {}", format_bytes(u64::from(sz)));
                }
            }
            Ok(())
        }
        FormatKind::Nax0 => {
            let mut raw = [0u8; 0x60];
            file.read_exact(&mut raw)
                .map_err(|e| format!("Failed to read NAX0 header: {e}"))?;
            let nax = Nax0Header::parse(&raw)?;
            println!("[NAX0]");
            println!("  ContentSize: {}", format_bytes(nax.content_size));
            Ok(())
        }
        FormatKind::Save => {
            let save = SaveHeader::from_file(path)?;
            println!("[SAVE / DISF]");
            println!("  Version:    0x{:08x}", save.disf_version);
            println!("  TitleId:    {:016x}", save.title_id);
            println!("  SaveId:     {:016x}", save.save_id);
            println!("  SaveType:   {}", save.save_data_type);
            println!(
                "  Blocks:     DPFS={} JNGL={} RMAP={} SAVE={}",
                save.has_dpfs, save.has_jngl, save.has_rmap, save.has_save_block
            );
            Ok(())
        }
        FormatKind::RomFs => {
            let romfs = RomFs::open(file)?;
            println!("[RomFS]");
            println!("  Dirs:       {}", romfs.dirs().len());
            println!("  Files:      {}", romfs.files().len());
            println!("  TotalSize:  {}", format_bytes(romfs.total_bytes()));
            Ok(())
        }
        FormatKind::Nca => {
            let ks = keyset
                .as_ref()
                .ok_or_else(|| "Inspecting standalone .nca requires --keys <PATH>.".to_string())?;
            let tks = TitleKeyStore::from_keyset(ks);
            let nca = Nca::open(file, ks, &tks)?;
            let h = nca.header();
            println!("[NCA]");
            println!("  Magic:       {}", h.magic.label());
            println!("  ContentType: {}", h.content_type.label());
            println!("  ProgramId:   {:016x}", h.program_id);
            println!(
                "  KeyGen:      {} (idx 0x{:02x})",
                h.effective_key_generation(),
                h.key_index()
            );
            if h.has_rights_id() {
                println!("  RightsId:    {}", h.rights_id_hex());
            }
            for (i, fs_hdr) in h.fs_headers.iter().enumerate() {
                if let Some(f) = fs_hdr {
                    let mut flags = Vec::new();
                    if f.bktr_info.is_some() {
                        flags.push("BKTR");
                    }
                    if f.sparse_info.is_some() {
                        flags.push("Sparse");
                    }
                    if let Some(ci) = f.compression_info {
                        flags.push("Compressed");
                        println!(
                            "    CompressionInfo: offset=0x{:x} size=0x{:x} ver={} entries={}",
                            ci.bucket_offset, ci.bucket_size, ci.version, ci.entry_count
                        );
                    }
                    let flag_str = if flags.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", flags.join(", "))
                    };
                    println!(
                        "  Section {i}:   {:?} / {:?} / {:?} ({}){flag_str}",
                        f.fs_type,
                        f.hash_type,
                        f.encryption_type,
                        format_bytes(h.section_entries[i].byte_len())
                    );
                }
            }
            Ok(())
        }
        FormatKind::Nup => Err("Use standard inspect for .nup files.".to_string()),
        FormatKind::Unknown => Err(format!(
            "Unsupported or unrecognized Switch format: {}",
            path.display()
        )),
    }
}

fn cmd_inspect(inputs: &[PathBuf], keys_override: Option<&Path>) -> Result<(), String> {
    for (idx, path) in inputs.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        if !path.is_file() {
            return Err(format!("File not found: {}", path.display()));
        }
        let size = fs::metadata(path)
            .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?
            .len();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_uppercase())
            .unwrap_or_else(|| "(none)".to_string());

        println!("File: {}", path.display());
        println!("Type: {ext} ({})", format_bytes(size));

        if is_nx_path(path) {
            let archive = NxArchive::open(path)?;
            let (maj, min) = archive.version();
            println!(
                "Format: NX {maj}.{min} (generation {}, {} blocks)",
                archive.generation(),
                archive.block_count()
            );
            println!("Applications: {}", archive.applications().len());
            for (ai, app) in archive.applications().iter().enumerate() {
                println!("  [{ai}] {:016X} ({})", app.id, app.platform.label());
                if let Some(ref title) = app.title {
                    println!("      Title: {title}");
                }
                if let Some(ref publisher) = app.publisher {
                    println!("      Publisher: {publisher}");
                }
                if let Some(fw) = app.required_firmware {
                    println!("      Required firmware: {fw}");
                }
            }
            println!("Programs: {}", archive.programs().len());
            for (pi, prog) in archive.programs().iter().enumerate() {
                println!("  [{pi}] {:016X} (app {})", prog.id, prog.application_index);
            }
            println!("Snapshots: {}", archive.snapshots().len());
            for (si, snap) in archive.snapshots().iter().enumerate() {
                let kind_tag = if snap.is_tree { "tree" } else { "native/other" };
                let dv = snap
                    .display_version
                    .as_deref()
                    .map(|s| format!(" ({s})"))
                    .unwrap_or_default();
                let addon = snap
                    .addon_title_id()
                    .map(|id| format!(" dlc={id:016X}"))
                    .unwrap_or_default();
                println!(
                    "  [{si}] {} v{}{dv} [{kind_tag}{addon}] — {} files ({})",
                    snap.kind.label(),
                    snap.numeric_version,
                    snap.file_count,
                    format_bytes(snap.logical_size)
                );
            }
            if !archive.source_resources().is_empty() {
                println!("Source resources: {}", archive.source_resources().len());
            }
            if archive.has_extra_files() {
                println!("Optional extra files: yes");
            }
            continue;
        }

        if is_nup_path(path) {
            let container = NupContainer::open(path)?;
            println!("UUID: {}", hex_lower(container.uuid()));
            println!("Packages: {}", container.packages().len());
            for (pi, pkg) in container.packages().iter().enumerate() {
                let mut flags = Vec::new();
                if pkg.launch_program() {
                    flags.push("launch");
                }
                if pkg.standalone_update() {
                    flags.push("standalone-update");
                }
                let flag_str = if flags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", flags.join(", "))
                };
                println!(
                    "  [{pi}] {} {:016X} v{}{flag_str}",
                    pkg.kind.label(),
                    pkg.title_id,
                    pkg.version
                );
                if let Some(ref name) = pkg.metadata.title_name {
                    println!("      Name: {name}");
                }
                if let Some(ref dv) = pkg.metadata.display_version {
                    println!("      Display version: {dv}");
                }
                if let Some(ref publisher) = pkg.metadata.publisher {
                    println!("      Publisher: {publisher}");
                }
                println!(
                    "      ExeFS: {}, RomFS: {}",
                    if pkg.exefs_dir.is_some() { "yes" } else { "no" },
                    if pkg.romfs_dir.is_some() { "yes" } else { "no" }
                );
            }
            continue;
        }

        inspect_native_container(path, keys_override)?;
    }
    Ok(())
}

fn cmd_status(output: &Path, inputs: &[PathBuf]) -> Result<(), String> {
    let status = check_resumable(output, inputs);
    let label = match status {
        ResumeStatus::None => "none",
        ResumeStatus::Resumable => "resumable",
        ResumeStatus::DifferentInputs => "different_inputs",
    };
    println!("{label}");
    Ok(())
}

fn make_progress_printer(quiet: bool, bar: Option<ProgressBar>) -> impl FnMut(ProgressEvent) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BarMode {
        Spinner,
        Files,
        Bytes,
    }

    let bar_style = ProgressStyle::with_template(
        "[{elapsed_precise}] [{bar:32.cyan/blue}] {pos}/{len} ({percent}%) {msg}",
    )
    .unwrap()
    .progress_chars("=> ");
    let byte_bar_style = ProgressStyle::with_template(
        "[{elapsed_precise}] [{bar:32.cyan/blue}] {bytes}/{total_bytes} ({percent}%) {msg}",
    )
    .unwrap()
    .progress_chars("=> ");
    let spinner_style =
        ProgressStyle::with_template("[{elapsed_precise}] {spinner:.cyan} {msg}").unwrap();

    let mut last_stage = String::new();
    let mut last_pct: Option<i64> = None;
    let mut bar_mode = BarMode::Spinner;

    move |event: ProgressEvent| {
        if quiet {
            return;
        }
        if let Some(ref pb) = bar {
            if let Some((done, total)) = event.byte_progress
                && total > 0
            {
                if bar_mode != BarMode::Bytes {
                    pb.set_style(byte_bar_style.clone());
                    pb.disable_steady_tick();
                    bar_mode = BarMode::Bytes;
                }
                pb.set_length(total);
                pb.set_position(done.min(total));
                if event.current.is_empty() {
                    pb.set_message(event.stage);
                } else {
                    pb.set_message(format!("{} — {}", event.stage, event.current));
                }
                return;
            }
            match event.total {
                Some(total) if total > 0 => {
                    if bar_mode != BarMode::Files {
                        pb.set_style(bar_style.clone());
                        pb.disable_steady_tick();
                        bar_mode = BarMode::Files;
                    }
                    pb.set_length(total as u64);
                    pb.set_position(event.completed as u64);
                    if event.current.is_empty() {
                        pb.set_message(event.stage);
                    } else {
                        pb.set_message(format!("{} — {}", event.stage, event.current));
                    }
                }
                _ => {
                    if bar_mode != BarMode::Spinner {
                        pb.set_style(spinner_style.clone());
                        pb.enable_steady_tick(Duration::from_millis(100));
                        bar_mode = BarMode::Spinner;
                    }
                    pb.set_message(event.stage);
                    pb.tick();
                }
            }
            return;
        }

        // Non-TTY fallback: emit every whole percent or stage change.
        let pct_bucket = event.percentage().map(|p| (p * 10.0) as i64);
        if event.stage == last_stage && pct_bucket == last_pct {
            return;
        }
        let stage_changed = event.stage != last_stage;
        let whole_changed = match (pct_bucket, last_pct) {
            (Some(a), Some(b)) => a / 10 != b / 10,
            (Some(_), None) => true,
            _ => false,
        };
        if !stage_changed && !whole_changed {
            return;
        }
        last_stage.clone_from(&event.stage);
        last_pct = pct_bucket;
        if let (Some((done, total)), Some(pct)) = (event.byte_progress, event.percentage())
            && total > 0
        {
            eprintln!(
                "[{pct:5.1}%] {} ({} / {})",
                event.stage,
                format_bytes(done),
                format_bytes(total)
            );
        } else if let (Some(total), Some(pct)) = (event.total, event.percentage()) {
            eprintln!(
                "[{pct:5.1}%] {} ({}/{})",
                event.stage, event.completed, total
            );
        } else {
            eprintln!("[ ... ] {}", event.stage);
        }
    }
}

fn extract_xci_partitions(input: &Path, output: &Path, partition: &str) -> Result<(), String> {
    let file = File::open(input).map_err(|e| format!("Failed to open {}: {e}", input.display()))?;
    let mut xci = Xci::open(file)?;
    let target_names: Vec<String> = if partition.eq_ignore_ascii_case("all") {
        xci.root_entries().iter().map(|e| e.name.clone()).collect()
    } else {
        vec![partition.to_string()]
    };
    fs::create_dir_all(output)
        .map_err(|e| format!("Failed to create {}: {e}", output.display()))?;
    for name in target_names {
        let mut hfs = xci.partition(&name)?;
        let part_dir = output.join(&name);
        fs::create_dir_all(&part_dir)
            .map_err(|e| format!("Failed to create {}: {e}", part_dir.display()))?;
        let entries = hfs.entries().to_vec();
        for (i, entry) in entries.iter().enumerate() {
            let mut sub = hfs.open_index(i)?;
            let mut out = File::create(part_dir.join(&entry.name))
                .map_err(|e| format!("Failed to create {}: {e}", entry.name))?;
            io::copy(&mut sub, &mut out)
                .map_err(|e| format!("Failed to extract {}: {e}", entry.name))?;
        }
    }
    Ok(())
}

fn cmd_extract(
    inputs: &[PathBuf],
    output: &Path,
    keys_override: Option<&Path>,
    partition: Option<&str>,
    verify: bool,
    quiet: bool,
) -> Result<(), String> {
    if let Some(part) = partition {
        if inputs.len() != 1 {
            return Err("--partition requires a single .xci/.xcz input file.".to_string());
        }
        let started = Instant::now();
        extract_xci_partitions(&inputs[0], output, part)?;
        println!(
            "Extracted partition '{part}' to {} in {:.2}s",
            output.display(),
            started.elapsed().as_secs_f64()
        );
        return Ok(());
    }
    let batch_kind = classify_inputs(inputs);
    match batch_kind {
        InputBatchKind::Empty => {
            return Err("Choose at least one supported package file.".to_string());
        }
        InputBatchKind::Mixed => {
            return Err(
                "Cannot mix Switch packages, NUP archives, and NX archives in the same extraction run."
                    .to_string(),
            );
        }
        InputBatchKind::Unsupported => {
            return Err("All inputs must be supported Switch package files.".to_string());
        }
        InputBatchKind::NupOnly | InputBatchKind::NxOnly | InputBatchKind::SwitchPackages => {}
    }

    let started = Instant::now();
    let cancelled = Arc::new(AtomicBool::new(false));
    let bar = if !quiet && io::stderr().is_terminal() {
        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::with_template("[{elapsed_precise}] {spinner:.cyan} {msg}").unwrap(),
        );
        pb.enable_steady_tick(Duration::from_millis(100));
        pb.set_message("Preparing...");
        Some(pb)
    } else {
        None
    };

    let log_bar = bar.clone();
    let mut log = move |line: String| {
        if quiet {
            return;
        }
        if let Some(ref pb) = log_bar {
            pb.println(line);
        } else {
            eprintln!("{line}");
        }
    };
    let mut progress = make_progress_printer(quiet, bar.clone());

    let res = if batch_kind == InputBatchKind::NupOnly {
        extract_nups(inputs, output, verify, &cancelled, &mut log, &mut progress)
    } else if batch_kind == InputBatchKind::NxOnly {
        extract_nx_archives(inputs, output, verify, &cancelled, &mut log, &mut progress)
    } else {
        let keys_path = resolve_keys(keys_override)
            .filter(|p| p.is_file())
            .ok_or_else(|| "prod.keys not found. Pass --keys <PATH>.".to_string())?;
        extract_switch_packages_native(
            inputs,
            &keys_path,
            output,
            cancelled,
            &mut log,
            &mut progress,
        )
    };

    if let Some(pb) = bar {
        pb.finish_and_clear();
    }
    res?;

    println!(
        "Extracted to {} in {:.2}s",
        output.display(),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

fn should_ignore_meta(rel: &Path) -> bool {
    let mut components = rel.components();
    let Some(first) = components.next() else {
        return false;
    };
    let name = first.as_os_str().to_string_lossy();
    name == ".nxtract-state.json" || name == "extraction.json" || name.starts_with("_nsp_work_")
}

fn collect_tree(root: &Path, ignore_meta: bool) -> Result<BTreeMap<PathBuf, u64>, String> {
    if !root.is_dir() {
        return Err(format!("Directory not found: {}", root.display()));
    }
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir)
            .map_err(|e| format!("Failed to read directory {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("Failed to read entry: {e}"))?;
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("Failed to compute relative path: {e}"))?
                .to_path_buf();
            if ignore_meta && should_ignore_meta(&rel) {
                continue;
            }
            let ft = entry
                .file_type()
                .map_err(|e| format!("Failed to inspect {}: {e}", path.display()))?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let len = fs::metadata(&path)
                    .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?
                    .len();
                out.insert(rel, len);
            }
        }
    }
    Ok(out)
}

fn files_equal_bytes(
    path_a: &Path,
    path_b: &Path,
    buf_a: &mut [u8],
    buf_b: &mut [u8],
    mut on_bytes: impl FnMut(u64),
) -> Result<bool, String> {
    let mut file_a =
        File::open(path_a).map_err(|e| format!("Failed to open {}: {e}", path_a.display()))?;
    let mut file_b =
        File::open(path_b).map_err(|e| format!("Failed to open {}: {e}", path_b.display()))?;

    let mut pending = 0u64;
    loop {
        let mut read_a = 0usize;
        while read_a < buf_a.len() {
            let n = file_a
                .read(&mut buf_a[read_a..])
                .map_err(|e| format!("Failed to read {}: {e}", path_a.display()))?;
            if n == 0 {
                break;
            }
            read_a += n;
        }
        let mut read_b = 0usize;
        while read_b < buf_b.len() {
            let n = file_b
                .read(&mut buf_b[read_b..])
                .map_err(|e| format!("Failed to read {}: {e}", path_b.display()))?;
            if n == 0 {
                break;
            }
            read_b += n;
        }
        if read_a != read_b || buf_a[..read_a] != buf_b[..read_b] {
            if pending > 0 {
                on_bytes(pending);
            }
            return Ok(false);
        }
        if read_a == 0 {
            break;
        }
        pending = pending.saturating_add((read_a as u64).saturating_mul(2));
        if pending >= VERIFY_PROGRESS_BATCH {
            on_bytes(pending);
            pending = 0;
        }
    }
    if pending > 0 {
        on_bytes(pending);
    }
    Ok(true)
}

fn cmd_verify(
    dir_a: &Path,
    dir_b: &Path,
    ignore_meta: bool,
    jobs: Option<usize>,
    quiet: bool,
) -> Result<(), String> {
    let started = Instant::now();
    let tree_a = collect_tree(dir_a, ignore_meta)?;
    let tree_b = collect_tree(dir_b, ignore_meta)?;

    let mut mismatches = 0usize;
    let mut to_compare: Vec<(&PathBuf, u64)> = Vec::new();
    let mut total_compare_bytes = 0u64;

    for (rel, &size_a) in &tree_a {
        match tree_b.get(rel) {
            None => {
                eprintln!("MISSING in B: {}", rel.display());
                mismatches += 1;
            }
            Some(&size_b) if size_a != size_b => {
                eprintln!("SIZE MISMATCH: {} (A={size_a}, B={size_b})", rel.display());
                mismatches += 1;
            }
            Some(_) => {
                to_compare.push((rel, size_a));
                total_compare_bytes = total_compare_bytes.saturating_add(size_a.saturating_mul(2));
            }
        }
    }
    for rel in tree_b.keys() {
        if !tree_a.contains_key(rel) {
            eprintln!("MISSING in A: {}", rel.display());
            mismatches += 1;
        }
    }

    // Compare largest files first so no worker gets stuck with a huge tail job.
    to_compare.sort_by_key(|a| std::cmp::Reverse(a.1));
    let total_files = to_compare.len();

    let bar = if !quiet && io::stderr().is_terminal() && total_files > 0 {
        let pb = ProgressBar::new(total_compare_bytes.max(1));
        pb.set_style(
            ProgressStyle::with_template(
                "[{elapsed_precise}] [{bar:32.cyan/blue}] {bytes}/{total_bytes} ({percent}%) {msg}",
            )
            .unwrap()
            .progress_chars("=> "),
        );
        pb.enable_steady_tick(Duration::from_millis(100));
        Some(pb)
    } else {
        None
    };

    let print_err = |msg: String| {
        if let Some(ref pb) = bar {
            pb.println(msg);
        } else {
            eprintln!("{msg}");
        }
    };

    let next_idx = AtomicUsize::new(0);
    let done_files = AtomicUsize::new(0);
    let matched_files = AtomicUsize::new(0);
    let mismatch_count = AtomicUsize::new(0);
    let matched_bytes = AtomicU64::new(0);
    let default_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(1, 4);
    let worker_count = jobs
        .unwrap_or(default_workers)
        .max(1)
        .min(total_files.max(1));

    let first_err: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let failed = AtomicBool::new(false);

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let to_compare = &to_compare;
            let bar = &bar;
            let next_idx = &next_idx;
            let done_files = &done_files;
            let matched_files = &matched_files;
            let mismatch_count = &mismatch_count;
            let matched_bytes = &matched_bytes;
            let first_err = &first_err;
            let failed = &failed;
            scope.spawn(move || {
                let mut buf_a = vec![0u8; VERIFY_BUF_SIZE];
                let mut buf_b = vec![0u8; VERIFY_BUF_SIZE];
                loop {
                    if failed.load(Ordering::Relaxed) {
                        return;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= to_compare.len() {
                        return;
                    }
                    let (rel, size) = to_compare[idx];
                    match files_equal_bytes(
                        &dir_a.join(rel),
                        &dir_b.join(rel),
                        &mut buf_a,
                        &mut buf_b,
                        |n| {
                            if let Some(pb) = bar {
                                pb.inc(n);
                            }
                        },
                    ) {
                        Ok(true) => {
                            matched_files.fetch_add(1, Ordering::Relaxed);
                            matched_bytes.fetch_add(size, Ordering::Relaxed);
                        }
                        Ok(false) => {
                            mismatch_count.fetch_add(1, Ordering::Relaxed);
                            print_err(format!("CONTENT MISMATCH: {}", rel.display()));
                        }
                        Err(e) => {
                            failed.store(true, Ordering::Relaxed);
                            if let Ok(mut slot) = first_err.lock()
                                && slot.is_none()
                            {
                                *slot = Some(e);
                            }
                            return;
                        }
                    }
                    let done = done_files.fetch_add(1, Ordering::Relaxed) + 1;
                    if let Some(pb) = bar {
                        let name = rel
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| rel.display().to_string());
                        pb.set_message(format!("Verifying ({done}/{total_files}) — {name}"));
                    }
                }
            });
        }
    });

    if let Some(pb) = bar {
        pb.finish_and_clear();
    }
    if let Ok(mut slot) = first_err.lock()
        && let Some(err) = slot.take()
    {
        return Err(err);
    }

    mismatches += mismatch_count.load(Ordering::Relaxed);
    let matched = matched_files.load(Ordering::Relaxed);
    let total_bytes = matched_bytes.load(Ordering::Relaxed);

    if mismatches > 0 {
        return Err(format!(
            "Verification failed: {mismatches} mismatch(es), {matched} file(s) matched."
        ));
    }
    println!(
        "OK: {matched} file(s) matched ({}) in {:.2}s.",
        format_bytes(total_bytes),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

fn execute(args: &[String]) -> Result<(), String> {
    match parse_args(args)? {
        CliCommand::Help => {
            print_help();
            Ok(())
        }
        CliCommand::Version => {
            println!("{APP_NAME} {APP_VERSION}");
            Ok(())
        }
        CliCommand::Detect { keys } => cmd_detect(keys.as_deref()),
        CliCommand::Inspect { inputs, keys } => cmd_inspect(&inputs, keys.as_deref()),
        CliCommand::Status { output, inputs } => cmd_status(&output, &inputs),
        CliCommand::Extract {
            inputs,
            output,
            keys,
            partition,
            verify,
            quiet,
        } => cmd_extract(
            &inputs,
            &output,
            keys.as_deref(),
            partition.as_deref(),
            verify,
            quiet,
        ),
        CliCommand::Verify {
            dir_a,
            dir_b,
            ignore_meta,
            jobs,
            quiet,
        } => cmd_verify(&dir_a, &dir_b, ignore_meta, jobs, quiet),
        CliCommand::Completions { shell: Some(shell) } => {
            print!("{}", shell.script());
            Ok(())
        }
        CliCommand::Completions { shell: None } => {
            print_completions_help();
            Ok(())
        }
    }
}

fn run(args: &[String]) -> ExitCode {
    match execute(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "Error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run(&args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn test_parse_extract_flags() {
        let cmd = parse_args(&s(&[
            "extract",
            "base.nsp",
            "update.nsz",
            "-o",
            "out_dir",
            "--keys",
            "/tmp/prod.keys",
            "--no-verify",
            "-q",
        ]))
        .unwrap();
        assert_eq!(
            cmd,
            CliCommand::Extract {
                inputs: vec![PathBuf::from("base.nsp"), PathBuf::from("update.nsz")],
                output: PathBuf::from("out_dir"),
                keys: Some(PathBuf::from("/tmp/prod.keys")),
                partition: None,
                verify: false,
                quiet: true,
            }
        );
    }

    #[test]
    fn test_parse_extract_missing_required() {
        assert!(parse_args(&s(&["extract"])).is_err());
        assert!(parse_args(&s(&["extract", "base.nsp"])).is_err());
        assert!(parse_args(&s(&["extract", "-o", "out"])).is_err());
    }

    #[test]
    fn test_parse_inspect_status_verify_detect() {
        assert_eq!(
            parse_args(&s(&["inspect", "--native", "a.nsp"])).unwrap(),
            CliCommand::Inspect {
                inputs: vec![PathBuf::from("a.nsp")],
                keys: None,
            }
        );
        assert_eq!(
            parse_args(&s(&["status", "out", "a.nsp", "b.nsp"])).unwrap(),
            CliCommand::Status {
                output: PathBuf::from("out"),
                inputs: vec![PathBuf::from("a.nsp"), PathBuf::from("b.nsp")],
            }
        );
        assert_eq!(
            parse_args(&s(&["verify", "--ignore-meta", "-j", "2", "a", "b"])).unwrap(),
            CliCommand::Verify {
                dir_a: PathBuf::from("a"),
                dir_b: PathBuf::from("b"),
                ignore_meta: true,
                jobs: Some(2),
                quiet: false,
            }
        );
        assert!(parse_args(&s(&["verify", "--jobs", "0", "a", "b"])).is_err());
        assert_eq!(
            parse_args(&s(&["detect"])).unwrap(),
            CliCommand::Detect { keys: None }
        );
        assert_eq!(
            parse_args(&s(&["completions", "bash"])).unwrap(),
            CliCommand::Completions {
                shell: Some(Shell::Bash),
            }
        );
        assert_eq!(
            parse_args(&s(&["completions", "pwsh"])).unwrap(),
            CliCommand::Completions {
                shell: Some(Shell::PowerShell),
            }
        );
        assert_eq!(
            parse_args(&s(&["completions"])).unwrap(),
            CliCommand::Completions { shell: None }
        );
        assert_eq!(
            parse_args(&s(&["completions", "--help"])).unwrap(),
            CliCommand::Completions { shell: None }
        );
        assert!(parse_args(&s(&["completions", "unknown"])).is_err());
        assert!(parse_args(&s(&["completions", "bash", "extra"])).is_err());
    }

    #[test]
    fn test_verify_matching_and_mismatching_trees() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        fs::create_dir_all(a.join("romfs")).unwrap();
        fs::create_dir_all(b.join("romfs")).unwrap();
        fs::write(a.join("romfs/data.bin"), b"hello").unwrap();
        fs::write(b.join("romfs/data.bin"), b"hello").unwrap();
        fs::write(a.join("extraction.json"), b"[]").unwrap();

        assert!(cmd_verify(&a, &b, true, Some(2), true).is_ok());
        assert!(cmd_verify(&a, &b, false, None, true).is_err());

        fs::write(b.join("romfs/data.bin"), b"world").unwrap();
        let err = cmd_verify(&a, &b, true, Some(1), true).unwrap_err();
        assert!(err.contains("1 mismatch"), "got: {err}");
    }

    #[test]
    fn test_parse_help_version_and_unknown() {
        for flag in ["-h", "--help", "help"] {
            assert_eq!(parse_args(&s(&[flag])).unwrap(), CliCommand::Help);
        }
        for flag in ["-V", "--version", "version"] {
            assert_eq!(parse_args(&s(&[flag])).unwrap(), CliCommand::Version);
        }

        let err = parse_args(&s(&["not-a-command"])).unwrap_err();
        assert!(err.contains("Unknown command: not-a-command"));
        assert!(err.contains("nxtract-cli --help"));
    }

    #[test]
    fn test_run_exit_codes() {
        assert_eq!(run(&s(&["--help"])), ExitCode::SUCCESS);
        assert_eq!(run(&s(&["--version"])), ExitCode::SUCCESS);
        assert_eq!(run(&s(&["unknown-subcommand"])), ExitCode::FAILURE);
    }

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.00 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MiB");
    }
}
