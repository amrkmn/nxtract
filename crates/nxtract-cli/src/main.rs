mod completions;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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

fn take_value<'a>(args: &'a [String], index: &mut usize, flag: &str) -> Result<&'a str, String> {
    *index += 1;
    args.get(*index)
        .map(String::as_str)
        .ok_or_else(|| format!("Option {flag} requires a value."))
}

fn parse_args(args: &[String]) -> Result<CliCommand, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(CliCommand::Help);
    };
    let rest = &args[1..];
    match first {
        "-h" | "--help" | "help" => Ok(CliCommand::Help),
        "-V" | "--version" | "version" => Ok(CliCommand::Version),
        "detect" => parse_detect(rest),
        "inspect" => parse_inspect(rest),
        "status" => parse_status(rest),
        "extract" => parse_extract(rest),
        "verify" => parse_verify(rest),
        "completions" => parse_completions(rest),
        other => Err(format!(
            "Unknown command: {other}\nRun `nxtract-cli --help` for usage."
        )),
    }
}

fn parse_detect(args: &[String]) -> Result<CliCommand, String> {
    let (mut keys, mut index) = (None, 0);
    while index < args.len() {
        match args[index].as_str() {
            "--keys" => keys = Some(expand_user_path(take_value(args, &mut index, "--keys")?)),
            "-h" | "--help" => return Ok(CliCommand::Help),
            other => return Err(format!("Unexpected argument for detect: {other}")),
        }
        index += 1;
    }
    Ok(CliCommand::Detect { keys })
}

fn parse_inspect(args: &[String]) -> Result<CliCommand, String> {
    let (mut inputs, mut keys, mut index) = (Vec::new(), None, 0);
    while index < args.len() {
        match args[index].as_str() {
            "--keys" => keys = Some(expand_user_path(take_value(args, &mut index, "--keys")?)),
            "--native" | "--tree" => {}
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--" => {
                inputs.extend(args[index + 1..].iter().map(|path| expand_user_path(path)));
                break;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("Unknown option for inspect: {flag}"));
            }
            path => inputs.push(expand_user_path(path)),
        }
        index += 1;
    }
    if inputs.is_empty() {
        return Err("inspect requires at least one input file.".into());
    }
    Ok(CliCommand::Inspect { inputs, keys })
}

fn parse_status(args: &[String]) -> Result<CliCommand, String> {
    let mut positional = Vec::new();
    for arg in args {
        if matches!(arg.as_str(), "-h" | "--help") {
            return Ok(CliCommand::Help);
        }
        positional.push(expand_user_path(arg));
    }
    if positional.len() < 2 {
        return Err("status requires <OUTPUT> and at least one <INPUT>.".into());
    }
    let output = positional.remove(0);
    Ok(CliCommand::Status {
        output,
        inputs: positional,
    })
}

fn parse_extract(args: &[String]) -> Result<CliCommand, String> {
    let (mut inputs, mut output, mut keys, mut partition) = (Vec::new(), None, None, None);
    let (mut verify, mut quiet, mut index) = (true, false, 0);
    while index < args.len() {
        match args[index].as_str() {
            "-o" | "--output" => {
                output = Some(expand_user_path(take_value(args, &mut index, "--output")?))
            }
            "--partition" => partition = Some(take_value(args, &mut index, "--partition")?.into()),
            "--keys" => keys = Some(expand_user_path(take_value(args, &mut index, "--keys")?)),
            "--no-verify" => verify = false,
            "-q" | "--quiet" => quiet = true,
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--" => {
                inputs.extend(args[index + 1..].iter().map(|path| expand_user_path(path)));
                break;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("Unknown option for extract: {flag}"));
            }
            path => inputs.push(expand_user_path(path)),
        }
        index += 1;
    }
    if inputs.is_empty() {
        return Err("extract requires at least one input file.".into());
    }
    let output = output.ok_or("extract requires -o/--output <DIR>.")?;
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
    let (mut positional, mut ignore_meta, mut jobs, mut quiet, mut index) =
        (Vec::new(), false, None, false, 0);
    while index < args.len() {
        match args[index].as_str() {
            "--ignore-meta" => ignore_meta = true,
            "-j" | "--jobs" => {
                let raw = take_value(args, &mut index, "--jobs")?;
                let count: usize = raw
                    .parse()
                    .map_err(|_| format!("Invalid value for --jobs: {raw} (expected >= 1)"))?;
                if count == 0 {
                    return Err("Invalid value for --jobs: 0 (expected >= 1)".into());
                }
                jobs = Some(count);
            }
            "-q" | "--quiet" => quiet = true,
            "-h" | "--help" => return Ok(CliCommand::Help),
            flag if flag.starts_with('-') => {
                return Err(format!("Unknown option for verify: {flag}"));
            }
            path => positional.push(expand_user_path(path)),
        }
        index += 1;
    }
    if positional.len() != 2 {
        return Err("verify requires exactly two directories: <DIR_A> <DIR_B>.".into());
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

fn parse_completions(args: &[String]) -> Result<CliCommand, String> {
    let mut shell_arg = None;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliCommand::Completions { shell: None }),
            flag if flag.starts_with('-') => {
                return Err(format!("Unknown option for completions: {flag}"));
            }
            value if shell_arg.is_some() => {
                return Err(format!("Unexpected argument for completions: {value}"));
            }
            value => shell_arg = Some(value),
        }
    }
    Ok(CliCommand::Completions {
        shell: shell_arg.map(Shell::parse).transpose()?,
    })
}

fn resolve_keys(keys_override: Option<&Path>) -> Option<PathBuf> {
    let config = load_config();
    keys_override
        .map(Path::to_path_buf)
        .or_else(|| {
            config
                .keys_path
                .as_deref()
                .map(expand_user_path)
                .filter(|path| path.is_file())
        })
        .or_else(detect_prod_keys)
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let (mut value, mut unit_idx) = (bytes as f64, 0usize);
    while value >= 1024.0 && unit_idx + 1 < UNITS.len() {
        value /= 1024.0;
        unit_idx += 1;
    }
    if unit_idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit_idx])
    }
}

fn read_all(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|err| format!("Failed to read {}: {err}", path.display()))
}

fn cmd_detect(keys_override: Option<&Path>) -> Result<(), String> {
    let config_status = config_path().map_or_else(
        || "(unavailable)".into(),
        |path| {
            if path.is_file() {
                path.display().to_string()
            } else {
                format!("{} (not created)", path.display())
            }
        },
    );
    println!("config.json: {config_status}\nbackend:     built-in");
    match resolve_keys(keys_override) {
        Some(ref path) if path.is_file() => {
            let key_gen_info = max_key_generation_in_keys(path).map_or_else(
                || "key generation unknown".into(),
                |key_gen| {
                    format!(
                        "max Key Generation {key_gen} (master_key_{:02x})",
                        key_gen.saturating_sub(1)
                    )
                },
            );
            println!("prod.keys:   {} ({key_gen_info})", path.display());
        }
        Some(ref path) => println!("prod.keys:   {} (not found)", path.display()),
        None => println!("prod.keys:   (not found)"),
    }
    Ok(())
}

fn print_cnmt_summary(name: &str, cnmt: &Cnmt) {
    println!(
        "[CNMT] {name}\n  TitleId:       {:016x}\n  Version:       {}\n  Type:          {}",
        cnmt.title_id,
        cnmt.version,
        cnmt.meta_type.label()
    );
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
    if let Some((title, publisher)) = nacp.primary_title() {
        println!("  Title:          {title}");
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

fn try_print_control_nacp<R: Read + Seek>(reader: R, keyset: &KeySet, title_keys: &TitleKeyStore) {
    let Ok(mut nca) = Nca::open(reader, keyset, title_keys) else {
        return;
    };
    let Ok(mut romfs) = nca.open_romfs_section(0) else {
        return;
    };
    let Some(file_idx) = romfs.files().iter().position(|file| {
        file.rel_path
            .to_string_lossy()
            .eq_ignore_ascii_case("control.nacp")
    }) else {
        return;
    };
    if let Ok(mut sub) = romfs.open_file(file_idx) {
        let mut buf = Vec::new();
        if sub.read_to_end(&mut buf).is_ok()
            && let Ok(nacp) = Nacp::parse(&buf)
        {
            print_nacp_summary(&nacp);
        }
    }
}

trait EntryFs {
    type Reader<'a>: Read + Seek
    where
        Self: 'a;
    fn open_named(&mut self, name: &str) -> Result<Self::Reader<'_>, String>;
}
impl<R: Read + Seek> EntryFs for Pfs0<R> {
    type Reader<'a>
        = nxtract_core::switch::io::SubReader<&'a mut R>
    where
        Self: 'a;
    fn open_named(&mut self, name: &str) -> Result<Self::Reader<'_>, String> {
        self.open_entry(name)
    }
}
impl<R: Read + Seek> EntryFs for Hfs0<R> {
    type Reader<'a>
        = nxtract_core::switch::io::SubReader<&'a mut R>
    where
        Self: 'a;
    fn open_named(&mut self, name: &str) -> Result<Self::Reader<'_>, String> {
        self.open_entry(name)
    }
}

fn inspect_container_meta<F: EntryFs>(
    container: &mut F,
    names: &[String],
    keyset: &KeySet,
) -> Result<(), String> {
    let mut title_keys = TitleKeyStore::from_keyset(keyset);
    for name in names
        .iter()
        .filter(|name| name.to_ascii_lowercase().ends_with(".tik"))
    {
        let mut buf = Vec::new();
        container
            .open_named(name)?
            .read_to_end(&mut buf)
            .map_err(|err| format!("Failed to read {name}: {err}"))?;
        title_keys.add_ticket_bytes(&buf, keyset)?;
    }
    let mut control_ncas = Vec::new();
    for name in names
        .iter()
        .filter(|name| name.to_ascii_lowercase().ends_with(".cnmt.nca"))
    {
        let cnmt = Nca::open(container.open_named(name)?, keyset, &title_keys)?.read_cnmt()?;
        control_ncas.extend(
            cnmt.contents
                .iter()
                .filter(|content| content.content_type == ContentType::Control)
                .map(|content| format!("{}.nca", content.content_id_hex())),
        );
        print_cnmt_summary(name, &cnmt);
    }
    for control_name in control_ncas {
        if names.iter().any(|name| name == &control_name)
            && let Ok(sub) = container.open_named(&control_name)
        {
            try_print_control_nacp(sub, keyset, &title_keys);
        }
    }
    Ok(())
}

fn inspect_native_container(path: &Path, keys_path: Option<&Path>) -> Result<(), String> {
    let mut file =
        File::open(path).map_err(|err| format!("Failed to open {}: {err}", path.display()))?;
    let kind = detect_format_with_path(&mut file, path)
        .map_err(|err| format!("Failed to detect format of {}: {err}", path.display()))?;
    let keyset = keys_path.map(KeySet::from_file).transpose()?;

    match kind {
        FormatKind::Pfs0 => {
            let mut pfs = Pfs0::open(file)?;
            let names: Vec<String> = pfs
                .entries()
                .iter()
                .map(|entry| entry.name.clone())
                .collect();
            println!(
                "[PartitionFs]\n  Type:        PFS0\n  FileNum:     {}\n[PartitionFs/Tree]\n Root:/",
                names.len()
            );
            for name in &names {
                println!("  {name}");
            }
            if let Some(ref keyset) = keyset {
                inspect_container_meta(&mut pfs, &names, keyset)?;
            }
        }
        FormatKind::Hfs0 => {
            let hfs = Hfs0::open(file)?;
            println!(
                "[PartitionFs]\n  Type:        HFS0\n  FileNum:     {}\n[PartitionFs/Tree]\n Root:/",
                hfs.entries().len()
            );
            for entry in hfs.entries() {
                println!("  {}", entry.name);
            }
        }
        FormatKind::Xci => {
            let mut xci = Xci::open(file)?;
            let header = xci.header().clone();
            let part_names: Vec<String> = xci
                .root_entries()
                .iter()
                .map(|entry| entry.name.clone())
                .collect();
            let mut partitions = Vec::with_capacity(part_names.len());
            let mut total_files = 0usize;
            for name in &part_names {
                let files: Vec<String> = xci
                    .partition(name)?
                    .entries()
                    .iter()
                    .map(|entry| entry.name.clone())
                    .collect();
                total_files += files.len();
                partitions.push((name.clone(), files));
            }
            println!(
                "[GameCard/Header]\n  CardHeaderVersion:      {}\n  PackageId:              0x{:016x}\n  Flags:                  0x{:02x}\n[PartitionFs]\n  Type:      Nested HFS0\n  DirNum:    {}\n  FileNum:   {total_files}\n[PartitionFs/Tree]\n gamecard:/",
                header.card_header_version,
                header.package_id,
                header.flags,
                partitions.len()
            );
            for (part_name, files) in &partitions {
                println!("  {part_name}/");
                for file_name in files {
                    println!("   {file_name}");
                }
            }
            if let Some(ref keyset) = keyset
                && xci
                    .root_entries()
                    .iter()
                    .any(|entry| entry.name == "secure")
            {
                let mut secure = xci.partition("secure")?;
                let names: Vec<String> = secure
                    .entries()
                    .iter()
                    .map(|entry| entry.name.clone())
                    .collect();
                inspect_container_meta(&mut secure, &names, keyset)?;
            }
        }
        FormatKind::Nacp => print_nacp_summary(&Nacp::from_file(path)?),
        FormatKind::Cert => {
            let certs = parse_cert_chain(&read_all(path)?)?;
            println!("[CertChain] {} certificate(s)", certs.len());
            for (idx, cert) in certs.iter().enumerate() {
                println!(
                    "  [{idx}] {} (issuer={}, key={})",
                    cert.name,
                    cert.issuer,
                    cert.key_type.label()
                );
            }
        }
        FormatKind::Tik => {
            let ticket = Ticket::parse(&read_all(path)?)?;
            println!(
                "[Ticket]\n  Issuer:       {}\n  FormatVer:    {}\n  TitleKeyType: {:?}\n  MasterKeyRev: 0x{:02x}\n  RightsId:     {}",
                ticket.issuer,
                ticket.format_version,
                ticket.title_key_type,
                ticket.master_key_revision,
                ticket.rights_id_hex()
            );
        }
        FormatKind::Cnmt => {
            print_cnmt_summary(&path.display().to_string(), &Cnmt::from_file(path)?)
        }
        FormatKind::Npdm => {
            let npdm = Npdm::from_file(path)?;
            println!(
                "[NPDM]\n  Name:       {}\n  64-bit:     {}",
                npdm.name, npdm.is_64bit
            );
            if let Some(program_id) = npdm.program_id {
                println!("  ProgramId:  {program_id:016x}");
            }
            println!(
                "  Priority:   {}\n  StackSize:  0x{:x}",
                npdm.main_thread_priority, npdm.main_thread_stack_size
            );
        }
        FormatKind::Nso0 => {
            let nso = NsoHeader::parse(&read_all(path)?)?;
            println!(
                "[NSO0]\n  ModuleId:   {}\n  .text:      {} (compressed={})\n  .ro:        {} (compressed={})\n  .data:      {} (compressed={})\n  .bss:       {}",
                nso.module_id_hex(),
                format_bytes(u64::from(nso.text.decompressed_size)),
                nso.text.compressed,
                format_bytes(u64::from(nso.ro.decompressed_size)),
                nso.ro.compressed,
                format_bytes(u64::from(nso.data.decompressed_size)),
                nso.data.compressed,
                format_bytes(u64::from(nso.bss_size)),
            );
        }
        FormatKind::Nro0 => {
            let raw = read_all(path)?;
            let nro = NroHeader::parse(&raw)?;
            println!(
                "[NRO0]\n  BuildId:    {}\n  Size:       {}\n  HasASET:    {}",
                nro.build_id_hex(),
                format_bytes(u64::from(nro.size)),
                nro.aset.is_some()
            );
            if let Some(nacp) = nro.aset_nacp(&raw)? {
                print_nacp_summary(&nacp);
            }
        }
        FormatKind::Ini1 => {
            let ini = Ini1::parse(&read_all(path)?)?;
            println!("[INI1] {} KIP1 process(es)", ini.entries.len());
            for entry in &ini.entries {
                println!(
                    "  - {:<12} {:016x} ({})",
                    entry.header.name,
                    entry.header.title_id,
                    format_bytes(entry.header.total_size as u64)
                );
            }
        }
        FormatKind::Kip1 => {
            let kip = Kip1Header::parse(&read_all(path)?)?;
            println!(
                "[KIP1]\n  Name:       {}\n  TitleId:    {:016x}\n  Priority:   {}\n  TotalSize:  {}",
                kip.name,
                kip.title_id,
                kip.main_thread_priority,
                format_bytes(kip.total_size as u64)
            );
        }
        FormatKind::Pk11 => {
            let pk11 = Pk11Header::parse(&read_all(path)?)?;
            println!(
                "[PK11]\n  Warmboot:   {}\n  Bootloader: {}\n  SecMon:     {}",
                format_bytes(u64::from(pk11.warmboot_size)),
                format_bytes(u64::from(pk11.bootloader_size)),
                format_bytes(u64::from(pk11.secure_monitor_size)),
            );
        }
        FormatKind::Pk21 => {
            let pk21 = Pk21Header::parse_decrypted(&read_all(path)?)?;
            println!("[PK21]\n  Version:    {}", pk21.version);
            for (idx, &section_size) in pk21
                .section_sizes
                .iter()
                .enumerate()
                .filter(|&(_, &size)| size > 0)
            {
                println!(
                    "  Section {idx}:  {}",
                    format_bytes(u64::from(section_size))
                );
            }
        }
        FormatKind::Nax0 => {
            let mut raw = [0u8; 0x60];
            file.read_exact(&mut raw)
                .map_err(|err| format!("Failed to read NAX0 header: {err}"))?;
            println!(
                "[NAX0]\n  ContentSize: {}",
                format_bytes(Nax0Header::parse(&raw)?.content_size)
            );
        }
        FormatKind::Save => {
            let save = SaveHeader::from_file(path)?;
            println!(
                "[SAVE / DISF]\n  Version:    0x{:08x}\n  TitleId:    {:016x}\n  SaveId:     {:016x}\n  SaveType:   {}\n  Blocks:     DPFS={} JNGL={} RMAP={} SAVE={}",
                save.disf_version,
                save.title_id,
                save.save_id,
                save.save_data_type,
                save.has_dpfs,
                save.has_jngl,
                save.has_rmap,
                save.has_save_block
            );
        }
        FormatKind::RomFs => {
            let romfs = RomFs::open(file)?;
            println!(
                "[RomFS]\n  Dirs:       {}\n  Files:      {}\n  TotalSize:  {}",
                romfs.dirs().len(),
                romfs.files().len(),
                format_bytes(romfs.total_bytes())
            );
        }
        FormatKind::Nca => {
            let keyset = keyset
                .as_ref()
                .ok_or("Inspecting standalone .nca requires --keys <PATH>.")?;
            let nca = Nca::open(file, keyset, &TitleKeyStore::from_keyset(keyset))?;
            let header = nca.header();
            println!(
                "[NCA]\n  Magic:       {}\n  ContentType: {}\n  ProgramId:   {:016x}\n  KeyGen:      {} (idx 0x{:02x})",
                header.magic.label(),
                header.content_type.label(),
                header.program_id,
                header.effective_key_generation(),
                header.key_index()
            );
            if header.has_rights_id() {
                println!("  RightsId:    {}", header.rights_id_hex());
            }
            for (idx, fs_header) in header
                .fs_headers
                .iter()
                .enumerate()
                .filter_map(|(idx, slot)| slot.as_ref().map(|hdr| (idx, hdr)))
            {
                let mut flags = Vec::new();
                if fs_header.bktr_info.is_some() {
                    flags.push("BKTR");
                }
                if fs_header.sparse_info.is_some() {
                    flags.push("Sparse");
                }
                if let Some(comp) = fs_header.compression_info {
                    flags.push("Compressed");
                    println!(
                        "    CompressionInfo: offset=0x{:x} size=0x{:x} ver={} entries={}",
                        comp.bucket_offset, comp.bucket_size, comp.version, comp.entry_count
                    );
                }
                let flags_suffix = if flags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", flags.join(", "))
                };
                println!(
                    "  Section {idx}:   {:?} / {:?} / {:?} ({}){flags_suffix}",
                    fs_header.fs_type,
                    fs_header.hash_type,
                    fs_header.encryption_type,
                    format_bytes(header.section_entries[idx].byte_len())
                );
            }
        }
        FormatKind::Nup => return Err("Use standard inspect for .nup files.".into()),
        FormatKind::Unknown => {
            return Err(format!(
                "Unsupported or unrecognized Switch format: {}",
                path.display()
            ));
        }
    }
    Ok(())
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
            .map_err(|err| format!("Failed to stat {}: {err}", path.display()))?
            .len();
        let ext = path
            .extension()
            .and_then(|ext| ext.to_str())
            .map_or_else(|| "(none)".into(), str::to_ascii_uppercase);
        println!(
            "File: {}\nType: {ext} ({})",
            path.display(),
            format_bytes(size)
        );

        if is_nx_path(path) {
            let archive = NxArchive::open(path)?;
            let (major, minor) = archive.version();
            println!(
                "Format: NX {major}.{minor} (generation {}, {} blocks)\nApplications: {}",
                archive.generation(),
                archive.block_count(),
                archive.applications().len()
            );
            for (idx, app) in archive.applications().iter().enumerate() {
                println!("  [{idx}] {:016X} ({})", app.id, app.platform.label());
                if let Some(ref title) = app.title {
                    println!("      Title: {title}");
                }
                if let Some(ref publisher) = app.publisher {
                    println!("      Publisher: {publisher}");
                }
                if let Some(firmware) = app.required_firmware {
                    println!("      Required firmware: {firmware}");
                }
            }
            println!("Programs: {}", archive.programs().len());
            for (idx, program) in archive.programs().iter().enumerate() {
                println!(
                    "  [{idx}] {:016X} (app {})",
                    program.id, program.application_index
                );
            }
            println!("Snapshots: {}", archive.snapshots().len());
            for (idx, snapshot) in archive.snapshots().iter().enumerate() {
                let tag = if snapshot.is_tree {
                    "tree"
                } else {
                    "native/other"
                };
                let display_ver = snapshot
                    .display_version
                    .as_deref()
                    .map_or(String::new(), |ver| format!(" ({ver})"));
                let dlc_tag = snapshot
                    .addon_title_id()
                    .map_or(String::new(), |id| format!(" dlc={id:016X}"));
                println!(
                    "  [{idx}] {} v{}{display_ver} [{tag}{dlc_tag}] — {} files ({})",
                    snapshot.kind.label(),
                    snapshot.numeric_version,
                    snapshot.file_count,
                    format_bytes(snapshot.logical_size)
                );
            }
            if !archive.source_resources().is_empty() {
                println!("Source resources: {}", archive.source_resources().len());
            }
            if archive.has_extra_files() {
                println!("Optional extra files: yes");
            }
        } else if is_nup_path(path) {
            let container = NupContainer::open(path)?;
            let uuid: String = container
                .uuid()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            println!("UUID: {uuid}\nPackages: {}", container.packages().len());
            for (idx, pkg) in container.packages().iter().enumerate() {
                let mut flags = Vec::new();
                if pkg.launch_program() {
                    flags.push("launch");
                }
                if pkg.standalone_update() {
                    flags.push("standalone-update");
                }
                let flags_suffix = if flags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", flags.join(", "))
                };
                println!(
                    "  [{idx}] {} {:016X} v{}{flags_suffix}",
                    pkg.kind.label(),
                    pkg.title_id,
                    pkg.version
                );
                if let Some(ref title) = pkg.metadata.title_name {
                    println!("      Name: {title}");
                }
                if let Some(ref ver) = pkg.metadata.display_version {
                    println!("      Display version: {ver}");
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
        } else {
            inspect_native_container(path, keys_override)?;
        }
    }
    Ok(())
}

fn cmd_status(output: &Path, inputs: &[PathBuf]) -> Result<(), String> {
    println!(
        "{}",
        match check_resumable(output, inputs) {
            ResumeStatus::None => "none",
            ResumeStatus::Resumable => "resumable",
            ResumeStatus::DifferentInputs => "different_inputs",
        }
    );
    Ok(())
}

fn progress_style(template: &str, with_bar: bool) -> ProgressStyle {
    let style = ProgressStyle::with_template(template).unwrap();
    if with_bar {
        style.progress_chars("=> ")
    } else {
        style
    }
}

fn make_progress_printer(quiet: bool, bar: Option<ProgressBar>) -> impl FnMut(ProgressEvent) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Spinner,
        Files,
        Bytes,
    }

    let files_style = progress_style(
        "[{elapsed_precise}] [{bar:32.cyan/blue}] {pos}/{len} ({percent}%) {msg}",
        true,
    );
    let bytes_style = progress_style(
        "[{elapsed_precise}] [{bar:32.cyan/blue}] {bytes}/{total_bytes} ({percent}%) {msg}",
        true,
    );
    let spinner_style = progress_style("[{elapsed_precise}] {spinner:.cyan} {msg}", false);
    let (mut last_stage, mut last_pct, mut mode) = (String::new(), None::<i64>, Mode::Spinner);

    move |event: ProgressEvent| {
        if quiet {
            return;
        }
        if let Some(ref progress_bar) = bar {
            let msg = if event.current.is_empty() {
                event.stage.clone()
            } else {
                format!("{} — {}", event.stage, event.current)
            };
            let update_bar = |next_mode: Mode,
                              next_style: &ProgressStyle,
                              current: u64,
                              total: u64,
                              mode: &mut Mode| {
                if *mode != next_mode {
                    progress_bar.set_style(next_style.clone());
                    progress_bar.disable_steady_tick();
                    *mode = next_mode;
                }
                progress_bar.set_length(total);
                progress_bar.set_position(current.min(total));
                progress_bar.set_message(msg.clone());
            };
            if let Some((done, total)) = event.byte_progress
                && total > 0
            {
                update_bar(Mode::Bytes, &bytes_style, done, total, &mut mode);
            } else if let Some(total) = event.total
                && total > 0
            {
                update_bar(
                    Mode::Files,
                    &files_style,
                    event.completed as u64,
                    total as u64,
                    &mut mode,
                );
            } else {
                if mode != Mode::Spinner {
                    progress_bar.set_style(spinner_style.clone());
                    progress_bar.enable_steady_tick(Duration::from_millis(100));
                    mode = Mode::Spinner;
                }
                progress_bar.set_message(event.stage);
                progress_bar.tick();
            }
            return;
        }
        let pct_tenths = event.percentage().map(|pct| (pct * 10.0) as i64);
        let stage_changed = event.stage != last_stage;
        let whole_changed = matches!((pct_tenths, last_pct), (Some(cur), Some(prev)) if cur / 10 != prev / 10)
            || (pct_tenths.is_some() && last_pct.is_none());
        if !stage_changed && !whole_changed {
            return;
        }
        last_stage.clone_from(&event.stage);
        last_pct = pct_tenths;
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
    let mut xci = Xci::open(
        File::open(input).map_err(|err| format!("Failed to open {}: {err}", input.display()))?,
    )?;
    let targets: Vec<String> = if partition.eq_ignore_ascii_case("all") {
        xci.root_entries()
            .iter()
            .map(|entry| entry.name.clone())
            .collect()
    } else {
        vec![partition.into()]
    };
    fs::create_dir_all(output)
        .map_err(|err| format!("Failed to create {}: {err}", output.display()))?;
    for name in targets {
        let mut hfs = xci.partition(&name)?;
        let dir = output.join(&name);
        fs::create_dir_all(&dir)
            .map_err(|err| format!("Failed to create {}: {err}", dir.display()))?;
        let entries = hfs.entries().to_vec();
        for (idx, entry) in entries.iter().enumerate() {
            let mut sub = hfs.open_index(idx)?;
            let mut out = File::create(dir.join(&entry.name))
                .map_err(|err| format!("Failed to create {}: {err}", entry.name))?;
            io::copy(&mut sub, &mut out)
                .map_err(|err| format!("Failed to extract {}: {err}", entry.name))?;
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
    let started = Instant::now();
    if let Some(part) = partition {
        if inputs.len() != 1 {
            return Err("--partition requires a single .xci/.xcz input file.".into());
        }
        extract_xci_partitions(&inputs[0], output, part)?;
        println!(
            "Extracted partition '{part}' to {} in {:.2}s",
            output.display(),
            started.elapsed().as_secs_f64()
        );
        return Ok(());
    }
    let kind = classify_inputs(inputs);
    match kind {
        InputBatchKind::Empty => return Err("Choose at least one supported package file.".into()),
        InputBatchKind::Mixed => return Err(
            "Cannot mix Switch packages, NUP archives, and NX archives in the same extraction run."
                .into(),
        ),
        InputBatchKind::Unsupported => {
            return Err("All inputs must be supported Switch package files.".into());
        }
        _ => {}
    }

    let cancelled = Arc::new(AtomicBool::new(false));
    let bar = (!quiet && io::stderr().is_terminal()).then(|| {
        let progress_bar = ProgressBar::new_spinner();
        progress_bar.set_style(progress_style(
            "[{elapsed_precise}] {spinner:.cyan} {msg}",
            false,
        ));
        progress_bar.enable_steady_tick(Duration::from_millis(100));
        progress_bar.set_message("Preparing...");
        progress_bar
    });
    let log_bar = bar.clone();
    let mut log = move |line: String| {
        if quiet {
            return;
        }
        if let Some(ref progress_bar) = log_bar {
            progress_bar.println(line);
        } else {
            eprintln!("{line}");
        }
    };
    let mut progress = make_progress_printer(quiet, bar.clone());

    let result = match kind {
        InputBatchKind::NupOnly => {
            extract_nups(inputs, output, verify, &cancelled, &mut log, &mut progress)
        }
        InputBatchKind::NxOnly => {
            extract_nx_archives(inputs, output, verify, &cancelled, &mut log, &mut progress)
        }
        _ => {
            let keys_path = resolve_keys(keys_override)
                .filter(|path| path.is_file())
                .ok_or("prod.keys not found. Pass --keys <PATH>.")?;
            extract_switch_packages_native(
                inputs,
                &keys_path,
                output,
                cancelled,
                &mut log,
                &mut progress,
            )
        }
    };
    if let Some(progress_bar) = bar {
        progress_bar.finish_and_clear();
    }
    result?;
    println!(
        "Extracted to {} in {:.2}s",
        output.display(),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

fn should_ignore_meta(rel: &Path) -> bool {
    rel.components().next().is_some_and(|component| {
        let name = component.as_os_str().to_string_lossy();
        name == ".nxtract-state.json" || name == "extraction.json" || name.starts_with("_nsp_work_")
    })
}

fn collect_tree(root: &Path, ignore_meta: bool) -> Result<BTreeMap<PathBuf, u64>, String> {
    if !root.is_dir() {
        return Err(format!("Directory not found: {}", root.display()));
    }
    let (mut files, mut stack) = (BTreeMap::new(), vec![root.to_path_buf()]);
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)
            .map_err(|err| format!("Failed to read directory {}: {err}", dir.display()))?
        {
            let entry = entry.map_err(|err| format!("Failed to read entry: {err}"))?;
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .map_err(|err| format!("Failed to compute relative path: {err}"))?
                .to_path_buf();
            if ignore_meta && should_ignore_meta(&rel) {
                continue;
            }
            let file_type = entry
                .file_type()
                .map_err(|err| format!("Failed to inspect {}: {err}", path.display()))?;
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                files.insert(
                    rel,
                    fs::metadata(&path)
                        .map_err(|err| format!("Failed to stat {}: {err}", path.display()))?
                        .len(),
                );
            }
        }
    }
    Ok(files)
}

fn read_chunk(file: &mut File, buf: &mut [u8], path: &Path) -> Result<usize, String> {
    let mut read_total = 0;
    while read_total < buf.len() {
        let read_now = file
            .read(&mut buf[read_total..])
            .map_err(|err| format!("Failed to read {}: {err}", path.display()))?;
        if read_now == 0 {
            break;
        }
        read_total += read_now;
    }
    Ok(read_total)
}

fn files_equal_bytes(
    path_a: &Path,
    path_b: &Path,
    buf_a: &mut [u8],
    buf_b: &mut [u8],
    mut on_bytes: impl FnMut(u64),
) -> Result<bool, String> {
    let mut file_a =
        File::open(path_a).map_err(|err| format!("Failed to open {}: {err}", path_a.display()))?;
    let mut file_b =
        File::open(path_b).map_err(|err| format!("Failed to open {}: {err}", path_b.display()))?;
    let mut pending = 0u64;
    loop {
        let (read_a, read_b) = (
            read_chunk(&mut file_a, buf_a, path_a)?,
            read_chunk(&mut file_b, buf_b, path_b)?,
        );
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
    let (tree_a, tree_b) = (
        collect_tree(dir_a, ignore_meta)?,
        collect_tree(dir_b, ignore_meta)?,
    );
    let (mut mismatches, mut to_compare, mut total_bytes) = (0usize, Vec::new(), 0u64);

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
                total_bytes = total_bytes.saturating_add(size_a.saturating_mul(2));
            }
        }
    }
    for rel in tree_b.keys().filter(|rel| !tree_a.contains_key(*rel)) {
        eprintln!("MISSING in A: {}", rel.display());
        mismatches += 1;
    }

    to_compare.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    let total_files = to_compare.len();
    let bar = (!quiet && io::stderr().is_terminal() && total_files > 0).then(|| {
        let progress_bar = ProgressBar::new(total_bytes.max(1));
        progress_bar.set_style(progress_style(
            "[{elapsed_precise}] [{bar:32.cyan/blue}] {bytes}/{total_bytes} ({percent}%) {msg}",
            true,
        ));
        progress_bar.enable_steady_tick(Duration::from_millis(100));
        progress_bar
    });
    let (next_idx, done_files, matched_files, mismatch_count, matched_bytes) = (
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicU64::new(0),
    );
    let default_workers = std::thread::available_parallelism()
        .map_or(2, |count| count.get())
        .clamp(1, 4);
    let workers = jobs
        .unwrap_or(default_workers)
        .max(1)
        .min(total_files.max(1));
    let (first_err, failed) = (Mutex::new(None::<String>), AtomicBool::new(false));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let (mut buf_a, mut buf_b) =
                    (vec![0u8; VERIFY_BUF_SIZE], vec![0u8; VERIFY_BUF_SIZE]);
                while !failed.load(Ordering::Relaxed) {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(&(rel, size)) = to_compare.get(idx) else {
                        return;
                    };
                    match files_equal_bytes(
                        &dir_a.join(rel),
                        &dir_b.join(rel),
                        &mut buf_a,
                        &mut buf_b,
                        |delta| {
                            if let Some(ref progress_bar) = bar {
                                progress_bar.inc(delta);
                            }
                        },
                    ) {
                        Ok(true) => {
                            matched_files.fetch_add(1, Ordering::Relaxed);
                            matched_bytes.fetch_add(size, Ordering::Relaxed);
                        }
                        Ok(false) => {
                            mismatch_count.fetch_add(1, Ordering::Relaxed);
                            let msg = format!("CONTENT MISMATCH: {}", rel.display());
                            if let Some(ref progress_bar) = bar {
                                progress_bar.println(msg);
                            } else {
                                eprintln!("{msg}");
                            }
                        }
                        Err(err) => {
                            failed.store(true, Ordering::Relaxed);
                            if let Ok(mut guard) = first_err.lock()
                                && guard.is_none()
                            {
                                *guard = Some(err);
                            }
                            return;
                        }
                    }
                    let done = done_files.fetch_add(1, Ordering::Relaxed) + 1;
                    if let Some(ref progress_bar) = bar {
                        let name = rel.file_name().map_or_else(
                            || rel.display().to_string(),
                            |file_name| file_name.to_string_lossy().into_owned(),
                        );
                        progress_bar
                            .set_message(format!("Verifying ({done}/{total_files}) — {name}"));
                    }
                }
            });
        }
    });

    if let Some(progress_bar) = bar {
        progress_bar.finish_and_clear();
    }
    if let Ok(mut guard) = first_err.lock()
        && let Some(err) = guard.take()
    {
        return Err(err);
    }
    mismatches += mismatch_count.load(Ordering::Relaxed);
    let matched = matched_files.load(Ordering::Relaxed);
    if mismatches > 0 {
        return Err(format!(
            "Verification failed: {mismatches} mismatch(es), {matched} file(s) matched."
        ));
    }
    println!(
        "OK: {matched} file(s) matched ({}) in {:.2}s.",
        format_bytes(matched_bytes.load(Ordering::Relaxed)),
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
    run(&std::env::args().skip(1).collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }
    fn path(raw: &str) -> PathBuf {
        PathBuf::from(raw)
    }

    #[test]
    fn test_parse_extract_flags() {
        let cmd = parse_args(&to_args(&[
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
                inputs: vec![path("base.nsp"), path("update.nsz")],
                output: path("out_dir"),
                keys: Some(path("/tmp/prod.keys")),
                partition: None,
                verify: false,
                quiet: true,
            }
        );
    }

    #[test]
    fn test_parse_extract_missing_required() {
        for case in [
            &["extract"][..],
            &["extract", "base.nsp"],
            &["extract", "-o", "out"],
        ] {
            assert!(parse_args(&to_args(case)).is_err());
        }
    }

    #[test]
    fn test_parse_inspect_status_verify_detect() {
        assert_eq!(
            parse_args(&to_args(&["inspect", "--native", "a.nsp"])).unwrap(),
            CliCommand::Inspect {
                inputs: vec![path("a.nsp")],
                keys: None
            }
        );
        assert_eq!(
            parse_args(&to_args(&["status", "out", "a.nsp", "b.nsp"])).unwrap(),
            CliCommand::Status {
                output: path("out"),
                inputs: vec![path("a.nsp"), path("b.nsp")]
            }
        );
        assert_eq!(
            parse_args(&to_args(&["verify", "--ignore-meta", "-j", "2", "a", "b"])).unwrap(),
            CliCommand::Verify {
                dir_a: path("a"),
                dir_b: path("b"),
                ignore_meta: true,
                jobs: Some(2),
                quiet: false
            }
        );
        assert!(parse_args(&to_args(&["verify", "--jobs", "0", "a", "b"])).is_err());
        assert_eq!(
            parse_args(&to_args(&["detect"])).unwrap(),
            CliCommand::Detect { keys: None }
        );
        assert_eq!(
            parse_args(&to_args(&["completions", "bash"])).unwrap(),
            CliCommand::Completions {
                shell: Some(Shell::Bash)
            }
        );
        assert_eq!(
            parse_args(&to_args(&["completions", "pwsh"])).unwrap(),
            CliCommand::Completions {
                shell: Some(Shell::PowerShell)
            }
        );
        assert_eq!(
            parse_args(&to_args(&["completions"])).unwrap(),
            CliCommand::Completions { shell: None }
        );
        assert_eq!(
            parse_args(&to_args(&["completions", "--help"])).unwrap(),
            CliCommand::Completions { shell: None }
        );
        assert!(parse_args(&to_args(&["completions", "unknown"])).is_err());
        assert!(parse_args(&to_args(&["completions", "bash", "extra"])).is_err());
    }

    #[test]
    fn test_verify_matching_and_mismatching_trees() {
        let tmp = tempfile::tempdir().unwrap();
        let (dir_a, dir_b) = (tmp.path().join("a"), tmp.path().join("b"));
        for dir in [&dir_a, &dir_b] {
            fs::create_dir_all(dir.join("romfs")).unwrap();
            fs::write(dir.join("romfs/data.bin"), b"hello").unwrap();
        }
        fs::write(dir_a.join("extraction.json"), b"[]").unwrap();
        assert!(cmd_verify(&dir_a, &dir_b, true, Some(2), true).is_ok());
        assert!(cmd_verify(&dir_a, &dir_b, false, None, true).is_err());
        fs::write(dir_b.join("romfs/data.bin"), b"world").unwrap();
        assert!(
            cmd_verify(&dir_a, &dir_b, true, Some(1), true)
                .unwrap_err()
                .contains("1 mismatch")
        );
    }

    #[test]
    fn test_parse_help_version_and_unknown() {
        for flag in ["-h", "--help", "help"] {
            assert_eq!(parse_args(&to_args(&[flag])).unwrap(), CliCommand::Help);
        }
        for flag in ["-V", "--version", "version"] {
            assert_eq!(parse_args(&to_args(&[flag])).unwrap(), CliCommand::Version);
        }
        let err = parse_args(&to_args(&["not-a-command"])).unwrap_err();
        assert!(
            err.contains("Unknown command: not-a-command") && err.contains("nxtract-cli --help")
        );
    }

    #[test]
    fn test_run_exit_codes() {
        assert_eq!(run(&to_args(&["--help"])), ExitCode::SUCCESS);
        assert_eq!(run(&to_args(&["--version"])), ExitCode::SUCCESS);
        assert_eq!(run(&to_args(&["unknown-subcommand"])), ExitCode::FAILURE);
    }

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.00 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MiB");
    }
}
