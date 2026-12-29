use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use nxtract_core::extractor::APP_VERSION;

#[cfg(windows)]
pub(crate) const CLI_BIN_NAME: &str = "nxtract-cli.exe";
#[cfg(not(windows))]
pub(crate) const CLI_BIN_NAME: &str = "nxtract-cli";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CliPathNotice {
    Hidden,
    Available {
        cli_path: PathBuf,
    },
    Outdated {
        cli_path: PathBuf,
        installed_version: String,
        bundled_version: String,
    },
    BrokenLink {
        cli_path: PathBuf,
    },
    Installed {
        message: String,
    },
    Updated {
        message: String,
    },
    Error {
        message: String,
    },
}

pub(crate) fn detect_cli_path_notice(
    dismissed: bool,
    managed_cli_path: Option<&Path>,
) -> CliPathNotice {
    let Some(bundled_cli) = find_bundled_cli() else {
        return CliPathNotice::Hidden;
    };

    // 1. If NXtract manages a previously installed CLI, auto-sync it when outdated or broken.
    if let Some(managed) = managed_cli_path {
        if is_broken_symlink(managed) {
            return match install_cli_to_path(&bundled_cli, Some(managed), true) {
                Ok((_, _)) => CliPathNotice::Updated {
                    message: format!(
                        "Repaired and updated nxtract-cli to v{APP_VERSION} at {}.",
                        managed.display()
                    ),
                },
                Err(_) => CliPathNotice::BrokenLink {
                    cli_path: bundled_cli,
                },
            };
        }

        if managed.is_file() {
            if !same_executable(managed, &bundled_cli)
                && let Some(installed_ver) = query_cli_version(managed)
                && is_older_version(&installed_ver, APP_VERSION)
            {
                return match install_cli_to_path(&bundled_cli, Some(managed), true) {
                    Ok((_, _)) => CliPathNotice::Updated {
                        message: format!(
                            "Updated nxtract-cli from v{installed_ver} to v{APP_VERSION} at {}.",
                            managed.display()
                        ),
                    },
                    Err(_) => CliPathNotice::Outdated {
                        cli_path: bundled_cli,
                        installed_version: installed_ver,
                        bundled_version: APP_VERSION.to_string(),
                    },
                };
            }
            return CliPathNotice::Hidden;
        }
    }

    // 2. Otherwise inspect whatever nxtract-cli is currently on PATH (or ~/.local/bin).
    match locate_existing_cli(&bundled_cli) {
        ExistingCli::Found(installed_cli) => {
            if same_executable(&installed_cli, &bundled_cli) {
                return CliPathNotice::Hidden;
            }
            if let Some(installed_ver) = query_cli_version(&installed_cli)
                && is_older_version(&installed_ver, APP_VERSION)
            {
                return CliPathNotice::Outdated {
                    cli_path: bundled_cli,
                    installed_version: installed_ver,
                    bundled_version: APP_VERSION.to_string(),
                };
            }
            CliPathNotice::Hidden
        }
        ExistingCli::BrokenSymlink => {
            if dismissed {
                CliPathNotice::Hidden
            } else {
                CliPathNotice::BrokenLink {
                    cli_path: bundled_cli,
                }
            }
        }
        ExistingCli::NotFound => {
            if dismissed {
                CliPathNotice::Hidden
            } else {
                CliPathNotice::Available {
                    cli_path: bundled_cli,
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ExistingCli {
    Found(PathBuf),
    BrokenSymlink,
    NotFound,
}

fn find_bundled_cli() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let candidate = exe.parent()?.join(CLI_BIN_NAME);
    candidate.is_file().then_some(candidate)
}

fn is_broken_symlink(path: &Path) -> bool {
    path.symlink_metadata().is_ok() && !path.exists()
}

fn same_executable(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn find_cli_in_path_var(path_var: &OsStr, bin_name: &str) -> Option<PathBuf> {
    for dir in env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_broken_cli_in_path_var(path_var: &OsStr, bin_name: &str) -> bool {
    for dir in env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if is_broken_symlink(&dir.join(bin_name)) {
            return true;
        }
    }
    false
}

fn locate_existing_cli(bundled_cli: &Path) -> ExistingCli {
    let mut saw_broken = false;

    if let Some(path_var) = env::var_os("PATH") {
        if let Some(found) = find_cli_in_path_var(&path_var, CLI_BIN_NAME) {
            return ExistingCli::Found(found);
        }
        if find_broken_cli_in_path_var(&path_var, CLI_BIN_NAME) {
            saw_broken = true;
        }
    }

    #[cfg(windows)]
    {
        if let Ok(Some(user_path)) = windows_impl::read_user_path() {
            if let Some(found) = find_cli_in_path_var(OsStr::new(&user_path), CLI_BIN_NAME) {
                return ExistingCli::Found(found);
            }
            if let Some(cli_dir) = bundled_cli.parent()
                && windows_path_contains_dir(&user_path, &cli_dir.to_string_lossy())
            {
                return ExistingCli::Found(bundled_cli.to_path_buf());
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = bundled_cli;
        if let Some(home) = dirs::home_dir() {
            let local_bin = home.join(".local").join("bin").join(CLI_BIN_NAME);
            if local_bin.is_file() {
                return ExistingCli::Found(local_bin);
            }
            if is_broken_symlink(&local_bin) {
                saw_broken = true;
            }
        }
    }

    if saw_broken {
        ExistingCli::BrokenSymlink
    } else {
        ExistingCli::NotFound
    }
}

fn query_cli_version(cli_path: &Path) -> Option<String> {
    let mut cmd = Command::new(cli_path);
    cmd.arg("--version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_version_output(&stdout)
}

fn parse_version_output(stdout: &str) -> Option<String> {
    let token = stdout.split_whitespace().last()?;
    let ver = token.strip_prefix('v').unwrap_or(token);
    parse_semver(ver)?;
    Some(ver.to_string())
}

fn parse_semver(version: &str) -> Option<(u64, u64, u64)> {
    let core = version.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn is_older_version(installed: &str, bundled: &str) -> bool {
    match (parse_semver(installed), parse_semver(bundled)) {
        (Some(inst), Some(bund)) => inst < bund,
        _ => false,
    }
}

pub(crate) fn install_cli_to_path(
    cli_path: &Path,
    dest_override: Option<&Path>,
    prefer_front: bool,
) -> Result<(PathBuf, String), String> {
    #[cfg(windows)]
    {
        let _ = dest_override;
        windows_impl::install(cli_path, prefer_front)
    }
    #[cfg(not(windows))]
    {
        let _ = prefer_front;
        unix_impl::install(cli_path, dest_override)
    }
}

#[cfg(any(windows, test))]
fn normalize_windows_dir(dir: &str) -> String {
    let trimmed = dir.trim().trim_matches('"');
    let without_trailing = trimmed.trim_end_matches(['\\', '/']);
    if without_trailing.len() == 2 && without_trailing.as_bytes()[1] == b':' {
        format!("{without_trailing}\\").to_ascii_lowercase()
    } else {
        without_trailing.to_ascii_lowercase()
    }
}

#[cfg(any(windows, test))]
fn windows_path_contains_dir(path_list: &str, dir: &str) -> bool {
    let target = normalize_windows_dir(dir);
    if target.is_empty() {
        return false;
    }
    path_list
        .split(';')
        .map(normalize_windows_dir)
        .any(|entry| entry == target)
}

#[cfg(any(windows, test))]
fn append_dir_to_windows_path(existing: &str, dir: &str) -> (String, bool) {
    if windows_path_contains_dir(existing, dir) {
        return (existing.to_string(), false);
    }
    let clean_dir = dir.trim().trim_matches('"');
    let trimmed = existing.trim_end_matches(';');
    let updated = if trimmed.is_empty() {
        clean_dir.to_string()
    } else {
        format!("{trimmed};{clean_dir}")
    };
    (updated, true)
}

#[cfg(any(windows, test))]
fn prepend_dir_to_windows_path(existing: &str, dir: &str) -> (String, bool) {
    let target = normalize_windows_dir(dir);
    let clean_dir = dir.trim().trim_matches('"');
    let entries: Vec<&str> = existing
        .split(';')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .collect();
    if entries
        .first()
        .is_some_and(|first| normalize_windows_dir(first) == target)
    {
        return (existing.to_string(), false);
    }
    let mut next = Vec::with_capacity(entries.len() + 1);
    next.push(clean_dir);
    for entry in entries {
        if normalize_windows_dir(entry) != target {
            next.push(entry);
        }
    }
    (next.join(";"), true)
}

#[cfg(windows)]
mod windows_impl {
    use super::{append_dir_to_windows_path, prepend_dir_to_windows_path};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr;

    type Hkey = isize;
    const HKEY_CURRENT_USER: Hkey = -2147483647isize; // 0x80000001
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_SET_VALUE: u32 = 0x0002;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const REG_EXPAND_SZ: u32 = 2;
    const HWND_BROADCAST: isize = 0xFFFF;
    const WM_SETTINGCHANGE: u32 = 0x001A;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hkey: Hkey,
            sub_key: *const u16,
            options: u32,
            sam_desired: u32,
            result: *mut Hkey,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: Hkey,
            value_name: *const u16,
            reserved: *mut u32,
            value_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            hkey: Hkey,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            data_len: u32,
        ) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SendMessageTimeoutW(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: isize,
            flags: u32,
            timeout: u32,
            result: *mut usize,
        ) -> isize;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    struct RegKeyGuard(Hkey);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    pub(super) fn read_user_path() -> Result<Option<String>, String> {
        let subkey = to_wide_null("Environment");
        let mut hkey: Hkey = 0;
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut hkey,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("Failed to open HKCU\\Environment (code {status})."));
        }
        let _guard = RegKeyGuard(hkey);
        read_path_value(hkey).map(|opt| opt.map(|(val, _)| val))
    }

    fn read_path_value(hkey: Hkey) -> Result<Option<(String, u32)>, String> {
        let value_name = to_wide_null("Path");
        let mut reg_type: u32 = 0;
        let mut byte_len: u32 = 0;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                ptr::null_mut(),
                &mut byte_len,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(format!("Failed to query user PATH (code {status})."));
        }
        if byte_len == 0 {
            return Ok(Some((String::new(), reg_type)));
        }

        let mut buf = vec![0u8; byte_len as usize];
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr(),
                &mut byte_len,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("Failed to read user PATH (code {status})."));
        }

        let u16_len = (byte_len as usize) / 2;
        let (chunks, _) = buf[..u16_len * 2].as_chunks::<2>();
        let mut wide = Vec::with_capacity(chunks.len());
        for &chunk in chunks {
            wide.push(u16::from_le_bytes(chunk));
        }
        while wide.last() == Some(&0) {
            wide.pop();
        }
        Ok(Some((String::from_utf16_lossy(&wide), reg_type)))
    }

    pub(super) fn install(cli_path: &Path, prefer_front: bool) -> Result<(PathBuf, String), String> {
        let dir = cli_path
            .parent()
            .ok_or_else(|| "Could not determine CLI folder.".to_string())?;
        let dir_str = dir.to_string_lossy();

        let subkey = to_wide_null("Environment");
        let mut hkey: Hkey = 0;
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!(
                "Failed to open HKCU\\Environment for writing (code {status})."
            ));
        }
        let _guard = RegKeyGuard(hkey);

        let (existing, reg_type) = match read_path_value(hkey)? {
            Some((val, ty)) => (val, ty),
            None => (String::new(), REG_EXPAND_SZ),
        };

        let (updated, changed) = if prefer_front {
            prepend_dir_to_windows_path(&existing, &dir_str)
        } else {
            append_dir_to_windows_path(&existing, &dir_str)
        };
        if changed {
            let value_name = to_wide_null("Path");
            let wide = to_wide_null(&updated);
            let byte_len = (wide.len() * 2) as u32;
            let status = unsafe {
                RegSetValueExW(
                    hkey,
                    value_name.as_ptr(),
                    0,
                    reg_type,
                    wide.as_ptr() as *const u8,
                    byte_len,
                )
            };
            if status != ERROR_SUCCESS {
                return Err(format!("Failed to update user PATH (code {status})."));
            }

            let env_wide = to_wide_null("Environment");
            let mut result: usize = 0;
            unsafe {
                let _ = SendMessageTimeoutW(
                    HWND_BROADCAST,
                    WM_SETTINGCHANGE,
                    0,
                    env_wide.as_ptr() as isize,
                    SMTO_ABORTIFHUNG,
                    5000,
                    &mut result,
                );
            }
        }

        Ok((
            cli_path.to_path_buf(),
            "Updated user PATH. Open a new terminal to run nxtract-cli.".to_string(),
        ))
    }
}

#[cfg(not(windows))]
mod unix_impl {
    use super::CLI_BIN_NAME;
    use std::env;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};

    fn choose_install_dir() -> Result<PathBuf, String> {
        #[cfg(target_os = "macos")]
        {
            let usr_local = PathBuf::from("/usr/local/bin");
            if usr_local.is_dir() && is_dir_writable(&usr_local) {
                return Ok(usr_local);
            }
        }

        if let Some(dir) = dirs::executable_dir() {
            return Ok(dir);
        }
        let home = dirs::home_dir()
            .ok_or_else(|| "Could not determine your home directory.".to_string())?;
        Ok(home.join(".local").join("bin"))
    }

    #[cfg(target_os = "macos")]
    fn is_dir_writable(dir: &Path) -> bool {
        let probe = dir.join(format!(".nxtract-probe-{}", std::process::id()));
        if fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
            .is_ok()
        {
            let _ = fs::remove_file(&probe);
            true
        } else {
            false
        }
    }

    pub(super) fn install_to_dest(
        cli_path: &Path,
        dest: &Path,
        copy_mode: bool,
    ) -> Result<(), String> {
        let parent = dest
            .parent()
            .ok_or_else(|| format!("Invalid destination path: {}", dest.display()))?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create {}: {e}", parent.display()))?;

        let tmp = parent.join(format!(".{CLI_BIN_NAME}.tmp.{}", std::process::id()));
        if tmp.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&tmp);
        }

        let res = if copy_mode {
            fs::copy(cli_path, &tmp)
                .map_err(|e| format!("Failed to copy CLI to {}: {e}", tmp.display()))
                .and_then(|_| {
                    let mut perms = fs::metadata(&tmp)
                        .map_err(|e| format!("Failed to stat {}: {e}", tmp.display()))?
                        .permissions();
                    perms.set_mode(0o755);
                    fs::set_permissions(&tmp, perms)
                        .map_err(|e| format!("Failed to set permissions on {}: {e}", tmp.display()))
                })
        } else {
            symlink(cli_path, &tmp)
                .map_err(|e| format!("Failed to symlink {}: {e}", tmp.display()))
        };

        if let Err(err) = res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }

        if let Err(e) = fs::rename(&tmp, dest) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("Failed to install {}: {e}", dest.display()));
        }

        Ok(())
    }

    pub(super) fn install(
        cli_path: &Path,
        dest_override: Option<&Path>,
    ) -> Result<(PathBuf, String), String> {
        let dest = match dest_override {
            Some(path) => path.to_path_buf(),
            None => choose_install_dir()?.join(CLI_BIN_NAME),
        };
        let target_dir = dest
            .parent()
            .ok_or_else(|| format!("Invalid destination path: {}", dest.display()))?;

        // AppImage mount paths are ephemeral, so copy the binary out instead of symlinking.
        let copy_mode = env::var_os("APPIMAGE").is_some();
        install_to_dest(cli_path, &dest, copy_mode)?;

        let in_path = env::var_os("PATH")
            .map(|v| env::split_paths(&v).any(|d| d == target_dir))
            .unwrap_or(false);
        let message = if in_path {
            format!("Installed to {}.", dest.display())
        } else {
            format!(
                "Installed to {}. Add {} to your shell PATH if needed.",
                dest.display(),
                target_dir.display()
            )
        };
        Ok((dest, message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_path_dedup_and_append() {
        let existing = r"C:\Windows\System32;C:\Tools\NXtract\";
        assert!(windows_path_contains_dir(existing, r"c:\tools\nxtract"));
        assert!(!windows_path_contains_dir(existing, r"C:\Other"));

        let (unchanged, did_change) = append_dir_to_windows_path(existing, r"C:\Tools\NXtract");
        assert!(!did_change);
        assert_eq!(unchanged, existing);

        let (updated, did_change) = append_dir_to_windows_path(existing, r"C:\Apps\NXtract");
        assert!(did_change);
        assert_eq!(
            updated,
            r"C:\Windows\System32;C:\Tools\NXtract\;C:\Apps\NXtract"
        );

        let (from_empty, did_change) = append_dir_to_windows_path("", r"C:\Apps\NXtract");
        assert!(did_change);
        assert_eq!(from_empty, r"C:\Apps\NXtract");
    }

    #[test]
    fn test_windows_path_prepend() {
        let existing = r"C:\Old\NXtract;C:\Windows\System32";
        let (updated, changed) = prepend_dir_to_windows_path(existing, r"C:\New\NXtract");
        assert!(changed);
        assert_eq!(
            updated,
            r"C:\New\NXtract;C:\Old\NXtract;C:\Windows\System32"
        );

        let (same, changed) = prepend_dir_to_windows_path(&updated, r"c:\new\nxtract\");
        assert!(!changed);
        assert_eq!(same, updated);
    }

    #[test]
    fn test_find_cli_in_path_var() {
        let tmp = tempfile::tempdir().unwrap();
        let dir_a = tmp.path().join("a");
        let dir_b = tmp.path().join("b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let joined = env::join_paths([&dir_a, &dir_b]).unwrap();
        assert_eq!(find_cli_in_path_var(&joined, CLI_BIN_NAME), None);

        let expected = dir_b.join(CLI_BIN_NAME);
        std::fs::write(&expected, b"").unwrap();
        assert_eq!(find_cli_in_path_var(&joined, CLI_BIN_NAME), Some(expected));
    }

    #[test]
    fn test_semver_and_version_output_parsing() {
        assert_eq!(parse_semver("0.2.0"), Some((0, 2, 0)));
        assert_eq!(parse_semver("1.10.3-beta.1"), Some((1, 10, 3)));
        assert_eq!(parse_semver("not-a-ver"), None);
        assert_eq!(parse_semver("1.2"), None);

        assert_eq!(
            parse_version_output("NXtract CLI 0.2.0\n"),
            Some("0.2.0".to_string())
        );
        assert_eq!(
            parse_version_output("NXtract v0.1.1"),
            Some("0.1.1".to_string())
        );
        assert_eq!(parse_version_output(""), None);

        assert!(is_older_version("0.1.1", "0.2.0"));
        assert!(!is_older_version("0.2.0", "0.2.0"));
        assert!(!is_older_version("0.3.0", "0.2.0"));
    }

    #[cfg(not(windows))]
    #[test]
    fn test_unix_atomic_copy_and_symlink_replace() {
        let tmp = tempfile::tempdir().unwrap();
        let src_v1 = tmp.path().join("v1-cli");
        let src_v2 = tmp.path().join("v2-cli");
        let dest = tmp.path().join("bin").join(CLI_BIN_NAME);
        std::fs::write(&src_v1, b"v1").unwrap();
        std::fs::write(&src_v2, b"v2").unwrap();

        // Atomic copy install + overwrite
        unix_impl::install_to_dest(&src_v1, &dest, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"v1");
        unix_impl::install_to_dest(&src_v2, &dest, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"v2");

        // Atomic symlink install + broken symlink detection + repair
        unix_impl::install_to_dest(&src_v1, &dest, false).unwrap();
        assert_eq!(std::fs::read_link(&dest).unwrap(), src_v1);
        std::fs::remove_file(&src_v1).unwrap();
        assert!(is_broken_symlink(&dest));

        unix_impl::install_to_dest(&src_v2, &dest, false).unwrap();
        assert!(!is_broken_symlink(&dest));
        assert_eq!(std::fs::read_link(&dest).unwrap(), src_v2);
    }
}
