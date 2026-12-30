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
        dest_path: Option<PathBuf>,
        installed_version: String,
        bundled_version: String,
    },
    BrokenLink {
        cli_path: PathBuf,
        dest_path: Option<PathBuf>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CliPathDetection {
    pub(crate) notice: CliPathNotice,
    pub(crate) updated_managed_path: Option<PathBuf>,
}

impl CliPathDetection {
    fn hidden() -> Self {
        Self::of(CliPathNotice::Hidden)
    }
    fn of(notice: CliPathNotice) -> Self {
        Self {
            notice,
            updated_managed_path: None,
        }
    }
    fn updated(dest: PathBuf, message: String) -> Self {
        Self {
            notice: CliPathNotice::Updated { message },
            updated_managed_path: Some(dest),
        }
    }
}

trait CliPathEnv {
    fn is_broken_symlink(&self, path: &Path) -> bool;
    fn is_file(&self, path: &Path) -> bool;
    fn same_executable(&self, a: &Path, b: &Path) -> bool;
    fn query_cli_version(&self, path: &Path) -> Option<String>;
    fn locate_existing_cli(&self, bundled_cli: &Path) -> ExistingCli;
    fn install_cli(
        &self,
        cli: &Path,
        dest: Option<&Path>,
        front: bool,
    ) -> Result<(PathBuf, String), String>;
}

struct SystemCliPathEnv;
impl CliPathEnv for SystemCliPathEnv {
    fn is_broken_symlink(&self, path: &Path) -> bool {
        is_broken_symlink(path)
    }
    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }
    fn same_executable(&self, path_a: &Path, path_b: &Path) -> bool {
        same_executable(path_a, path_b)
    }
    fn query_cli_version(&self, path: &Path) -> Option<String> {
        query_cli_version(path)
    }
    fn locate_existing_cli(&self, bundled: &Path) -> ExistingCli {
        locate_existing_cli(bundled)
    }
    fn install_cli(
        &self,
        cli: &Path,
        dest: Option<&Path>,
        prefer_front: bool,
    ) -> Result<(PathBuf, String), String> {
        install_cli_to_path(cli, dest, prefer_front)
    }
}

pub(crate) fn detect_cli_path_notice(dismissed: bool, managed: Option<&Path>) -> CliPathDetection {
    let Some(bundled) = find_bundled_cli() else {
        return CliPathDetection::hidden();
    };
    detect_cli_path_notice_with(bundled, APP_VERSION, dismissed, managed, &SystemCliPathEnv)
}

fn detect_cli_path_notice_with(
    bundled: PathBuf,
    bundled_ver: &str,
    dismissed: bool,
    managed: Option<&Path>,
    env: &impl CliPathEnv,
) -> CliPathDetection {
    if let Some(managed_path) = managed {
        if env.is_broken_symlink(managed_path) {
            return match env.install_cli(&bundled, Some(managed_path), true) {
                Ok((dest, _)) => {
                    let msg = format!(
                        "Repaired and updated nxtract-cli to v{bundled_ver} at {}.",
                        dest.display()
                    );
                    CliPathDetection::updated(dest, msg)
                }
                Err(_) => CliPathDetection::of(CliPathNotice::BrokenLink {
                    cli_path: bundled,
                    dest_path: Some(managed_path.to_path_buf()),
                }),
            };
        }
        if env.is_file(managed_path) {
            if !env.same_executable(managed_path, &bundled)
                && let Some(installed) = env.query_cli_version(managed_path)
                && is_older_version(&installed, bundled_ver)
            {
                return match env.install_cli(&bundled, Some(managed_path), true) {
                    Ok((dest, _)) => {
                        let msg = format!(
                            "Updated nxtract-cli from v{installed} to v{bundled_ver} at {}.",
                            dest.display()
                        );
                        CliPathDetection::updated(dest, msg)
                    }
                    Err(_) => CliPathDetection::of(CliPathNotice::Outdated {
                        cli_path: bundled,
                        dest_path: Some(managed_path.to_path_buf()),
                        installed_version: installed,
                        bundled_version: bundled_ver.into(),
                    }),
                };
            }
            return CliPathDetection::hidden();
        }
    }

    match env.locate_existing_cli(&bundled) {
        ExistingCli::Found(cli) => {
            if !env.same_executable(&cli, &bundled)
                && let Some(installed) = env.query_cli_version(&cli)
                && is_older_version(&installed, bundled_ver)
            {
                CliPathDetection::of(CliPathNotice::Outdated {
                    cli_path: bundled,
                    dest_path: Some(cli),
                    installed_version: installed,
                    bundled_version: bundled_ver.into(),
                })
            } else {
                CliPathDetection::hidden()
            }
        }
        ExistingCli::BrokenSymlink(broken_path) => {
            CliPathDetection::of(CliPathNotice::BrokenLink {
                cli_path: bundled,
                dest_path: Some(broken_path),
            })
        }
        ExistingCli::NotFound if dismissed => CliPathDetection::hidden(),
        ExistingCli::NotFound => {
            CliPathDetection::of(CliPathNotice::Available { cli_path: bundled })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExistingCli {
    Found(PathBuf),
    BrokenSymlink(PathBuf),
    NotFound,
}

fn find_bundled_cli() -> Option<PathBuf> {
    let candidate = env::current_exe().ok()?.parent()?.join(CLI_BIN_NAME);
    candidate.is_file().then_some(candidate)
}

fn is_broken_symlink(path: &Path) -> bool {
    path.symlink_metadata().is_ok() && !path.exists()
}

fn same_executable(path_a: &Path, path_b: &Path) -> bool {
    path_a == path_b
        || matches!(
            (path_a.canonicalize(), path_b.canonicalize()),
            (Ok(canon_a), Ok(canon_b)) if canon_a == canon_b
        )
}

fn find_in_path_var(path_var: &OsStr, bin: &str, pred: fn(&Path) -> bool) -> Option<PathBuf> {
    env::split_paths(path_var)
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(|dir| dir.join(bin))
        .find(|candidate| pred(candidate))
}

fn find_cli_in_path_var(path_var: &OsStr, bin: &str) -> Option<PathBuf> {
    find_in_path_var(path_var, bin, Path::is_file)
}
fn find_broken_cli_in_path_var(path_var: &OsStr, bin: &str) -> Option<PathBuf> {
    find_in_path_var(path_var, bin, is_broken_symlink)
}

fn locate_existing_cli(bundled: &Path) -> ExistingCli {
    let mut broken = None;
    if let Some(path_var) = env::var_os("PATH") {
        if let Some(found) = find_cli_in_path_var(&path_var, CLI_BIN_NAME) {
            return ExistingCli::Found(found);
        }
        broken = find_broken_cli_in_path_var(&path_var, CLI_BIN_NAME);
    }

    #[cfg(windows)]
    if let Ok(Some(user_path)) = windows_impl::read_user_path() {
        if let Some(found) = find_cli_in_path_var(OsStr::new(&user_path), CLI_BIN_NAME) {
            return ExistingCli::Found(found);
        }
        if bundled
            .parent()
            .is_some_and(|dir| windows_path_contains_dir(&user_path, &dir.to_string_lossy()))
        {
            return ExistingCli::Found(bundled.to_path_buf());
        }
    }

    #[cfg(not(windows))]
    {
        let _ = bundled;
        if let Some(home) = dirs::home_dir() {
            let local_bin = home.join(".local/bin").join(CLI_BIN_NAME);
            if local_bin.is_file() {
                return ExistingCli::Found(local_bin);
            }
            if broken.is_none() && is_broken_symlink(&local_bin) {
                broken = Some(local_bin);
            }
        }
    }

    broken.map_or(ExistingCli::NotFound, ExistingCli::BrokenSymlink)
}

fn query_cli_version(cli: &Path) -> Option<String> {
    let mut cmd = Command::new(cli);
    cmd.arg("--version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let output = cmd.output().ok()?;
    output
        .status
        .success()
        .then(|| parse_version_output(&String::from_utf8_lossy(&output.stdout)))?
}

fn parse_version_output(stdout: &str) -> Option<String> {
    let token = stdout.split_whitespace().last()?;
    let version = token.strip_prefix('v').unwrap_or(token);
    parse_semver(version)?;
    Some(version.to_string())
}

fn parse_semver(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split(['-', '+']).next()?.split('.');
    let triple = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(triple)
}

fn is_older_version(installed: &str, bundled: &str) -> bool {
    matches!(
        (parse_semver(installed), parse_semver(bundled)),
        (Some(inst_ver), Some(bund_ver)) if inst_ver < bund_ver
    )
}

pub(crate) fn install_cli_to_path(
    cli: &Path,
    dest: Option<&Path>,
    prefer_front: bool,
) -> Result<(PathBuf, String), String> {
    #[cfg(windows)]
    {
        let _ = dest;
        windows_impl::install(cli, prefer_front)
    }
    #[cfg(not(windows))]
    {
        let _ = prefer_front;
        unix_impl::install(cli, dest)
    }
}

#[cfg(any(windows, test))]
fn normalize_windows_dir(dir: &str) -> String {
    let trimmed = dir.trim().trim_matches('"').trim_end_matches(['\\', '/']);
    if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        format!("{trimmed}\\")
    } else {
        trimmed.to_string()
    }
    .to_ascii_lowercase()
}

#[cfg(any(windows, test))]
fn windows_path_contains_dir(list: &str, dir: &str) -> bool {
    let target = normalize_windows_dir(dir);
    !target.is_empty()
        && list
            .split(';')
            .any(|entry| normalize_windows_dir(entry) == target)
}

#[cfg(any(windows, test))]
fn append_dir_to_windows_path(existing: &str, dir: &str) -> (String, bool) {
    if windows_path_contains_dir(existing, dir) {
        return (existing.into(), false);
    }
    let clean = dir.trim().trim_matches('"');
    let trimmed = existing.trim_end_matches(';');
    (
        if trimmed.is_empty() {
            clean.into()
        } else {
            format!("{trimmed};{clean}")
        },
        true,
    )
}

#[cfg(any(windows, test))]
fn prepend_dir_to_windows_path(existing: &str, dir: &str) -> (String, bool) {
    let (target, clean) = (normalize_windows_dir(dir), dir.trim().trim_matches('"'));
    let entries: Vec<&str> = existing
        .split(';')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .collect();
    if entries
        .first()
        .is_some_and(|first| normalize_windows_dir(first) == target)
    {
        return (existing.into(), false);
    }
    let mut next = vec![clean];
    next.extend(
        entries
            .into_iter()
            .filter(|entry| normalize_windows_dir(entry) != target),
    );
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
    const HKCU: Hkey = -2147483647isize;
    const KEY_QUERY: u32 = 1;
    const KEY_SET: u32 = 2;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            key: Hkey,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut Hkey,
        ) -> i32;
        fn RegQueryValueExW(
            key: Hkey,
            name: *const u16,
            reserved: *mut u32,
            value_type: *mut u32,
            data: *mut u8,
            len: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            key: Hkey,
            name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            len: u32,
        ) -> i32;
        fn RegCloseKey(key: Hkey) -> i32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SendMessageTimeoutW(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: isize,
            flags: u32,
            timeout_ms: u32,
            result: *mut usize,
        ) -> isize;
    }

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(Some(0)).collect()
    }
    struct RegKeyGuard(Hkey);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    fn open_env(sam: u32) -> Result<RegKeyGuard, String> {
        let mut handle = 0;
        let status =
            unsafe { RegOpenKeyExW(HKCU, wide("Environment").as_ptr(), 0, sam, &mut handle) };
        (status == 0)
            .then_some(RegKeyGuard(handle))
            .ok_or_else(|| format!("Failed to open HKCU\\Environment (code {status})."))
    }

    pub(super) fn read_user_path() -> Result<Option<String>, String> {
        Ok(read_path_value(open_env(KEY_QUERY)?.0)?.map(|(value, _)| value))
    }

    fn read_path_value(key: Hkey) -> Result<Option<(String, u32)>, String> {
        let name = wide("Path");
        let (mut value_type, mut len) = (0u32, 0u32);
        let status = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                ptr::null_mut(),
                &mut value_type,
                ptr::null_mut(),
                &mut len,
            )
        };
        if status == 2 {
            return Ok(None);
        }
        if status != 0 {
            return Err(format!("Failed to query user PATH (code {status})."));
        }
        if len == 0 {
            return Ok(Some((String::new(), value_type)));
        }
        let mut buf = vec![0u8; len as usize];
        let status = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                ptr::null_mut(),
                &mut value_type,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if status != 0 {
            return Err(format!("Failed to read user PATH (code {status})."));
        }
        let mut units: Vec<u16> = buf[..(len as usize / 2) * 2]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        Ok(Some((String::from_utf16_lossy(&units), value_type)))
    }

    pub(super) fn install(cli: &Path, prefer_front: bool) -> Result<(PathBuf, String), String> {
        let dir = cli
            .parent()
            .ok_or("Could not determine CLI folder.")?
            .to_string_lossy();
        let guard = open_env(KEY_QUERY | KEY_SET)?;
        let (existing, value_type) =
            read_path_value(guard.0)?.unwrap_or_else(|| (String::new(), 2));
        let (updated, changed) = if prefer_front {
            prepend_dir_to_windows_path(&existing, &dir)
        } else {
            append_dir_to_windows_path(&existing, &dir)
        };
        if changed {
            let wide_val = wide(&updated);
            let status = unsafe {
                RegSetValueExW(
                    guard.0,
                    wide("Path").as_ptr(),
                    0,
                    value_type,
                    wide_val.as_ptr() as *const u8,
                    (wide_val.len() * 2) as u32,
                )
            };
            if status != 0 {
                return Err(format!("Failed to update user PATH (code {status})."));
            }
            let env_wide = wide("Environment");
            let mut result = 0usize;
            unsafe {
                let _ = SendMessageTimeoutW(
                    0xFFFF,
                    0x001A,
                    0,
                    env_wide.as_ptr() as isize,
                    2,
                    5000,
                    &mut result,
                );
            }
        }
        Ok((
            cli.to_path_buf(),
            "Updated user PATH. Open a new terminal to run nxtract-cli.".into(),
        ))
    }
}

#[cfg(not(windows))]
mod unix_impl {
    use super::CLI_BIN_NAME;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::{env, fs};

    fn choose_install_dir() -> Result<PathBuf, String> {
        #[cfg(target_os = "macos")]
        {
            let usr_local_bin = PathBuf::from("/usr/local/bin");
            let probe = usr_local_bin.join(format!(".nxtract-probe-{}", std::process::id()));
            if usr_local_bin.is_dir()
                && fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&probe)
                    .is_ok()
            {
                let _ = fs::remove_file(&probe);
                return Ok(usr_local_bin);
            }
        }
        if let Some(dir) = dirs::executable_dir() {
            return Ok(dir);
        }
        Ok(dirs::home_dir()
            .ok_or("Could not determine your home directory.")?
            .join(".local/bin"))
    }

    pub(super) fn install_to_dest(cli: &Path, dest: &Path, copy_mode: bool) -> Result<(), String> {
        let parent = dest
            .parent()
            .ok_or_else(|| format!("Invalid destination path: {}", dest.display()))?;
        fs::create_dir_all(parent)
            .map_err(|err| format!("Failed to create {}: {err}", parent.display()))?;
        let tmp = parent.join(format!(".{CLI_BIN_NAME}.tmp.{}", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let result = if copy_mode {
            fs::copy(cli, &tmp)
                .map_err(|err| format!("Failed to copy CLI to {}: {err}", tmp.display()))
                .and_then(|_| {
                    let mut perms = fs::metadata(&tmp)
                        .map_err(|err| format!("Failed to stat {}: {err}", tmp.display()))?
                        .permissions();
                    perms.set_mode(0o755);
                    fs::set_permissions(&tmp, perms).map_err(|err| {
                        format!("Failed to set permissions on {}: {err}", tmp.display())
                    })
                })
        } else {
            symlink(cli, &tmp).map_err(|err| format!("Failed to symlink {}: {err}", tmp.display()))
        };
        if let Err(err) = result {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        fs::rename(&tmp, dest).map_err(|err| {
            let _ = fs::remove_file(&tmp);
            format!("Failed to install {}: {err}", dest.display())
        })
    }

    pub(super) fn install(
        cli: &Path,
        dest_override: Option<&Path>,
    ) -> Result<(PathBuf, String), String> {
        let dest = match dest_override {
            Some(path) => path.to_path_buf(),
            None => choose_install_dir()?.join(CLI_BIN_NAME),
        };
        let dir = dest
            .parent()
            .ok_or_else(|| format!("Invalid destination path: {}", dest.display()))?;
        install_to_dest(cli, &dest, env::var_os("APPIMAGE").is_some())?;
        let in_path =
            env::var_os("PATH").is_some_and(|val| env::split_paths(&val).any(|entry| entry == dir));
        let msg = if in_path {
            format!("Installed to {}.", dest.display())
        } else {
            format!(
                "Installed to {}. Add {} to your shell PATH if needed.",
                dest.display(),
                dir.display()
            )
        };
        Ok((dest, msg))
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
        assert_eq!(
            append_dir_to_windows_path(existing, r"C:\Tools\NXtract"),
            (existing.into(), false)
        );
        assert_eq!(
            append_dir_to_windows_path(existing, r"C:\Apps\NXtract"),
            (
                r"C:\Windows\System32;C:\Tools\NXtract\;C:\Apps\NXtract".into(),
                true
            )
        );
        assert_eq!(
            append_dir_to_windows_path("", r"C:\Apps\NXtract"),
            (r"C:\Apps\NXtract".into(), true)
        );
    }

    #[test]
    fn test_windows_path_prepend() {
        let (updated, changed) =
            prepend_dir_to_windows_path(r"C:\Old\NXtract;C:\Windows\System32", r"C:\New\NXtract");
        assert!(changed && updated == r"C:\New\NXtract;C:\Old\NXtract;C:\Windows\System32");
        assert_eq!(
            prepend_dir_to_windows_path(&updated, r"c:\new\nxtract\"),
            (updated, false)
        );
    }

    #[test]
    fn test_find_cli_in_path_var() {
        let tmp = tempfile::tempdir().unwrap();
        let (dir_a, dir_b) = (tmp.path().join("a"), tmp.path().join("b"));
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
            parse_version_output("NXtract CLI 0.2.0\n").as_deref(),
            Some("0.2.0")
        );
        assert_eq!(
            parse_version_output("NXtract v0.1.1").as_deref(),
            Some("0.1.1")
        );
        assert_eq!(parse_version_output(""), None);
        assert!(is_older_version("0.1.1", "0.2.0"));
        assert!(!is_older_version("0.2.0", "0.2.0") && !is_older_version("0.3.0", "0.2.0"));
    }

    #[cfg(not(windows))]
    #[test]
    fn test_unix_atomic_copy_and_symlink_replace() {
        let tmp = tempfile::tempdir().unwrap();
        let (v1, v2, dest) = (
            tmp.path().join("v1-cli"),
            tmp.path().join("v2-cli"),
            tmp.path().join("bin").join(CLI_BIN_NAME),
        );
        std::fs::write(&v1, b"v1").unwrap();
        std::fs::write(&v2, b"v2").unwrap();
        unix_impl::install_to_dest(&v1, &dest, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"v1");
        unix_impl::install_to_dest(&v2, &dest, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"v2");
        unix_impl::install_to_dest(&v1, &dest, false).unwrap();
        assert_eq!(std::fs::read_link(&dest).unwrap(), v1);
        std::fs::remove_file(&v1).unwrap();
        assert!(is_broken_symlink(&dest));
        unix_impl::install_to_dest(&v2, &dest, false).unwrap();
        assert!(!is_broken_symlink(&dest) && std::fs::read_link(&dest).unwrap() == v2);
    }

    #[cfg(not(windows))]
    #[test]
    fn test_find_broken_cli_in_path_var_returns_path() {
        let tmp = tempfile::tempdir().unwrap();
        let (dir_a, dir_b) = (tmp.path().join("a"), tmp.path().join("b"));
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        let broken = dir_b.join(CLI_BIN_NAME);
        std::os::unix::fs::symlink(tmp.path().join("missing-target"), &broken).unwrap();
        let joined = env::join_paths([&dir_a, &dir_b]).unwrap();
        assert_eq!(
            find_broken_cli_in_path_var(&joined, CLI_BIN_NAME),
            Some(broken)
        );
    }

    struct MockEnv {
        broken: Vec<PathBuf>,
        files: Vec<PathBuf>,
        versions: Vec<(PathBuf, String)>,
        existing: ExistingCli,
        install: Result<(PathBuf, String), String>,
    }
    impl CliPathEnv for MockEnv {
        fn is_broken_symlink(&self, path: &Path) -> bool {
            self.broken.iter().any(|item| item == path)
        }
        fn is_file(&self, path: &Path) -> bool {
            self.files.iter().any(|item| item == path)
        }
        fn same_executable(&self, path_a: &Path, path_b: &Path) -> bool {
            path_a == path_b
        }
        fn query_cli_version(&self, path: &Path) -> Option<String> {
            self.versions
                .iter()
                .find(|(item, _)| item == path)
                .map(|(_, ver)| ver.clone())
        }
        fn locate_existing_cli(&self, _: &Path) -> ExistingCli {
            self.existing.clone()
        }
        fn install_cli(
            &self,
            _: &Path,
            _: Option<&Path>,
            _: bool,
        ) -> Result<(PathBuf, String), String> {
            self.install.clone()
        }
    }
    fn mock_env(existing: ExistingCli, install: Result<(PathBuf, String), String>) -> MockEnv {
        MockEnv {
            broken: vec![],
            files: vec![],
            versions: vec![],
            existing,
            install,
        }
    }

    #[test]
    fn test_managed_outdated_auto_sync_returns_new_dest() {
        let (old, new) = (
            PathBuf::from(r"C:\old\nxtract-cli.exe"),
            PathBuf::from(r"C:\new\nxtract-cli.exe"),
        );
        let mut env = mock_env(ExistingCli::NotFound, Ok((new.clone(), "ok".into())));
        env.files.push(old.clone());
        env.versions.push((old.clone(), "0.1.0".into()));
        let detection = detect_cli_path_notice_with(new.clone(), "0.2.0", false, Some(&old), &env);
        assert_eq!(detection.updated_managed_path, Some(new.clone()));
        assert_eq!(
            detection.notice,
            CliPathNotice::Updated {
                message: format!(
                    "Updated nxtract-cli from v0.1.0 to v0.2.0 at {}.",
                    new.display()
                )
            }
        );
    }

    #[test]
    fn test_managed_outdated_auto_sync_failure_preserves_dest_path() {
        let (managed, bundled) = (
            PathBuf::from("/usr/local/bin/nxtract-cli"),
            PathBuf::from("/opt/nxtract/nxtract-cli"),
        );
        let mut env = mock_env(ExistingCli::NotFound, Err("permission denied".into()));
        env.files.push(managed.clone());
        env.versions.push((managed.clone(), "0.1.0".into()));
        let detection =
            detect_cli_path_notice_with(bundled.clone(), "0.2.0", true, Some(&managed), &env);
        assert_eq!(detection.updated_managed_path, None);
        assert_eq!(
            detection.notice,
            CliPathNotice::Outdated {
                cli_path: bundled,
                dest_path: Some(managed),
                installed_version: "0.1.0".into(),
                bundled_version: "0.2.0".into()
            }
        );
    }

    #[test]
    fn test_managed_broken_symlink_auto_repair_and_failure() {
        let (managed, bundled, repaired) = (
            PathBuf::from("/usr/local/bin/nxtract-cli"),
            PathBuf::from("/opt/nxtract/nxtract-cli"),
            PathBuf::from("/custom/bin/nxtract-cli"),
        );
        let mut ok_env = mock_env(ExistingCli::NotFound, Ok((repaired.clone(), "ok".into())));
        ok_env.broken.push(managed.clone());
        let ok_res =
            detect_cli_path_notice_with(bundled.clone(), "0.2.0", false, Some(&managed), &ok_env);
        assert_eq!(ok_res.updated_managed_path, Some(repaired.clone()));
        assert_eq!(
            ok_res.notice,
            CliPathNotice::Updated {
                message: format!(
                    "Repaired and updated nxtract-cli to v0.2.0 at {}.",
                    repaired.display()
                )
            }
        );

        let mut err_env = mock_env(ExistingCli::NotFound, Err("permission denied".into()));
        err_env.broken.push(managed.clone());
        let err_res =
            detect_cli_path_notice_with(bundled.clone(), "0.2.0", true, Some(&managed), &err_env);
        assert_eq!(
            err_res,
            CliPathDetection::of(CliPathNotice::BrokenLink {
                cli_path: bundled,
                dest_path: Some(managed)
            })
        );
    }

    #[test]
    fn test_non_managed_outdated_and_broken_link_carry_dest_and_ignore_dismissed() {
        let (bundled, existing) = (
            PathBuf::from("/opt/nxtract/nxtract-cli"),
            PathBuf::from("/usr/local/bin/nxtract-cli"),
        );
        let mut outdated_env = mock_env(ExistingCli::Found(existing.clone()), Err("unused".into()));
        outdated_env
            .versions
            .push((existing.clone(), "0.1.0".into()));
        assert_eq!(
            detect_cli_path_notice_with(bundled.clone(), "0.2.0", true, None, &outdated_env).notice,
            CliPathNotice::Outdated {
                cli_path: bundled.clone(),
                dest_path: Some(existing.clone()),
                installed_version: "0.1.0".into(),
                bundled_version: "0.2.0".into()
            }
        );
        let broken_env = mock_env(
            ExistingCli::BrokenSymlink(existing.clone()),
            Err("unused".into()),
        );
        assert_eq!(
            detect_cli_path_notice_with(bundled.clone(), "0.2.0", true, None, &broken_env).notice,
            CliPathNotice::BrokenLink {
                cli_path: bundled.clone(),
                dest_path: Some(existing)
            }
        );
        let missing_env = mock_env(ExistingCli::NotFound, Err("unused".into()));
        assert_eq!(
            detect_cli_path_notice_with(bundled.clone(), "0.2.0", true, None, &missing_env).notice,
            CliPathNotice::Hidden
        );
        assert_eq!(
            detect_cli_path_notice_with(bundled.clone(), "0.2.0", false, None, &missing_env).notice,
            CliPathNotice::Available { cli_path: bundled }
        );
    }
}
