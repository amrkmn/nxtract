use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

#[cfg(windows)]
pub(crate) const CLI_BIN_NAME: &str = "nxtract-cli.exe";
#[cfg(not(windows))]
pub(crate) const CLI_BIN_NAME: &str = "nxtract-cli";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CliPathNotice {
    Hidden,
    Available { cli_path: PathBuf },
    Installed { message: String },
    Error { message: String },
}

pub(crate) fn detect_cli_path_notice(dismissed: bool) -> CliPathNotice {
    if dismissed {
        return CliPathNotice::Hidden;
    }

    let Some(cli_path) = find_bundled_cli() else {
        return CliPathNotice::Hidden;
    };

    if is_cli_already_on_path(&cli_path) {
        return CliPathNotice::Hidden;
    }

    CliPathNotice::Available { cli_path }
}

fn find_bundled_cli() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let candidate = exe.parent()?.join(CLI_BIN_NAME);
    candidate.is_file().then_some(candidate)
}

fn find_cli_in_path_var(path_var: &OsStr, bin_name: &str) -> bool {
    env::split_paths(path_var).any(|dir| !dir.as_os_str().is_empty() && dir.join(bin_name).is_file())
}

fn is_cli_already_on_path(cli_path: &Path) -> bool {
    if let Some(path_var) = env::var_os("PATH")
        && find_cli_in_path_var(&path_var, CLI_BIN_NAME)
    {
        return true;
    }

    #[cfg(windows)]
    {
        if let Some(cli_dir) = cli_path.parent()
            && let Ok(Some(user_path)) = windows_impl::read_user_path()
            && windows_path_contains_dir(&user_path, &cli_dir.to_string_lossy())
        {
            return true;
        }
    }

    #[cfg(not(windows))]
    {
        let _ = cli_path;
        if let Some(home) = dirs::home_dir() {
            let local_bin = home.join(".local").join("bin").join(CLI_BIN_NAME);
            if local_bin.is_file() {
                return true;
            }
        }
    }

    false
}

pub(crate) fn install_cli_to_path(cli_path: &Path) -> Result<String, String> {
    #[cfg(windows)]
    {
        windows_impl::install(cli_path)
    }
    #[cfg(not(windows))]
    {
        unix_impl::install(cli_path)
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

#[cfg(windows)]
mod windows_impl {
    use super::append_dir_to_windows_path;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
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

    pub(super) fn install(cli_path: &Path) -> Result<String, String> {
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

        let (updated, changed) = append_dir_to_windows_path(&existing, &dir_str);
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

        Ok("Added to user PATH. Open a new terminal to run nxtract-cli.".to_string())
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

    pub(super) fn install(cli_path: &Path) -> Result<String, String> {
        let target_dir = choose_install_dir()?;
        fs::create_dir_all(&target_dir)
            .map_err(|e| format!("Failed to create {}: {e}", target_dir.display()))?;

        let dest = target_dir.join(CLI_BIN_NAME);
        if dest.symlink_metadata().is_ok() {
            fs::remove_file(&dest)
                .map_err(|e| format!("Failed to replace {}: {e}", dest.display()))?;
        }

        // AppImage mount paths are ephemeral, so copy the binary out instead of symlinking.
        if env::var_os("APPIMAGE").is_some() {
            fs::copy(cli_path, &dest)
                .map_err(|e| format!("Failed to copy CLI to {}: {e}", dest.display()))?;
            let mut perms = fs::metadata(&dest)
                .map_err(|e| format!("Failed to stat {}: {e}", dest.display()))?
                .permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&dest, perms)
                .map_err(|e| format!("Failed to set permissions on {}: {e}", dest.display()))?;
        } else {
            symlink(cli_path, &dest)
                .map_err(|e| format!("Failed to symlink {}: {e}", dest.display()))?;
        }

        let in_path = env::var_os("PATH")
            .map(|v| env::split_paths(&v).any(|d| d == target_dir))
            .unwrap_or(false);
        if in_path {
            Ok(format!("Installed to {}.", dest.display()))
        } else {
            Ok(format!(
                "Installed to {}. Add {} to your shell PATH if needed.",
                dest.display(),
                target_dir.display()
            ))
        }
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
    fn test_find_cli_in_path_var() {
        let tmp = tempfile::tempdir().unwrap();
        let dir_a = tmp.path().join("a");
        let dir_b = tmp.path().join("b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let joined = env::join_paths([&dir_a, &dir_b]).unwrap();
        assert!(!find_cli_in_path_var(&joined, CLI_BIN_NAME));

        std::fs::write(dir_b.join(CLI_BIN_NAME), b"").unwrap();
        assert!(find_cli_in_path_var(&joined, CLI_BIN_NAME));
    }
}
