//! GitHub Releases updater using native Windows `winhttp.dll` (zero extra crates).
//! Fail-closed SHA-256 verification against exact asset filename in `SHA256SUMS.txt`,
//! host allowlisting, HTTPS-only redirect policy, and atomic staging.

use anyhow::{Result, bail};
use std::path::{Path, PathBuf};
pub use threadlodge_core::updater_common::{
    UpdateInfo, parse_github_release, sanitize_version_tag, sha256_bytes_hex, split_https_url,
    verify_sha256_for_asset,
};
#[cfg(test)]
pub use threadlodge_core::updater_common::is_newer_version;

pub fn check_latest_release(include_prerelease: bool) -> Result<UpdateInfo> {
    let body = http_get_bytes(
        "api.github.com",
        "/repos/bberka/ThreadLodge/releases?per_page=10",
    )?;
    parse_github_release(
        &body,
        env!("CARGO_PKG_VERSION"),
        include_prerelease,
        |lower| lower.contains("threadlodge") && lower.ends_with(".exe"),
        "SHA256SUMS.txt",
    )
}

pub fn stage_verified_update_path(info: &UpdateInfo) -> Result<(PathBuf, String)> {
    let exe_url = info
        .exe_download_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Release {} has no threadlodge .exe asset attached.", info.tag_name))?;
    let exe_name = info
        .exe_name
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Release {} has no asset filename.", info.tag_name))?;
    // Fail-closed: refuse to stage an update without a matching SHA256SUMS.txt asset.
    let sha_url = info
        .sha256_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Release {} is missing SHA256SUMS.txt — refusing unverified download.", info.tag_name))?;
    let safe_ver = sanitize_version_tag(&info.latest_version)?;

    let (sh, sp) = split_https_url(sha_url)?;
    let sums = String::from_utf8(http_get_bytes(&sh, &sp)?)
        .map_err(|_| anyhow::anyhow!("SHA256SUMS.txt was not valid UTF-8."))?;

    let (host, path) = split_https_url(exe_url)?;
    let exe_bytes = http_get_bytes(&host, &path)?;
    let actual_sha = sha256_bytes_hex(&exe_bytes);

    if !verify_sha256_for_asset(&sums, exe_name, &actual_sha) {
        bail!("SHA-256 mismatch for '{exe_name}' (got {actual_sha}). Update discarded.");
    }

    let dir = crate::config::app_data_dir().join("updates");
    std::fs::create_dir_all(&dir)?;
    let tmp_path = dir.join(format!("threadlodge-{safe_ver}.exe.part"));
    let out_path = dir.join(format!("threadlodge-{safe_ver}.exe"));
    std::fs::write(&tmp_path, &exe_bytes)?;
    if let Err(e) = std::fs::rename(&tmp_path, &out_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok((out_path, actual_sha))
}

#[allow(dead_code)]
pub fn stage_verified_update(info: &UpdateInfo) -> Result<String> {
    let (out_path, actual_sha) = stage_verified_update_path(info)?;
    Ok(format!(
        "Staged verified update at {} (SHA-256: {}...)",
        out_path.display(),
        &actual_sha[..12]
    ))
}

/// Strips Windows extended-length path prefix (`\\?\`) so PowerShell cmdlets and
/// `Start-Process` always receive standard paths (`C:\...`).
pub fn strip_verbatim_prefix(path: &Path) -> String {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.into_owned()
    }
}

/// Spawns a hidden PowerShell helper that waits for the current process (and any sibling
/// running the same executable) to exit, swaps the verified staged binary into `current_exe`
/// with rollback + logging to `<app_data_dir>/updates/install.log`, and relaunches ThreadLodge.
/// Paths are passed via environment variables (no command-line string interpolation).
#[cfg(windows)]
pub fn apply_staged_update_and_relaunch(staged_path: &Path) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    let updates_dir_raw = crate::config::app_data_dir().join("updates");
    std::fs::create_dir_all(&updates_dir_raw)?;
    let updates_dir = updates_dir_raw.canonicalize()?;
    let staged = staged_path.canonicalize()?;
    if !staged.starts_with(&updates_dir) || !staged.is_file() {
        bail!("Refusing to install unverified update outside {}", updates_dir.display());
    }
    let current = std::env::current_exe()?.canonicalize()?;
    let log_path = updates_dir_raw.join("install.log");
    let use_task = crate::autostart::admin_status().enabled;
    let pid = std::process::id().to_string();

    let script = r#"
$ErrorActionPreference = 'Stop'
$log = $env:TL_LOG
function Log($m) { try { Add-Content -LiteralPath $log -Value ("[" + (Get-Date -Format 's') + "] " + $m) -Encoding UTF8 } catch {} }
$old = $env:TL_OLD
$new = $env:TL_NEW
$pidNum = [int]$env:TL_PID
Log "start pid=$pidNum old=$old new=$new use_task=$($env:TL_USE_TASK)"
try {
    try { Wait-Process -Id $pidNum -Timeout 15 -ErrorAction SilentlyContinue } catch {}
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        $left = @(Get-CimInstance Win32_Process -Filter "Name='threadlodge.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -ieq $old) })
        if ($left.Count -eq 0) { break }
        Log ("waiting for " + $left.Count + " process(es): " + (($left | ForEach-Object { $_.ProcessId }) -join ','))
        Start-Sleep -Milliseconds 300
    }
    $left = @(Get-CimInstance Win32_Process -Filter "Name='threadlodge.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -ieq $old) })
    foreach ($p in $left) {
        try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue; Log ("force-stopped pid=" + $p.ProcessId) } catch {}
    }
    Start-Sleep -Milliseconds 350

    $stageCopy = "$old.new"
    $bak = "$old.$pidNum.bak"
    if (Test-Path -LiteralPath $stageCopy) { Remove-Item -LiteralPath $stageCopy -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $bak) { Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue }
    Copy-Item -LiteralPath $new -Destination $stageCopy -Force
    $hNew = (Get-FileHash -LiteralPath $new -Algorithm SHA256).Hash
    $hCopy = (Get-FileHash -LiteralPath $stageCopy -Algorithm SHA256).Hash
    if ($hNew -ne $hCopy) { throw "SHA mismatch after copy: $hNew vs $hCopy" }

    $swapped = $false
    for ($i = 0; $i -lt 10; $i++) {
        try {
            Move-Item -LiteralPath $old -Destination $bak -Force
            Move-Item -LiteralPath $stageCopy -Destination $old -Force
            $swapped = $true
            break
        } catch {
            Log ("swap retry $i failed: " + $_.Exception.Message)
            Start-Sleep -Milliseconds 300
        }
    }
    if (-not $swapped) {
        if ((Test-Path -LiteralPath $bak) -and -not (Test-Path -LiteralPath $old)) {
            Move-Item -LiteralPath $bak -Destination $old -Force -ErrorAction SilentlyContinue
        }
        throw "Failed to swap $old after 10 retries"
    }
    Log ("swapped sha=$hCopy")
    Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue

    $started = $false
    if ($env:TL_USE_TASK -eq '1') {
        try {
            Start-ScheduledTask -TaskName 'ThreadLodge' -ErrorAction Stop
            $started = $true
            Log "relaunched via ScheduledTask"
        } catch {
            Log ("Start-ScheduledTask failed: " + $_.Exception.Message)
        }
    }
    if (-not $started) {
        Start-Process -FilePath $old -ArgumentList @('gui','--guard','--minimized') | Out-Null
        Log "relaunched via Start-Process"
    }
} catch {
    Log ("ERROR: " + $_.Exception.Message)
    exit 1
}
"#;

    let script_path = updates_dir_raw.join("apply-update.ps1");
    std::fs::write(&script_path, script)?;

    // NOTE: Never combine DETACHED_PROCESS with CREATE_NO_WINDOW on Win32 (mutually exclusive).
    std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
        ])
        .arg(strip_verbatim_prefix(&script_path))
        .env("TL_OLD", strip_verbatim_prefix(&current))
        .env("TL_NEW", strip_verbatim_prefix(&staged))
        .env("TL_PID", &pid)
        .env("TL_LOG", strip_verbatim_prefix(&log_path))
        .env("TL_USE_TASK", if use_task { "1" } else { "0" })
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .spawn()?;
    Ok(())
}

#[cfg(not(windows))]
pub fn apply_staged_update_and_relaunch(_staged_path: &Path) -> Result<()> {
    bail!("Only supported on Windows")
}

#[cfg(windows)]
fn http_get_bytes(host: &str, path: &str) -> Result<Vec<u8>> {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    const INTERNET_DEFAULT_HTTPS_PORT: u16 = 443;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_LOCATION: u32 = 33;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
    const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
    const WINHTTP_OPTION_REDIRECT_POLICY_NEVER: u32 = 0;
    const MAX_REDIRECTS: usize = 5;
    const MAX_BYTES: usize = 64 * 1024 * 1024;

    #[link(name = "winhttp")]
    unsafe extern "system" {
        fn WinHttpOpen(
            user_agent: *const u16,
            access_type: u32,
            proxy: *const u16,
            proxy_bypass: *const u16,
            flags: u32,
        ) -> *mut c_void;
        fn WinHttpConnect(
            session: *mut c_void,
            server_name: *const u16,
            port: u16,
            reserved: u32,
        ) -> *mut c_void;
        fn WinHttpOpenRequest(
            connect: *mut c_void,
            verb: *const u16,
            object_name: *const u16,
            version: *const u16,
            referrer: *const u16,
            accept_types: *const *const u16,
            flags: u32,
        ) -> *mut c_void;
        fn WinHttpSetOption(
            handle: *mut c_void,
            option: u32,
            buffer: *const c_void,
            buffer_len: u32,
        ) -> i32;
        fn WinHttpSendRequest(
            request: *mut c_void,
            headers: *const u16,
            headers_len: u32,
            optional: *const c_void,
            optional_len: u32,
            total_len: u32,
            context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(request: *mut c_void, reserved: *mut c_void) -> i32;
        fn WinHttpQueryHeaders(
            request: *mut c_void,
            info_level: u32,
            name: *const u16,
            buffer: *mut c_void,
            buffer_len: *mut u32,
            index: *mut u32,
        ) -> i32;
        fn WinHttpReadData(
            request: *mut c_void,
            buffer: *mut u8,
            bytes_to_read: u32,
            bytes_read: *mut u32,
        ) -> i32;
        fn WinHttpCloseHandle(handle: *mut c_void) -> i32;
    }

    struct HttpHandle(*mut c_void);
    impl Drop for HttpHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }

    let wide = |s: &str| -> Vec<u16> { OsStr::new(s).encode_wide().chain(Some(0)).collect() };
    let ua = wide(concat!("ThreadLodge-Updater/", env!("CARGO_PKG_VERSION")));
    let session = HttpHandle(unsafe {
        WinHttpOpen(ua.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0)
    });
    if session.0.is_null() {
        bail!("WinHttpOpen failed.");
    }
    let mut cur_host = host.to_string();
    let mut cur_path = path.to_string();
    let req = 'req: {
        for _hop in 0..=MAX_REDIRECTS {
            let (validated_host, validated_path) =
                split_https_url(&format!("https://{cur_host}{cur_path}"))?;
            let hw = wide(&validated_host);
            let conn = HttpHandle(unsafe {
                WinHttpConnect(session.0, hw.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0)
            });
            if conn.0.is_null() {
                bail!("WinHttpConnect({validated_host}) failed.");
            }
            let verb = wide("GET");
            let pw = wide(&validated_path);
            let req = HttpHandle(unsafe {
                WinHttpOpenRequest(
                    conn.0,
                    verb.as_ptr(),
                    pw.as_ptr(),
                    null(),
                    null(),
                    null(),
                    WINHTTP_FLAG_SECURE,
                )
            });
            if req.0.is_null() {
                bail!("WinHttpOpenRequest failed.");
            }
            let policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
            unsafe {
                let _ = WinHttpSetOption(
                    req.0,
                    WINHTTP_OPTION_REDIRECT_POLICY,
                    &policy as *const u32 as *const c_void,
                    4,
                );
            }
            let hdr = wide("Accept: application/vnd.github+json\r\n");
            let sent = unsafe { WinHttpSendRequest(req.0, hdr.as_ptr(), u32::MAX, null(), 0, 0, 0) };
            let recv = if sent != 0 {
                unsafe { WinHttpReceiveResponse(req.0, null_mut()) }
            } else {
                0
            };
            if recv == 0 {
                let err = std::io::Error::last_os_error();
                bail!("HTTPS request to {validated_host} failed: {err}");
            }

            let mut status: u32 = 0;
            let mut slen = 4u32;
            let _ = unsafe {
                WinHttpQueryHeaders(
                    req.0,
                    WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                    null(),
                    &mut status as *mut u32 as *mut c_void,
                    &mut slen,
                    null_mut(),
                )
            };
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let mut loc_buf = vec![0u16; 2048];
                let mut loc_len = (loc_buf.len() * 2) as u32;
                let ok_loc = unsafe {
                    WinHttpQueryHeaders(
                        req.0,
                        WINHTTP_QUERY_LOCATION,
                        null(),
                        loc_buf.as_mut_ptr() as *mut c_void,
                        &mut loc_len,
                        null_mut(),
                    )
                };
                if ok_loc == 0 {
                    bail!("Redirect HTTP {status} missing Location header.");
                }
                let n = (loc_len as usize / 2).min(loc_buf.len());
                let loc = String::from_utf16_lossy(&loc_buf[..n]);
                let loc = loc.trim_end_matches('\0').trim();
                let (next_host, next_path) = split_https_url(loc)?;
                cur_host = next_host;
                cur_path = next_path;
                continue;
            }
            if !(200..300).contains(&status) {
                bail!("Unexpected HTTP status {status} from {validated_host}");
            }
            break 'req req;
        }
        bail!("Too many redirects (exceeded {MAX_REDIRECTS}).");
    };

    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let mut read = 0u32;
        if unsafe { WinHttpReadData(req.0, chunk.as_mut_ptr(), chunk.len() as u32, &mut read) } == 0 {
            let err = std::io::Error::last_os_error();
            bail!("WinHttpReadData failed mid-download: {err}");
        }
        if read == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..read as usize]);
        if out.len() > MAX_BYTES {
            bail!("Update payload exceeded 64 MB safety limit.");
        }
    }
    Ok(out)
}

#[cfg(not(windows))]
fn http_get_bytes(_: &str, _: &str) -> Result<Vec<u8>> {
    bail!("Only supported on Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_cleanly() {
        assert!(is_newer_version("0.6.1", "0.6.0"));
        assert!(is_newer_version("1.0.0", "0.9.9"));
        assert!(is_newer_version("0.6.1", "0.6.1-rc1"));
        assert!(is_newer_version("0.6.0-beta.2", "0.6.0-beta.1"));
        assert!(!is_newer_version("0.6.1-rc1", "0.6.1"));
        assert!(!is_newer_version("0.6.0", "0.6.0"));
        assert!(!is_newer_version("0.5.9", "0.6.0"));
    }

    #[test]
    fn rejects_untrusted_urls_and_bad_versions() {
        assert!(split_https_url("https://github.com/bberka/ThreadLodge/releases").is_ok());
        assert!(split_https_url("http://github.com/a").is_err());
        assert!(split_https_url("https://evil.example/threadlodge.exe").is_err());
        assert!(split_https_url("https://user@github.com/a").is_err());
        assert!(sanitize_version_tag("v0.6.0").is_ok());
        assert!(sanitize_version_tag("../evil").is_err());
    }

    #[test]
    fn verifies_exact_sha256_asset_match() {
        let h = "a".repeat(64);
        let sums = format!("{h}  threadlodge-0.6.0.exe\n");
        assert!(verify_sha256_for_asset(&sums, "threadlodge-0.6.0.exe", &h));
        assert!(!verify_sha256_for_asset(&sums, "other.exe", &h));
        assert!(!verify_sha256_for_asset(&sums, "threadlodge-0.6.0.exe", &"b".repeat(64)));
    }

    #[test]
    fn strips_windows_verbatim_prefix() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\Users\berg\threadlodge.exe")),
            r"C:\Users\berg\threadlodge.exe"
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\tl.exe")),
            r"\\server\share\tl.exe"
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"C:\Apps\tl.exe")),
            r"C:\Apps\tl.exe"
        );
    }
}
