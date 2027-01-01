//! GitHub Releases updater using native Windows `winhttp.dll` (zero extra crates).
//! Fail-closed SHA-256 verification against exact asset filename in `SHA256SUMS.txt`,
//! host allowlisting, HTTPS-only redirect policy, and atomic staging.

use anyhow::{Result, bail};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub tag_name: String,
    pub html_url: String,
    pub exe_name: Option<String>,
    pub exe_download_url: Option<String>,
    pub sha256_url: Option<String>,
    pub prerelease: bool,
    pub update_available: bool,
    pub notes_preview: String,
}

fn is_allowed_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    matches!(
        h.as_str(),
        "api.github.com"
            | "github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
    )
}

pub fn split_https_url(url: &str) -> Result<(String, String)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow::anyhow!("Only HTTPS URLs are allowed."))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') || authority.contains(':') {
        bail!("Rejected URL authority '{authority}'.");
    }
    if !is_allowed_host(authority) {
        bail!("Rejected untrusted update host '{authority}'.");
    }
    Ok((authority.to_string(), path.to_string()))
}

pub fn sanitize_version_tag(ver: &str) -> Result<String> {
    let cleaned = ver.trim().trim_start_matches('v');
    if cleaned.is_empty()
        || cleaned.len() > 48
        || !cleaned
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        bail!("Invalid version string '{ver}'.");
    }
    Ok(cleaned.to_string())
}

/// Parses a `SHA256SUMS.txt` file and verifies an exact filename -> SHA-256 entry match.
pub fn verify_sha256_for_asset(sums_text: &str, asset_name: &str, actual_sha: &str) -> bool {
    let target_name = asset_name.trim().to_ascii_lowercase();
    let target_hash = actual_sha.trim().to_ascii_lowercase();
    if target_hash.len() != 64 || !target_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, |c: char| c.is_ascii_whitespace());
        let Some(hash) = parts.next() else { continue };
        let Some(rest) = parts.next() else { continue };
        let file = rest.trim().trim_start_matches('*').to_ascii_lowercase();
        let base = file.rsplit(['/', '\\']).next().unwrap_or(&file);
        if hash.eq_ignore_ascii_case(&target_hash) && (file == target_name || base == target_name) {
            return true;
        }
    }
    false
}

pub fn check_latest_release(include_prerelease: bool) -> Result<UpdateInfo> {
    let body = http_get_bytes(
        "api.github.com",
        "/repos/bberka/ThreadLodge/releases?per_page=10",
    )?;
    let releases: Vec<serde_json::Value> = serde_json::from_slice(&body)?;
    let picked = releases
        .into_iter()
        .find(|r| include_prerelease || !r.get("prerelease").and_then(|v| v.as_bool()).unwrap_or(false))
        .ok_or_else(|| anyhow::anyhow!("No matching GitHub releases found."))?;

    let tag = picked
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let latest = sanitize_version_tag(&tag)?;
    let current = env!("CARGO_PKG_VERSION").to_string();
    let html_url = picked
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or("https://github.com/bberka/ThreadLodge/releases")
        .to_string();
    let prerelease = picked
        .get("prerelease")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let notes_preview = picked
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .lines()
        .take(6)
        .collect::<Vec<_>>()
        .join("\n");

    let mut exe_name = None;
    let mut exe_url = None;
    let mut sha_url = None;
    if let Some(assets) = picked.get("assets").and_then(|v| v.as_array()) {
        for a in assets {
            let raw_name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let lower = raw_name.to_ascii_lowercase();
            let dl = a.get("browser_download_url").and_then(|v| v.as_str());
            if lower.contains("threadlodge") && lower.ends_with(".exe") && exe_url.is_none() {
                exe_name = Some(raw_name.to_string());
                exe_url = dl.map(String::from);
            } else if lower == "sha256sums.txt" {
                sha_url = dl.map(String::from);
            }
        }
    }

    let update_available = is_newer_version(&latest, &current);
    Ok(UpdateInfo {
        current_version: current,
        latest_version: latest,
        tag_name: tag,
        html_url,
        exe_name,
        exe_download_url: exe_url,
        sha256_url: sha_url,
        prerelease,
        update_available,
        notes_preview,
    })
}

pub fn stage_verified_update(info: &UpdateInfo) -> Result<String> {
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
    let actual_sha = crate::inspector::sha256_bytes_hex(&exe_bytes)
        .ok_or_else(|| anyhow::anyhow!("Failed to compute SHA-256 of downloaded update."))?;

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
    Ok(format!(
        "Staged verified update at {} (SHA-256: {}...)",
        out_path.display(),
        &actual_sha[..12]
    ))
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    let parse = |s: &str| -> ((u32, u32, u32), Option<String>) {
        let s = s.trim().trim_start_matches('v');
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p.to_string())),
            None => (s, None),
        };
        let mut parts = core.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
        let triple = (
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
        );
        (triple, pre)
    };
    let (lt, lp) = parse(latest);
    let (ct, cp) = parse(current);
    match lt.cmp(&ct) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (lp, cp) {
            (None, Some(_)) => true,  // final release > prerelease of same version
            (Some(_), None) => false, // prerelease < final release
            (Some(a), Some(b)) => compare_prerelease(&a, &b) == std::cmp::Ordering::Greater,
            (None, None) => false,
        },
    }
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    for (pa, pb) in a.split('.').zip(b.split('.')) {
        let ord = match (pa.parse::<u32>(), pb.parse::<u32>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            _ => pa.cmp(pb),
        };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a.split('.').count().cmp(&b.split('.').count())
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
}
