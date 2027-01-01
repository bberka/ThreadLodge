//! Linux GitHub Releases updater using `curl` with manual HTTPS redirect allowlisting
//! and fail-closed pure-Rust SHA-256 verification against `SHA256SUMS-linux.txt`.

use anyhow::{Result, bail};
use std::path::PathBuf;
use std::process::Command;
pub use threadlodge_core::updater_common::{
    UpdateInfo, parse_github_release, sanitize_version_tag, sha256_bytes_hex, split_https_url,
    verify_sha256_for_asset,
};

fn http_get_bytes(initial_url: &str) -> Result<Vec<u8>> {
    let mut url = initial_url.to_string();
    for _ in 0..5 {
        let _ = split_https_url(&url)?;
        let out = Command::new("curl")
            .args([
                "-sS",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-redirs",
                "0",
                "--max-time",
                "60",
                "-H",
                concat!("User-Agent: ThreadLodge/", env!("CARGO_PKG_VERSION")),
                "-H",
                "Accept: application/vnd.github+json",
                "-w",
                "\n__TL_HTTP__%{http_code}\n__TL_LOC__%{redirect_url}",
                &url,
            ])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("curl failed ({url}): {stderr}");
        }
        let marker = b"\n__TL_HTTP__";
        let Some(pos) = out.stdout.windows(marker.len()).rposition(|w| w == marker) else {
            bail!("Malformed curl response for {url}");
        };
        let body = &out.stdout[..pos];
        let meta = String::from_utf8_lossy(&out.stdout[pos + marker.len()..]);
        let mut lines = meta.lines();
        let code: u16 = lines.next().unwrap_or("0").trim().parse().unwrap_or(0);
        let loc = lines
            .next()
            .and_then(|l| l.strip_prefix("__TL_LOC__"))
            .unwrap_or("")
            .trim();
        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            if loc.is_empty() {
                bail!("Redirect ({code}) missing Location header");
            }
            let _ = split_https_url(loc)?;
            url = loc.to_string();
            continue;
        }
        if !(200..300).contains(&code) {
            bail!("HTTP {code} fetching {url}");
        }
        return Ok(body.to_vec());
    }
    bail!("Too many redirects fetching {initial_url}");
}

pub fn check_latest_release(include_prerelease: bool) -> Result<UpdateInfo> {
    let body = http_get_bytes("https://api.github.com/repos/bberka/ThreadLodge/releases?per_page=10")?;
    parse_github_release(
        &body,
        env!("CARGO_PKG_VERSION"),
        include_prerelease,
        |lower| lower == "threadlodge-linux-x64",
        "SHA256SUMS-linux.txt",
    )
}

/// Downloads, verifies SHA-256 against `SHA256SUMS-linux.txt`, atomically replaces
/// the running executable (`rename` is safe on Linux), and restarts the `systemd --user`
/// unit if enabled.
pub fn download_verify_and_install(info: &UpdateInfo) -> Result<(PathBuf, String)> {
    let bin_url = info
        .exe_download_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Release {} has no threadlodge-linux-x64 asset.", info.tag_name))?;
    let bin_name = info
        .exe_name
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Release {} has no asset filename.", info.tag_name))?;
    let sha_url = info
        .sha256_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Release {} is missing SHA256SUMS-linux.txt — refusing unverified download.", info.tag_name))?;
    let _ = sanitize_version_tag(&info.latest_version)?;

    let sums = String::from_utf8(http_get_bytes(sha_url)?)
        .map_err(|_| anyhow::anyhow!("SHA256SUMS-linux.txt was not valid UTF-8."))?;
    let bin_bytes = http_get_bytes(bin_url)?;
    let actual_sha = sha256_bytes_hex(&bin_bytes);

    if !verify_sha256_for_asset(&sums, bin_name, &actual_sha) {
        bail!("SHA-256 mismatch for '{bin_name}' (got {actual_sha}). Update discarded.");
    }

    let current = std::env::current_exe()?;
    let tmp = current.with_extension("new");
    std::fs::write(&tmp, &bin_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    if let Err(e) = std::fs::rename(&tmp, &current) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if crate::autostart::status().enabled {
        let _ = Command::new("systemctl")
            .args(["--user", "restart", "threadlodge.service"])
            .status();
    }
    Ok((current, actual_sha))
}
