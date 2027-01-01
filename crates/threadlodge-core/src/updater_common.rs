//! Shared GitHub Releases updater types and security validation helpers
//! (HTTPS host allowlist, semver comparison, version sanitization, SHA-256 verification).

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

pub fn is_allowed_host(host: &str) -> bool {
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

pub fn compare_semver(a: &str, b: &str) -> std::cmp::Ordering {
    fn parse_parts(s: &str) -> (Vec<u64>, bool) {
        let cleaned = s.trim().trim_start_matches('v');
        let (core, pre) = match cleaned.split_once('-') {
            Some((c, _)) => (c, true),
            None => (cleaned, false),
        };
        let nums = core
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect();
        (nums, pre)
    }
    let (pa, pre_a) = parse_parts(a);
    let (pb, pre_b) = parse_parts(b);
    let max_len = pa.len().max(pb.len());
    for i in 0..max_len {
        let va = *pa.get(i).unwrap_or(&0);
        let vb = *pb.get(i).unwrap_or(&0);
        if va != vb {
            return va.cmp(&vb);
        }
    }
    match (pre_a, pre_b) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => std::cmp::Ordering::Equal,
    }
}
