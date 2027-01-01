//! Shared GitHub Releases updater types, pure-Rust SHA-256, release parser,
//! and security validation helpers (HTTPS host allowlist, semver comparison,
//! version sanitization, fail-closed SHA-256 verification).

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

/// Parses a `SHA256SUMS*.txt` file and verifies an exact filename -> SHA-256 entry match.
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

/// Parses GitHub Releases JSON array into `UpdateInfo` for the caller's platform assets.
pub fn parse_github_release(
    body: &[u8],
    current_version: &str,
    include_prerelease: bool,
    is_target_asset: impl Fn(&str) -> bool,
    sha_asset_name: &str,
) -> Result<UpdateInfo> {
    let releases: Vec<serde_json::Value> = serde_json::from_slice(body)?;
    let picked = releases
        .into_iter()
        .find(|r| {
            include_prerelease
                || !r
                    .get("prerelease")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
        })
        .ok_or_else(|| anyhow::anyhow!("No matching GitHub releases found."))?;

    let tag = picked
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let latest = sanitize_version_tag(&tag)?;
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

    let target_sha = sha_asset_name.to_ascii_lowercase();
    let mut exe_name = None;
    let mut exe_url = None;
    let mut sha_url = None;
    if let Some(assets) = picked.get("assets").and_then(|v| v.as_array()) {
        for a in assets {
            let raw_name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let lower = raw_name.to_ascii_lowercase();
            let dl = a.get("browser_download_url").and_then(|v| v.as_str());
            if is_target_asset(&lower) && exe_url.is_none() {
                exe_name = Some(raw_name.to_string());
                exe_url = dl.map(String::from);
            } else if lower == target_sha {
                sha_url = dl.map(String::from);
            }
        }
    }

    let update_available = is_newer_version(&latest, current_version);
    Ok(UpdateInfo {
        current_version: current_version.to_string(),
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

/// Pure-Rust FIPS 180-4 SHA-256 returning lowercase 64-char hex (zero OS/tool dependencies).
pub fn sha256_bytes_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|v| format!("{v:08x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_bytes_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parses_release_for_platform_assets() {
        let json = br#"[
            {
                "tag_name": "v0.7.0",
                "html_url": "https://github.com/bberka/ThreadLodge/releases/tag/v0.7.0",
                "prerelease": false,
                "body": "Line 1\nLine 2",
                "assets": [
                    {"name": "threadlodge.exe", "browser_download_url": "https://github.com/bberka/ThreadLodge/releases/download/v0.7.0/threadlodge.exe"},
                    {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/bberka/ThreadLodge/releases/download/v0.7.0/SHA256SUMS.txt"},
                    {"name": "threadlodge-linux-x64", "browser_download_url": "https://github.com/bberka/ThreadLodge/releases/download/v0.7.0/threadlodge-linux-x64"},
                    {"name": "SHA256SUMS-linux.txt", "browser_download_url": "https://github.com/bberka/ThreadLodge/releases/download/v0.7.0/SHA256SUMS-linux.txt"}
                ]
            }
        ]"#;
        let linux = parse_github_release(
            json,
            "0.6.4",
            false,
            |n| n == "threadlodge-linux-x64",
            "SHA256SUMS-linux.txt",
        )
        .unwrap();
        assert!(linux.update_available);
        assert_eq!(linux.exe_name.as_deref(), Some("threadlodge-linux-x64"));
        assert!(linux.sha256_url.as_deref().unwrap().ends_with("SHA256SUMS-linux.txt"));
    }
}
