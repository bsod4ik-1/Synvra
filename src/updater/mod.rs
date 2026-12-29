//! Automatic GitHub Releases Update Notifier & Self-Updater for Synvra.
//!
//! Checks `https://api.github.com/repos/bsod4ik-1/Synvra/releases/latest`
//! with a lightweight cached TTL (1 hour, fast timeout) so normal CLI commands
//! remain instantaneous. When a newer compiler/language release is available,
//! prints a clean update panel banner alongside command output.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GITHUB_REPO: &str = "bsod4ik-1/Synvra";
pub const RELEASES_URL: &str = "https://github.com/bsod4ik-1/Synvra/releases/latest";
const CACHE_TTL_SECS: u64 = 3600;

fn cache_file_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    Some(home.join(".synvra").join("update_check.cache"))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_semver(v: &str) -> Option<(u32, u32, u32)> {
    let trimmed = v.trim().trim_start_matches('v');
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch_raw = parts.next().unwrap_or("0");
    let patch_digits: String = patch_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
    let patch = patch_digits.parse().unwrap_or(0);
    Some((major, minor, patch))
}

fn is_newer(remote: &str, local: &str) -> bool {
    match (parse_semver(remote), parse_semver(local)) {
        (Some(r), Some(l)) => r > l,
        _ => false,
    }
}

fn extract_tag_name(json: &str) -> Option<String> {
    let key = "\"tag_name\"";
    let idx = json.find(key)?;
    let rest = &json[idx + key.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }
    let inner = &after_colon[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

/// Fetches the latest release tag from GitHub (fast 1.2s timeout, never blocks offline).
pub fn fetch_latest_tag() -> Option<String> {
    let url = format!("https://api.github.com/repos/{}/releases/latest", GITHUB_REPO);
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "--connect-timeout",
            "1",
            "--max-time",
            "2",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: Synvra-CLI",
            &url,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let body = String::from_utf8_lossy(&output.stdout);
    extract_tag_name(&body)
}

/// Checks cached/live latest release version and prints an update banner to stderr if outdated.
/// Uses stderr so machine-readable `--json` stdout is never corrupted.
pub fn maybe_print_update_banner() {
    if std::env::var("SYNVRA_NO_UPDATE_CHECK").ok().as_deref() == Some("1") {
        return;
    }

    let latest_tag = get_cached_or_fetch_latest();
    if let Some(tag) = latest_tag {
        if is_newer(&tag, CURRENT_VERSION) {
            print_update_panel(&tag);
        }
    }
}

fn get_cached_or_fetch_latest() -> Option<String> {
    let now = now_secs();
    if let Some(cache_path) = cache_file_path() {
        if let Ok(content) = fs::read_to_string(&cache_path) {
            let mut lines = content.lines();
            if let (Some(ts_str), Some(tag)) = (lines.next(), lines.next()) {
                if let Ok(ts) = ts_str.trim().parse::<u64>() {
                    if now.saturating_sub(ts) < CACHE_TTL_SECS {
                        return if tag.trim().is_empty() {
                            None
                        } else {
                            Some(tag.trim().to_string())
                        };
                    }
                }
            }
        }
        let fetched = fetch_latest_tag();
        if let Some(parent) = cache_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(
            &cache_path,
            format!("{}\n{}\n", now, fetched.as_deref().unwrap_or("")),
        );
        return fetched;
    }
    fetch_latest_tag()
}

pub fn print_update_panel(latest_tag: &str) {
    let clean_tag = latest_tag.trim_start_matches('v');
    eprintln!();
    eprintln!("┌───────────────────────────────────────────────────────────────────┐");
    eprintln!(
        "│  SYNVRA UPDATE AVAILABLE: v{:<10} (installed: v{:<10})    │",
        clean_tag, CURRENT_VERSION
    );
    eprintln!("│  Download: {:<54} │", RELEASES_URL);
    eprintln!("│  Run:      synvra self-update                                     │");
    eprintln!("└───────────────────────────────────────────────────────────────────┘");
}

fn platform_asset_name() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "synvra-linux-aarch64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "synvra-linux-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "synvra-windows-x86_64.exe"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "synvra-macos-aarch64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "synvra-macos-x86_64"
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
    )))]
    {
        "synvra-linux-x86_64"
    }
}

/// Downloads and atomically replaces the current `synvra` binary from the latest GitHub Release.
pub fn run_self_update() -> Result<(), String> {
    let tag = fetch_latest_tag()
        .ok_or_else(|| "Could not reach GitHub Releases API to check latest version.".to_string())?;
    if !is_newer(&tag, CURRENT_VERSION) {
        println!("Synvra is already up to date (v{}).", CURRENT_VERSION);
        return Ok(());
    }

    let asset = platform_asset_name();
    let download_url = format!(
        "https://github.com/{}/releases/download/{}/{}",
        GITHUB_REPO, tag, asset
    );
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Failed to locate current executable: {}", e))?;
    let tmp_path = exe_path.with_extension("update.tmp");

    println!("Downloading Synvra {} ({})...", tag, asset);
    let status = Command::new("curl")
        .args(["-fSL", &download_url, "-o"])
        .arg(&tmp_path)
        .status()
        .map_err(|e| format!("Failed to invoke curl: {}", e))?;
    if !status.success() {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Download failed from {}", download_url));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755));
    }

    fs::rename(&tmp_path, &exe_path)
        .map_err(|e| format!("Failed to replace {}: {}", exe_path.display(), e))?;
    println!("Updated Synvra to {} at {}", tag, exe_path.display());
    Ok(())
}
