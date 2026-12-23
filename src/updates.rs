//! Manual update check. Nothing here runs until Settings asks.

use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

/// Public update file. The Origin repository stays private; this file only
/// names the version on main and the Windows program-file package.
pub const MANIFEST_URL: &str =
    "https://huggingface.co/datasets/jonas74122/flectar-mail-updates/resolve/main/windows-x64.json";

const MAX_MANIFEST_BYTES: usize = 16 * 1024;
const MAX_PACKAGE_BYTES: usize = 400 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateManifest {
    pub version: String,
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheck {
    Current,
    Available(UpdateManifest),
}

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn parse_manifest(text: &str) -> Result<UpdateManifest, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| "The update file is not valid.".to_string())?;
    let version = value
        .get("version")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let url = value
        .get("url")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let sha256 = value
        .get("sha256")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if version.is_empty() || !url.starts_with("https://") || sha256.len() != 64 {
        return Err("The update file is incomplete.".into());
    }
    if !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("The update file is incomplete.".into());
    }
    Ok(UpdateManifest {
        version,
        url,
        sha256,
    })
}

/// True when `candidate` is a higher version than `current`.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (version_key(candidate), version_key(current)) {
        (Some(candidate), Some(current)) => candidate > current,
        _ => false,
    }
}

fn version_key(version: &str) -> Option<(u64, u64, u64, u8, u64)> {
    let (core, pre) = version
        .split_once('-')
        .map_or((version, None), |(core, pre)| (core, Some(pre)));
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let (stage, number) = match pre {
        None => (4, 0),
        Some(pre) => {
            let (name, number) = pre.split_once('.')?;
            let stage = match name {
                "alpha" => 0,
                "beta" => 1,
                "rc" => 2,
                _ => return None,
            };
            (stage, number.parse().ok()?)
        }
    };
    Some((major, minor, patch, stage, number))
}

pub async fn fetch_manifest() -> Result<UpdateManifest, String> {
    let text = download_text(MANIFEST_URL, MAX_MANIFEST_BYTES).await?;
    parse_manifest(&text)
}

pub async fn check() -> Result<UpdateCheck, String> {
    let manifest = fetch_manifest().await?;
    if is_newer(&manifest.version, current_version()) {
        Ok(UpdateCheck::Available(manifest))
    } else {
        Ok(UpdateCheck::Current)
    }
}

pub async fn download_package(manifest: &UpdateManifest) -> Result<PathBuf, String> {
    let bytes = download_bytes(&manifest.url, MAX_PACKAGE_BYTES).await?;
    let digest = hex_sha256(&bytes);
    if digest != manifest.sha256 {
        return Err("The update package did not match its checksum.".into());
    }
    let path = std::env::temp_dir().join(format!("flectar-mail-{}.zip", manifest.version));
    fs::write(&path, bytes).map_err(|error| error.to_string())?;
    Ok(path)
}

pub fn start_install(package: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let dest = exe
        .parent()
        .ok_or_else(|| "The program folder is unknown.".to_string())?;
    Command::new(&exe)
        .arg("--apply-update")
        .arg(package)
        .arg(std::process::id().to_string())
        .arg(dest)
        .spawn()
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// Replaces the program files after the running copy has quit, then starts it again.
pub fn apply_if_requested() -> Option<i32> {
    let mut args = std::env::args_os();
    let _ = args.next();
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--apply-update")) {
        return None;
    }
    let package = PathBuf::from(args.next()?);
    let pid = args.next()?.to_string_lossy().parse::<u32>().ok()?;
    let dest = PathBuf::from(args.next()?);
    Some(match apply_update(&package, pid, &dest) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    })
}

fn apply_update(package: &Path, pid: u32, dest: &Path) -> Result<(), String> {
    wait_for_exit(pid)?;
    extract_package(package, dest)?;
    let exe = dest.join(if cfg!(windows) {
        "flectar-mail.exe"
    } else {
        "flectar-mail"
    });
    Command::new(exe)
        .spawn()
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn wait_for_exit(pid: u32) -> Result<(), String> {
    let started = Instant::now();
    while process_running(pid) {
        if started.elapsed() > Duration::from_secs(30) {
            return Err("Flectar Mail did not quit for the update.".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn process_running(pid: u32) -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        unsafe {
            match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                Ok(handle) => {
                    let _ = CloseHandle(handle);
                    true
                }
                Err(_) => false,
            }
        }
    }
    #[cfg(not(windows))]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
}

fn extract_package(package: &Path, dest: &Path) -> Result<(), String> {
    let file = File::open(package).map_err(|error| error.to_string())?;
    let mut archive = zip::ZipArchive::new(file).map_err(|error| error.to_string())?;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|error| error.to_string())?;
        let Some(name) = entry.enclosed_name() else {
            return Err("The update package contains an unsafe path.".into());
        };
        let target = dest.join(name);
        if entry.is_dir() {
            fs::create_dir_all(&target).map_err(|error| error.to_string())?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        let mut output = File::create(&target).map_err(|error| error.to_string())?;
        io::copy(&mut entry, &mut output).map_err(|error| error.to_string())?;
    }
    Ok(())
}

async fn download_text(url: &str, limit: usize) -> Result<String, String> {
    let bytes = download_bytes(url, limit).await?;
    String::from_utf8(bytes).map_err(|_| "The update file is not text.".to_string())
}

async fn download_bytes(url: &str, limit: usize) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") {
        return Err("Updates are downloaded only over HTTPS.".into());
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(5))
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|error| error.to_string())?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err(format!("The update server answered {}.", response.status()));
    }
    let bytes = response.bytes().await.map_err(|error| error.to_string())?;
    if bytes.len() > limit {
        return Err("The update is larger than expected.".into());
    }
    Ok(bytes.to_vec())
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer_versions_compare_above_the_running_one() {
        assert!(is_newer("1.0.1", "1.0.0"));
        assert!(is_newer("1.0.0", "0.1.0-beta.1"));
        assert!(!is_newer("1.0.0", "1.0.0"));
        assert!(!is_newer("1.0.0-beta.1", "1.0.0"));
    }

    #[test]
    fn a_manifest_needs_https_and_a_checksum() {
        let manifest = parse_manifest(
            r#"{"version":"1.0.1","url":"https://example.test/app.zip","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        )
        .unwrap();
        assert_eq!(manifest.version, "1.0.1");
        assert!(parse_manifest(r#"{"version":"1.0.1","url":"http://example.test/app.zip","sha256":"aa"}"#).is_err());
    }
}
