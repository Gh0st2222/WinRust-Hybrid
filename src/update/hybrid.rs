//! Hybrid auto-update runner: signed channel manifest on GitHub Pages, per-component hash diffing, staged downloads with
//! retries/jitter and HTTP Range resume, and an atomic NTFS junction swap. Used by `WinRust.exe autoupdate --root <PATH>`.
use super::hybrid_core::{self, ComponentState, PendingBoot};
use crate::log;
use std::{
    cmp::Ordering,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

pub(crate) const DEFAULT_MANIFEST_URL: &str = "https://gh0st2222.github.io/WinRust-Hybrid/v1/stable.json";
const MAX_ATTEMPTS: u32 = 4;

pub(crate) struct HybridOptions {
    pub root: PathBuf,
    pub manifest_url: Option<String>,
    pub simulate_crash: bool,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Exponential backoff with jitter: 0.5 s, 1 s, 2 s, 4 s (up to a 50% random addition).
fn backoff_ms(attempt: u32) -> u64 {
    let base = 500u64 << attempt.min(5);
    let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| u64::from(d.subsec_nanos())).unwrap_or(0);
    let jitter = seed % (base / 2 + 1);
    base + jitter
}

fn agent() -> ureq::Agent {
    // native-tls on Windows uses schannel and the system certificate store (and with proxy-from-env, the system proxy env).
    let mut b = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(180))
        .timeout_write(Duration::from_secs(60))
        .user_agent(concat!("WinRust-Hybrid/", env!("CARGO_PKG_VERSION")));
    if let Ok(connector) = ureq::native_tls::TlsConnector::new() {
        b = b.tls_connector(std::sync::Arc::new(connector));
    }
    b.build()
}

fn fetch_bytes(url: &str) -> Result<Vec<u8>, String> {
    for attempt in 0..MAX_ATTEMPTS {
        let err = match agent().get(url).call() {
            Ok(resp) => {
                let mut buf = Vec::new();
                match resp.into_reader().read_to_end(&mut buf) {
                    Ok(_) => return Ok(buf),
                    Err(e) => format!("{url}: read: {e}"),
                }
            }
            Err(e) => format!("{url}: {e}"),
        };
        if attempt + 1 >= MAX_ATTEMPTS {
            return Err(err);
        }
        thread::sleep(Duration::from_millis(backoff_ms(attempt)));
    }
    Err(format!("{url}: request failed"))
}

/// Downloads one component to `dst`, resuming a partial `.part` file with an HTTP Range request when the server supports it,
/// verifying SHA-256 and size before moving it into place.
fn download_component(url: &str, dst: &Path, size: u64, sha: &str) -> Result<(), String> {
    let file_name = dst.file_name().and_then(|n| n.to_str()).unwrap_or("component");
    let part = dst.with_file_name(format!("{file_name}.part"));
    let _ = fs::remove_file(&part);
    let mut attempt = 0u32;
    loop {
        let have = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
        if have > 0 && have == size {
            if let Ok(h) = hybrid_core::sha256_file(&part) {
                if h.eq_ignore_ascii_case(sha) {
                    fs::rename(&part, dst).map_err(|e| format!("{}: {e}", dst.display()))?;
                    return Ok(());
                }
            }
            let _ = fs::remove_file(&part);
        }
        let req = agent().get(url);
        let req = if have > 0 { req.set("Range", &format!("bytes={have}-")) } else { req };
        let err = match req.call() {
            Ok(resp) => {
                let append = have > 0 && resp.status() == 206;
                let mut opts = fs::OpenOptions::new();
                opts.create(true);
                if append {
                    opts.append(true);
                } else {
                    opts.write(true).truncate(true);
                }
                let file = opts.open(&part).map_err(|e| format!("{}: {e}", part.display()));
                match file.and_then(|mut f| {
                    std::io::copy(&mut resp.into_reader(), &mut f).map_err(|e| e.to_string())?;
                    f.flush().map_err(|e| e.to_string())
                }) {
                    Ok(()) => {
                        let h = hybrid_core::sha256_file(&part)?;
                        let len = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
                        if h.eq_ignore_ascii_case(sha) && (size == 0 || len == size) {
                            fs::rename(&part, dst).map_err(|e| format!("{}: {e}", dst.display()))?;
                            return Ok(());
                        }
                        let _ = fs::remove_file(&part);
                        format!("{url}: hash or size mismatch after download")
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&part);
                        format!("{url}: {e}")
                    }
                }
            }
            Err(e) => format!("{url}: {e}"),
        };
        attempt += 1;
        if attempt >= MAX_ATTEMPTS {
            let _ = fs::remove_file(&part);
            return Err(err);
        }
        thread::sleep(Duration::from_millis(backoff_ms(attempt)));
    }
}

pub(crate) fn run(opts: &HybridOptions) -> Result<String, String> {
    let root = &opts.root;
    fs::create_dir_all(root).map_err(|e| format!("{}: {e}", root.display()))?;

    if opts.simulate_crash {
        let mut st = hybrid_core::load_state(root)?;
        if st.active_version.is_none() || st.previous_version.is_none() {
            return Err("no previous version to roll back to".into());
        }
        let v = st.active_version.clone().unwrap_or_default();
        st.pending_boot = Some(PendingBoot { version: v, crashes: 3, window_start: Some(now_unix()) });
        hybrid_core::save_state(root, &st)?;
        let msg = hybrid_core::rollback_state(root, &mut st, "simulated crash")?;
        log(&format!("autoupdate: {msg}"));
        return Ok(msg);
    }

    let url = opts.manifest_url.clone().unwrap_or_else(|| DEFAULT_MANIFEST_URL.to_string());
    let sig_url = format!("{url}.sig");
    let json = fetch_bytes(&url)?;
    let sig = String::from_utf8(fetch_bytes(&sig_url)?).map_err(|_| "signature is not UTF-8".to_string())?;
    // Signature is checked before anything in the manifest is parsed or trusted.
    let manifest = hybrid_core::verify_channel_manifest(&json, &sig, super::KEY)?;

    let mut state = hybrid_core::load_state(root)?;
    if let Some(min) = &manifest.min_updater_version {
        let cur = format!("v{}", env!("CARGO_PKG_VERSION"));
        if hybrid_core::cmp_version(&cur, min) == Some(Ordering::Less) {
            return Err(format!("updater {cur} is older than min_updater_version {min}"));
        }
    }
    if hybrid_core::is_failed(&state, &manifest.version) {
        return Ok(format!("{}: skipped (version is in failed_versions)", manifest.version));
    }
    if !hybrid_core::in_rollout(&state.machine_id, &manifest.version, manifest.rollout_percent) {
        return Ok(format!("{}: halted by rollout gating ({}%, machine {})", manifest.version, manifest.rollout_percent, state.machine_id));
    }
    if state.active_version.as_deref() == Some(manifest.version.as_str()) {
        return Ok(format!("{}: up to date", manifest.version));
    }
    if let Some(active) = &state.active_version {
        if hybrid_core::cmp_version(&manifest.version, active) != Some(Ordering::Greater) {
            return Err(format!("{}: not newer than active {} — refused", manifest.version, active));
        }
    }

    let (needed, _unchanged) = hybrid_core::diff_components(root, &manifest);
    let staging = root.join("update").join("staging").join(&manifest.version);
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|e| format!("{}: {e}", staging.display()))?;
    for name in &needed {
        let comp = manifest.components.get(name).ok_or_else(|| format!("missing component {name}"))?;
        download_component(&comp.url, &staging.join(name), comp.size, &comp.sha256)?;
    }
    // Verify every downloaded file against the verified manifest before touching any installed file.
    for name in &needed {
        let comp = manifest.components.get(name).ok_or_else(|| format!("missing component {name}"))?;
        let h = hybrid_core::sha256_file(&staging.join(name))?;
        if !h.eq_ignore_ascii_case(&comp.sha256) {
            return Err(format!("{name}: staged file hash does not match manifest"));
        }
    }

    let current = root.join("current");
    let target = root.join("versions").join(&manifest.version);
    let _ = fs::remove_dir_all(&target);
    fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;

    // Assemble the complete version directory: copy unchanged components from current, move verified new ones from staging.
    // WinRust.exe is finalized last.
    let mut names: Vec<&String> = manifest.components.keys().collect();
    names.sort_by_key(|n| n.as_str() == "WinRust.exe");
    for name in names {
        let dst = target.join(name);
        if needed.iter().any(|n| n == name) {
            let src = staging.join(name);
            if fs::rename(&src, &dst).is_err() {
                fs::copy(&src, &dst).map_err(|e| format!("{}: {e}", dst.display()))?;
                let _ = fs::remove_file(&src);
            }
        } else {
            let src = current.join(name);
            fs::copy(&src, &dst).map_err(|e| format!("{}: {e}", src.display()))?;
        }
    }
    // Carry over extra files from current that the manifest does not list (best effort).
    if let Ok(rd) = fs::read_dir(&current) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if manifest.components.contains_key(&n) || !e.path().is_file() {
                continue;
            }
            let _ = fs::copy(e.path(), target.join(&n));
        }
    }

    hybrid_core::swap_junction(root, &manifest.version)?;
    let _ = fs::remove_dir_all(&staging);

    state.previous_version = state.active_version.clone();
    state.active_version = Some(manifest.version.clone());
    state.components = manifest
        .components
        .iter()
        .map(|(n, c)| (n.clone(), ComponentState { version: manifest.version.clone(), sha256: c.sha256.clone() }))
        .collect();
    state.pending_boot = Some(PendingBoot { version: manifest.version.clone(), crashes: 0, window_start: None });
    hybrid_core::save_state(root, &state)?;

    let prev = state.previous_version.clone().unwrap_or_else(|| "none".into());
    let msg = format!("{}: installed ({} component(s) downloaded, previous {})", manifest.version, needed.len(), prev);
    log(&format!("autoupdate: {msg}"));
    Ok(msg)
}

/// Native HTTP transport for the legacy in-place release check (replaces curl.exe).
pub(crate) struct UreqTransport;

impl super::engine::ReleaseTransport for UreqTransport {
    fn fetch(&self, url: &str, dst: &Path) -> Result<(), String> {
        let data = fetch_bytes(url)?;
        fs::write(dst, data).map_err(|e| format!("{}: {e}", dst.display()))
    }
}
