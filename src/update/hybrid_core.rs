//! Hybrid signed auto-update core: channel manifest verification, deterministic rollout gating, persistent state with legacy
//! `version.txt` migration, and NTFS junction creation/atomic swap. std + serde only, so this file is also a test target.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    collections::BTreeMap,
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Component {
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

fn default_rollout() -> u32 {
    0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ChannelManifest {
    pub version: String,
    #[serde(default)]
    pub min_updater_version: Option<String>,
    #[serde(default = "default_rollout")]
    pub rollout_percent: u32,
    pub components: BTreeMap<String, Component>,
}

fn valid_sha(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn safe_component_name(n: &str) -> bool {
    !n.is_empty() && !n.contains("..") && !n.contains('/') && !n.contains('\\') && n.chars().all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c))
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Public keys from `update-key.pub`: one hex Ed25519 key per line, `#` comments ignored, up to two (active + standby).
pub(crate) fn keys(keyring: &str) -> Vec<VerifyingKey> {
    keyring
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let k: [u8; 32] = unhex(l)?.try_into().ok()?;
            VerifyingKey::from_bytes(&k).ok()
        })
        .take(2)
        .collect()
}

/// Verifies the Ed25519 signature over the exact bytes against any trusted key (active or standby).
pub(crate) fn verify_signature(text: &[u8], sig_hex: &str, keyring: &str) -> Result<(), String> {
    let ks = keys(keyring);
    if ks.is_empty() {
        return Err("bad public key".into());
    }
    let sig: [u8; 64] = unhex(sig_hex.trim()).and_then(|s| s.try_into().ok()).ok_or("bad signature format")?;
    let sig = Signature::from_bytes(&sig);
    if ks.iter().any(|k| k.verify(text, &sig).is_ok()) {
        Ok(())
    } else {
        Err("signature does not match: the release was not signed by the owner".into())
    }
}

/// Verifies the Ed25519 signature over the raw manifest bytes BEFORE parsing anything, then validates the schema.
pub(crate) fn verify_channel_manifest(json: &[u8], sig_hex: &str, keyring: &str) -> Result<ChannelManifest, String> {
    verify_signature(json, sig_hex, keyring)?;
    let m: ChannelManifest = serde_json::from_slice(json).map_err(|e| format!("invalid channel manifest: {e}"))?;
    if m.version.trim().is_empty() || parse_version(&m.version).is_none() {
        return Err("manifest version is missing or invalid".into());
    }
    if m.rollout_percent > 100 {
        return Err("rollout_percent must be 0..=100".into());
    }
    for (name, c) in &m.components {
        if !safe_component_name(name) {
            return Err(format!("unsafe component name: {name}"));
        }
        if !valid_sha(&c.sha256) {
            return Err(format!("{name}: bad sha256"));
        }
        if !(c.url.starts_with("https://") || c.url.starts_with("http://")) {
            return Err(format!("{name}: url must be http(s)"));
        }
    }
    Ok(m)
}

/// Parses `v0.9.0` or `0.9.0-test1` into numeric parts and a suffix.
pub(crate) fn parse_version(s: &str) -> Option<(Vec<u64>, String)> {
    let s = s.trim();
    let s = s.strip_prefix('v').unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    let idx = s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len());
    let (num, suffix) = (&s[..idx], s[idx..].to_string());
    let nums: Vec<u64> = num.split('.').map(|p| if p.is_empty() { None } else { p.parse().ok() }).collect::<Option<Vec<u64>>>()?;
    if nums.is_empty() {
        return None;
    }
    Some((nums, suffix))
}

/// Compares two versions: numeric parts first (zero-padded), then the suffix; no suffix ranks above a suffix.
pub(crate) fn cmp_version(a: &str, b: &str) -> Option<Ordering> {
    let (mut an, asuf) = parse_version(a)?;
    let (mut bn, bsuf) = parse_version(b)?;
    let len = an.len().max(bn.len());
    an.resize(len, 0);
    bn.resize(len, 0);
    let ord = an.cmp(&bn);
    if ord != Ordering::Equal {
        return Some(ord);
    }
    Some(match (asuf.is_empty(), bsuf.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => asuf.cmp(&bsuf),
    })
}

/// Deterministic staged rollout: `sha256(machine_id + version)[0] % 100 < rollout_percent`. 0 is a kill-switch.
pub(crate) fn in_rollout(machine_id: &str, version: &str, rollout_percent: u32) -> bool {
    if rollout_percent == 0 {
        return false;
    }
    if rollout_percent >= 100 {
        return true;
    }
    let digest = Sha256::digest(format!("{machine_id}{version}").as_bytes());
    u32::from(digest[0]) % 100 < rollout_percent
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct ComponentState {
    pub version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct PendingBoot {
    pub version: String,
    #[serde(default)]
    pub crashes: u32,
    #[serde(default)]
    pub window_start: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct State {
    #[serde(default)]
    pub machine_id: String,
    #[serde(default)]
    pub active_version: Option<String>,
    #[serde(default)]
    pub previous_version: Option<String>,
    #[serde(default)]
    pub failed_versions: Vec<String>,
    #[serde(default)]
    pub components: BTreeMap<String, ComponentState>,
    #[serde(default)]
    pub pending_boot: Option<PendingBoot>,
    // Preserve fields written by other components (for example ReShell).
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

pub(crate) fn new_machine_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub(crate) fn state_path(root: &Path) -> PathBuf {
    root.join("state.json")
}

/// Loads `<root>\state.json`, migrating a legacy `<root>\version.txt` when state.json does not exist yet.
pub(crate) fn load_state(root: &Path) -> Result<State, String> {
    let path = state_path(root);
    if path.is_file() {
        let data = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut st: State = serde_json::from_slice(&data).map_err(|e| format!("{}: {e}", path.display()))?;
        if st.machine_id.is_empty() {
            st.machine_id = new_machine_id();
            save_state(root, &st)?;
        }
        return Ok(st);
    }
    let mut st = State::default();
    let legacy = root.join("version.txt");
    if let Ok(v) = fs::read_to_string(&legacy) {
        let v = v.trim().to_string();
        if !v.is_empty() {
            st.active_version = Some(v);
        }
    }
    st.machine_id = new_machine_id();
    save_state(root, &st)?;
    Ok(st)
}

pub(crate) fn save_state(root: &Path, st: &State) -> Result<(), String> {
    fs::create_dir_all(root).map_err(|e| format!("{}: {e}", root.display()))?;
    let path = state_path(root);
    let tmp = root.join("state.json.tmp");
    let data = serde_json::to_vec_pretty(st).map_err(|e| e.to_string())?;
    fs::write(&tmp, data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn sha256_bytes(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub(crate) fn sha256_file(p: &Path) -> Result<String, String> {
    let data = fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(sha256_bytes(&data))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Version skipped when listed in `failed_versions`.
pub(crate) fn is_failed(st: &State, version: &str) -> bool {
    st.failed_versions.iter().any(|v| v == version)
}

/// Returns (component names to download, names that already match the manifest hash in `<root>\current`).
pub(crate) fn diff_components(root: &Path, manifest: &ChannelManifest) -> (Vec<String>, Vec<String>) {
    let current = root.join("current");
    let (mut needed, mut unchanged) = (vec![], vec![]);
    for (name, comp) in &manifest.components {
        match sha256_file(&current.join(name)) {
            Ok(h) if h.eq_ignore_ascii_case(&comp.sha256) => unchanged.push(name.clone()),
            _ => needed.push(name.clone()),
        }
    }
    (needed, unchanged)
}

/// Creates a directory junction `link` -> `target` with `mklink /J` (no admin rights needed).
pub(crate) fn create_junction(link: &Path, target: &Path) -> Result<(), String> {
    let _ = remove_junction(link);
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J", &link.to_string_lossy(), &target.to_string_lossy()])
        .creation_flags(NO_WINDOW)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("mklink: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("mklink /J {} {} failed: {status}", link.display(), target.display()))
    }
}

/// Removes a junction itself without touching the target directory.
pub(crate) fn remove_junction(p: &Path) -> Result<(), String> {
    if fs::symlink_metadata(p).is_err() {
        return Ok(());
    }
    if fs::remove_dir(p).is_ok() {
        return Ok(());
    }
    let status = Command::new("cmd").args(["/C", "rmdir", &p.to_string_lossy()]).creation_flags(NO_WINDOW).stdout(Stdio::null()).stderr(Stdio::null()).status().map_err(|e| format!("rmdir: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("rmdir {} failed: {status}", p.display()))
    }
}

/// Atomically repoints `<root>\current` to `<root>\versions\<version>` via `<root>\current.new`.
/// The previous version directory stays intact for an instant rollback.
pub(crate) fn swap_junction(root: &Path, version: &str) -> Result<(), String> {
    let versions = root.join("versions");
    let target = versions.join(version);
    if !target.is_dir() {
        return Err(format!("version directory not found: {}", target.display()));
    }
    fs::create_dir_all(&versions).map_err(|e| format!("{}: {e}", versions.display()))?;
    let current = root.join("current");
    let new = root.join("current.new");
    let old = root.join("current.old");
    let _ = remove_junction(&new);
    let _ = remove_junction(&old);
    create_junction(&new, &target)?;
    let had_current = fs::symlink_metadata(&current).is_ok();
    if had_current {
        if let Err(e) = fs::rename(&current, &old) {
            let _ = remove_junction(&new);
            return Err(format!("rename current -> current.old: {e}"));
        }
    }
    if let Err(e) = fs::rename(&new, &current) {
        if had_current {
            let _ = fs::rename(&old, &current);
        }
        let _ = remove_junction(&new);
        return Err(format!("rename current.new -> current: {e}"));
    }
    let _ = remove_junction(&old);
    Ok(())
}

/// Rolls `<root>\current` back to `previous_version`, records the broken version in `failed_versions`, and clears pending_boot.
pub(crate) fn rollback_state(root: &Path, st: &mut State, reason: &str) -> Result<String, String> {
    let active = st.active_version.clone().ok_or("no active version to roll back")?;
    let prev = st.previous_version.clone().ok_or("no previous version to roll back to")?;
    if prev == active {
        return Err("previous version equals active version".into());
    }
    swap_junction(root, &prev)?;
    if !st.failed_versions.iter().any(|v| v == &active) {
        st.failed_versions.push(active.clone());
    }
    st.active_version = Some(prev.clone());
    st.previous_version = None;
    st.pending_boot = None;
    save_state(root, st)?;
    Ok(format!("rolled back {active} -> {prev} ({reason})"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::{io::Write, sync::atomic::{AtomicUsize, Ordering as AtomicOrdering}};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, AtomicOrdering::SeqCst);
        let d = std::env::temp_dir().join(format!("winrust-hybrid-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn cleanup(d: &Path) {
        let _ = remove_junction(&d.join("current"));
        let _ = remove_junction(&d.join("current.new"));
        let _ = remove_junction(&d.join("current.old"));
        let _ = fs::remove_dir_all(d);
    }

    fn hex_bytes(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    const ACTIVE_SEED: [u8; 32] = [7; 32];
    const STANDBY_SEED: [u8; 32] = [9; 32];

    fn keyring() -> String {
        let active = SigningKey::from_bytes(&ACTIVE_SEED);
        let standby = SigningKey::from_bytes(&STANDBY_SEED);
        format!("# active\n{}\n# standby\n{}\n", hex_bytes(active.verifying_key().as_bytes()), hex_bytes(standby.verifying_key().as_bytes()))
    }

    fn manifest_json(version: &str, rollout: u32, tag: &str) -> String {
        format!(
            "{{\"version\":\"{version}\",\"min_updater_version\":\"0.8.0\",\"rollout_percent\":{rollout},\
             \"components\":{{\"WinRust.exe\":{{\"url\":\"https://example.com/{tag}/WinRust.exe\",\
             \"sha256\":\"{}\",\"size\":3}},\"topbar.exe\":{{\"url\":\"https://example.com/{tag}/topbar.exe\",\
             \"sha256\":\"{}\",\"size\":3}}}}}}",
            sha256_bytes(b"abc"),
            sha256_bytes(b"abc")
        )
    }

    #[test]
    fn valid_manifest_signed_by_active_or_standby_key_is_accepted() {
        let body = manifest_json("v0.9.0-test1", 100, "v0.9.0-test1");
        let ring = keyring();
        for seed in [ACTIVE_SEED, STANDBY_SEED] {
            let key = SigningKey::from_bytes(&seed);
            let sig = hex_bytes(&key.sign(body.as_bytes()).to_bytes());
            let m = verify_channel_manifest(body.as_bytes(), &sig, &ring).unwrap();
            assert_eq!(m.version, "v0.9.0-test1");
            assert_eq!(m.rollout_percent, 100);
            assert_eq!(m.components.len(), 2);
        }
    }

    #[test]
    fn tampered_manifest_and_wrong_key_are_refused() {
        let body = manifest_json("v0.9.0-test1", 100, "v0.9.0-test1");
        let ring = keyring();
        let key = SigningKey::from_bytes(&ACTIVE_SEED);
        let sig = hex_bytes(&key.sign(body.as_bytes()).to_bytes());
        let tampered = body.replace("100", "999");
        assert!(verify_channel_manifest(tampered.as_bytes(), &sig, &ring).is_err());
        let wrong = SigningKey::from_bytes(&[11; 32]);
        let wrong_sig = hex_bytes(&wrong.sign(body.as_bytes()).to_bytes());
        assert!(verify_channel_manifest(body.as_bytes(), &wrong_sig, &ring).is_err());
        assert!(verify_channel_manifest(body.as_bytes(), &sig, &keyring().replace(&hex_bytes(key.verifying_key().as_bytes()), "")).is_err());
    }

    #[test]
    fn rollout_gating_is_deterministic_and_zero_is_a_kill_switch() {
        let id = "11111111-2222-3333-4444-555555555555";
        assert!(!in_rollout(id, "v0.9.0-test1", 0));
        assert!(in_rollout(id, "v0.9.0-test1", 100));
        let a = in_rollout(id, "v0.9.0-test1", 50);
        assert_eq!(a, in_rollout(id, "v0.9.0-test1", 50));
        let digest = Sha256::digest(format!("{id}{}", "v0.9.0-test1").as_bytes());
        assert_eq!(a, (digest[0] as u32) % 100 < 50);
        let total_50 = (0..2000).filter(|i| in_rollout(&format!("machine-{i}"), "v0.9.0-test1", 50)).count();
        assert!(total_50 > 800 && total_50 < 1200, "rollout 50% distributed ~50/50: {total_50}");
    }

    #[test]
    fn state_migrates_legacy_version_txt_and_skips_failed_versions() {
        let d = temp_dir("state");
        fs::write(d.join("version.txt"), " v0.8.8\r\n").unwrap();
        let mut st = load_state(&d).unwrap();
        assert_eq!(st.active_version.as_deref(), Some("v0.8.8"));
        assert!(st.machine_id.len() >= 32);
        assert!(d.join("state.json").is_file());
        st.failed_versions.push("v0.9.0-test2".into());
        save_state(&d, &st).unwrap();
        let st = load_state(&d).unwrap();
        assert!(is_failed(&st, "v0.9.0-test2"));
        assert!(!is_failed(&st, "v0.9.0-test1"));
        assert_eq!(st.machine_id, load_state(&d).unwrap().machine_id);
        cleanup(&d);
    }

    #[test]
    fn version_compare_orders_prerelease_tags() {
        assert_eq!(cmp_version("v0.9.0-test1", "v0.9.0-test2"), Some(Ordering::Less));
        assert_eq!(cmp_version("v0.9.0", "v0.9.0-test1"), Some(Ordering::Greater));
        assert_eq!(cmp_version("v0.9.0", "0.9.0"), Some(Ordering::Equal));
        assert_eq!(cmp_version("v0.10.0", "v0.9.9"), Some(Ordering::Greater));
        assert_eq!(cmp_version("v1.x", "v1.0"), None);
    }

    #[test]
    fn junction_is_created_and_swapped_atomically() {
        let d = temp_dir("junction");
        let versions = d.join("versions");
        for (v, body) in [("v0.9.0-test1", "one"), ("v0.9.0-test2", "two")] {
            let dir = versions.join(v);
            fs::create_dir_all(&dir).unwrap();
            let mut f = fs::File::create(dir.join("WinRust.exe")).unwrap();
            f.write_all(body.as_bytes()).unwrap();
        }
        swap_junction(&d, "v0.9.0-test1").unwrap();
        assert_eq!(fs::read_to_string(d.join("current").join("WinRust.exe")).unwrap(), "one");
        swap_junction(&d, "v0.9.0-test2").unwrap();
        assert_eq!(fs::read_to_string(d.join("current").join("WinRust.exe")).unwrap(), "two");
        assert!(versions.join("v0.9.0-test1").join("WinRust.exe").is_file(), "previous version stays intact");
        swap_junction(&d, "v0.9.0-test1").unwrap();
        assert_eq!(fs::read_to_string(d.join("current").join("WinRust.exe")).unwrap(), "one");
        assert!(!d.join("current.new").exists() && !d.join("current.old").exists());
        cleanup(&d);
    }

    #[test]
    fn component_diff_uses_local_sha256() {
        let d = temp_dir("diff");
        let cur = d.join("current");
        fs::create_dir_all(&cur).unwrap();
        fs::write(cur.join("WinRust.exe"), b"abc").unwrap();
        fs::write(cur.join("topbar.exe"), b"old").unwrap();
        let mut comps = BTreeMap::new();
        comps.insert("WinRust.exe".to_string(), Component { url: "https://example.com/a".into(), sha256: sha256_bytes(b"abc"), size: 3 });
        comps.insert("topbar.exe".to_string(), Component { url: "https://example.com/b".into(), sha256: sha256_bytes(b"new"), size: 3 });
        let m = ChannelManifest { version: "v0.9.0-test1".into(), min_updater_version: None, rollout_percent: 100, components: comps };
        let (needed, unchanged) = diff_components(&d, &m);
        assert_eq!(unchanged, vec!["WinRust.exe".to_string()]);
        assert_eq!(needed, vec!["topbar.exe".to_string()]);
        assert_eq!(sha256_file(&cur.join("WinRust.exe")).unwrap(), sha256_bytes(b"abc"));
        cleanup(&d);
    }

    #[test]
    fn rollback_swaps_to_previous_and_marks_active_failed() {
        let d = temp_dir("rollback");
        for v in ["v0.9.0-test1", "v0.9.0-test2"] {
            let dir = d.join("versions").join(v);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("WinRust.exe"), v).unwrap();
        }
        swap_junction(&d, "v0.9.0-test2").unwrap();
        let mut st = State { machine_id: "m".into(), active_version: Some("v0.9.0-test2".into()), previous_version: Some("v0.9.0-test1".into()), ..Default::default() };
        st.pending_boot = Some(PendingBoot { version: "v0.9.0-test2".into(), crashes: 3, window_start: Some(1) });
        save_state(&d, &st).unwrap();
        let msg = rollback_state(&d, &mut st, "test").unwrap();
        assert!(msg.contains("v0.9.0-test1"), "{msg}");
        assert_eq!(st.active_version.as_deref(), Some("v0.9.0-test1"));
        assert!(st.failed_versions.contains(&"v0.9.0-test2".to_string()));
        assert!(st.pending_boot.is_none());
        assert_eq!(fs::read_to_string(d.join("current").join("WinRust.exe")).unwrap(), "v0.9.0-test1");
        cleanup(&d);
    }
}
