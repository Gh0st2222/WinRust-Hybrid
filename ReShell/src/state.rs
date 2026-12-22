//! Hybrid auto-update watch state for the watchdog: pending_boot crash counting and automatic rollback to the previous
//! version via an NTFS junction swap. Root is derived from this exe's path (`<root>\current\reshell.exe` or
//! `<root>\versions\<v>\reshell.exe`).
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const NO_WINDOW: u32 = 0x0800_0000;

const BROKEN_WINDOW_SECS: u64 = 30;
const CRASH_LIMIT: u32 = 3;
const STABLE_SECS: u64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct Pending {
    version: String,
    #[serde(default)]
    crashes: u32,
    #[serde(default)]
    window_start: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct State {
    #[serde(default)]
    active_version: Option<String>,
    #[serde(default)]
    previous_version: Option<String>,
    #[serde(default)]
    failed_versions: Vec<String>,
    #[serde(default)]
    pending_boot: Option<Pending>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Finds `<root>` from `<root>\current\reshell.exe` or `<root>\versions\<v>\reshell.exe`.
pub(crate) fn find_root(exe: &Path) -> Option<PathBuf> {
    for anc in exe.ancestors().skip(1).take(4) {
        if anc.join("state.json").is_file() && anc.join("versions").is_dir() {
            return Some(anc.to_path_buf());
        }
    }
    None
}

fn load(root: &Path) -> Result<State, String> {
    let p = root.join("state.json");
    let data = fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_slice(&data).map_err(|e| format!("{}: {e}", p.display()))
}

fn save(root: &Path, st: &State) -> Result<(), String> {
    let p = root.join("state.json");
    let tmp = root.join("state.json.tmp");
    let data = serde_json::to_vec_pretty(st).map_err(|e| e.to_string())?;
    fs::write(&tmp, data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, &p).map_err(|e| format!("{}: {e}", p.display()))
}

fn remove_junction(p: &Path) -> Result<(), String> {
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

fn create_junction(link: &Path, target: &Path) -> Result<(), String> {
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

fn swap_junction(root: &Path, version: &str) -> Result<(), String> {
    let target = root.join("versions").join(version);
    if !target.is_dir() {
        return Err(format!("version directory not found: {}", target.display()));
    }
    let current = root.join("current");
    let new = root.join("current.new");
    let old = root.join("current.old");
    let _ = remove_junction(&new);
    let _ = remove_junction(&old);
    create_junction(&new, &target)?;
    let had = fs::symlink_metadata(&current).is_ok();
    if had {
        if let Err(e) = fs::rename(&current, &old) {
            let _ = remove_junction(&new);
            return Err(format!("rename current -> current.old: {e}"));
        }
    }
    if let Err(e) = fs::rename(&new, &current) {
        if had {
            let _ = fs::rename(&old, &current);
        }
        let _ = remove_junction(&new);
        return Err(format!("rename current.new -> current: {e}"));
    }
    let _ = remove_junction(&old);
    Ok(())
}

/// Rolls the `current` junction back to the previous version and marks the broken version as failed.
fn rollback(root: &Path, st: &mut State, reason: &str) -> Result<String, String> {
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
    save(root, st)?;
    Ok(format!("update rollback: {active} -> {prev} ({reason})"))
}

/// Called when the watchdog launches/restarts topbar: ensure a pending_boot marker exists after an update.
pub(crate) fn on_topbar_launch(root: &Path) -> Option<String> {
    let mut st = load(root).ok()?;
    if st.pending_boot.is_some() {
        return None;
    }
    let active = st.active_version.clone()?;
    let _prev = st.previous_version.clone()?;
    if !root.join("versions").join(&active).join("topbar.exe").is_file() {
        return None;
    }
    st.pending_boot = Some(Pending { version: active.clone(), crashes: 0, window_start: None });
    Some(match save(root, &st) {
        Ok(()) => format!("update watch: pending boot {active}"),
        Err(e) => format!("state save: {e}"),
    })
}

/// One watchdog tick (every 5 s). Clears pending_boot after 30 s of a stable bar; after 3 crashes within 30 s, rolls back.
pub(crate) fn tick(root: &Path, bar_up: bool, up_for: Option<Duration>, crashed: bool) -> Option<String> {
    tick_at(root, bar_up, up_for, crashed, now_unix())
}

fn tick_at(root: &Path, bar_up: bool, up_for: Option<Duration>, crashed: bool, now: u64) -> Option<String> {
    let mut st = load(root).ok()?;
    let p = st.pending_boot.clone()?;
    if bar_up {
        if up_for.is_some_and(|d| d >= Duration::from_secs(STABLE_SECS)) {
            st.pending_boot = None;
            return Some(match save(root, &st) {
                Ok(()) => format!("update healthy: {}", p.version),
                Err(e) => format!("state save: {e}"),
            });
        }
        return None;
    }
    if !crashed {
        return None;
    }
    let within = p.window_start.is_some_and(|s| now.saturating_sub(s) <= BROKEN_WINDOW_SECS);
    let mut next = p.clone();
    if within {
        next.crashes = next.crashes.saturating_add(1);
    } else {
        next.crashes = 1;
        next.window_start = Some(now);
    }
    if next.crashes >= CRASH_LIMIT {
        return Some(match rollback(root, &mut st, &format!("{} crashed {} times in {} s", p.version, next.crashes, BROKEN_WINDOW_SECS)) {
            Ok(m) => m,
            Err(e) => format!("update rollback failed: {e}"),
        });
    }
    st.pending_boot = Some(next.clone());
    Some(match save(root, &st) {
        Ok(()) => format!("update watch: {} crash {}/{}", next.version, next.crashes, CRASH_LIMIT),
        Err(e) => format!("state save: {e}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("reshell-state-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn cleanup(d: &Path) {
        for n in ["current", "current.new", "current.old"] {
            let _ = remove_junction(&d.join(n));
        }
        let _ = fs::remove_dir_all(d);
    }

    fn make_update(root: &Path) {
        for v in ["v0.9.0-test1", "v0.9.0-test2"] {
            let dir = root.join("versions").join(v);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("topbar.exe"), v).unwrap();
        }
        swap_junction(root, "v0.9.0-test2").unwrap();
        let st = State {
            active_version: Some("v0.9.0-test2".into()),
            previous_version: Some("v0.9.0-test1".into()),
            pending_boot: Some(Pending { version: "v0.9.0-test2".into(), crashes: 0, window_start: None }),
            ..Default::default()
        };
        save(root, &st).unwrap();
    }

    #[test]
    fn finds_root_from_current_and_version_paths() {
        let d = temp_dir("root");
        fs::create_dir_all(d.join("versions")).unwrap();
        fs::write(d.join("state.json"), "{}").unwrap();
        assert_eq!(find_root(&d.join("current").join("reshell.exe")).as_deref(), Some(d.as_path()));
        assert_eq!(find_root(&d.join("versions").join("v1").join("reshell.exe")).as_deref(), Some(d.as_path()));
        assert_eq!(find_root(&std::env::temp_dir().join("elsewhere").join("reshell.exe")), None);
        cleanup(&d);
    }

    #[test]
    fn three_crashes_within_30s_roll_back_to_previous() {
        let d = temp_dir("crash");
        make_update(&d);
        assert!(tick_at(&d, false, None, true, 100).unwrap().contains("crash 1/3"));
        assert!(tick_at(&d, false, None, true, 110).unwrap().contains("crash 2/3"));
        let msg = tick_at(&d, false, None, true, 120).unwrap();
        assert!(msg.contains("rolled back") || msg.contains("update rollback"), "{msg}");
        let st = load(&d).unwrap();
        assert_eq!(st.active_version.as_deref(), Some("v0.9.0-test1"));
        assert!(st.failed_versions.contains(&"v0.9.0-test2".to_string()));
        assert!(st.pending_boot.is_none());
        assert_eq!(fs::read_to_string(d.join("current").join("topbar.exe")).unwrap(), "v0.9.0-test1");
        cleanup(&d);
    }

    #[test]
    fn crashes_outside_the_window_do_not_reach_the_limit() {
        let d = temp_dir("window");
        make_update(&d);
        tick_at(&d, false, None, true, 100);
        tick_at(&d, false, None, true, 110);
        let msg = tick_at(&d, false, None, true, 200).unwrap();
        assert!(msg.contains("crash 1/3"), "{msg}");
        assert_eq!(load(&d).unwrap().active_version.as_deref(), Some("v0.9.0-test2"));
        cleanup(&d);
    }

    #[test]
    fn a_bar_alive_for_30s_clears_pending_boot() {
        let d = temp_dir("healthy");
        make_update(&d);
        assert!(tick_at(&d, true, Some(Duration::from_secs(25)), false, 100).is_none());
        let msg = tick_at(&d, true, Some(Duration::from_secs(30)), false, 130).unwrap();
        assert!(msg.contains("update healthy"), "{msg}");
        assert!(load(&d).unwrap().pending_boot.is_none());
        cleanup(&d);
    }

    #[test]
    fn launch_marks_pending_boot_again_after_update() {
        let d = temp_dir("launch");
        make_update(&d);
        let mut st = load(&d).unwrap();
        st.pending_boot = None;
        save(&d, &st).unwrap();
        let msg = on_topbar_launch(&d).unwrap();
        assert!(msg.contains("pending boot v0.9.0-test2"), "{msg}");
        assert!(on_topbar_launch(&d).is_none());
        cleanup(&d);
    }
}
