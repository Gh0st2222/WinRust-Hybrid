//! The signed update manifest. A release carries `manifest.txt` and `manifest.sig` (hex ed25519 signature of the exact bytes
//! of manifest.txt, made with the owner's private key by `winrust-sign`). The installer holds only the public key, so a
//! swapped release asset fails the signature and nothing is installed. Also a test target (no crate:: imports here).
//!
//!   winrust-manifest 1
//!   version v0.5.4
//!   <sha256 hex> <file name>      one line per released exe
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

pub(crate) struct Manifest {
    pub version: String,
    pub files: Vec<(String, String)>, // (sha256 hex lower-case, file name)
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// `v0.5.4` -> [0, 5, 4]; compared lexicographically.
pub(crate) fn ver(s: &str) -> Option<Vec<u64>> {
    s.strip_prefix('v')?.split('.').map(|p| p.parse().ok()).collect()
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum VersionAction {
    Rollback,
    UpToDate,
    Proceed,
}

/// Decides whether `new_v` is a rollback, already completely installed, or should be applied.
/// `recorded` is `version.txt` (written only after every file in a release succeeded);
/// `running_own` is the installed `WinRust.exe`'s own version when running from Program Files.
///
/// Rollbacks are checked against the highest known version so a fresh install or newer `WinRust.exe`
/// never downgrades (#429). Up-to-date skips trust `recorded` when present so a partial update that
/// replaced `WinRust.exe` before another file failed still retries the remaining files (#648).
pub(crate) fn version_action(new_v: &[u64], recorded: Option<&[u64]>, running_own: Option<&[u64]>) -> VersionAction {
    if recorded.max(running_own).is_some_and(|floor| new_v < floor) {
        return VersionAction::Rollback;
    }
    if recorded.or(running_own).is_some_and(|done| new_v == done) {
        return VersionAction::UpToDate;
    }
    VersionAction::Proceed
}

/// `version.txt` names an older release than the installer that has just put itself in place.
pub(crate) fn marker_outdated(recorded: &str, own: &str) -> bool {
    ver(recorded.trim()).zip(ver(own)).is_some_and(|(recorded, own)| own > recorded)
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Public keys from `update-key.pub` (one hex Ed25519 key per line; `#` comments and blank lines ignored). Up to two
/// keys are trusted: the active one and a standby one for key rotation.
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

/// Checks the Ed25519 signature over the exact bytes against any trusted key (active or standby).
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

/// Signature first, then the contents: nothing from an unsigned file is looked at.
pub(crate) fn verify(text: &[u8], sig_hex: &str, keyring: &str) -> Result<Manifest, String> {
    verify_signature(text, sig_hex, keyring)?;
    parse(std::str::from_utf8(text).map_err(|_| "manifest is not UTF-8")?)
}

/// A name ends up in a path and a URL: plain file names only.
fn safe_name(n: &str) -> bool {
    n.to_ascii_lowercase().ends_with(".exe") && !n.contains("..") && !n.starts_with(' ') && n.chars().all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c))
}

fn parse(text: &str) -> Result<Manifest, String> {
    let mut lines = text.lines().map(str::trim_end).filter(|l| !l.is_empty());
    if lines.next() != Some("winrust-manifest 1") {
        return Err("not a WinRust manifest".into());
    }
    let version = lines.next().and_then(|l| l.strip_prefix("version ")).filter(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c))).ok_or("manifest has no version")?;
    let mut files = vec![];
    for l in lines {
        let (sha, name) = l.split_once(' ').ok_or_else(|| format!("bad manifest line: {l}"))?;
        if sha.len() != 64 || unhex(sha).is_none() || !safe_name(name) {
            return Err(format!("bad manifest line: {l}"));
        }
        files.push((sha.to_ascii_lowercase(), name.to_string()));
    }
    Ok(Manifest { version: version.to_string(), files })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signed(text: &str) -> (Vec<u8>, String, String) {
        let k = SigningKey::from_bytes(&[7; 32]);
        (text.as_bytes().to_vec(), hex(&k.sign(text.as_bytes()).to_bytes()), hex(k.verifying_key().as_bytes()))
    }

    const GOOD: &str = "winrust-manifest 1\nversion v0.5.4\n\
        e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 topbar.exe\n\
        e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 Task manager.exe\n";

    #[test]
    fn signed_manifest_is_read() {
        let (t, s, k) = signed(GOOD);
        let m = verify(&t, &s, &k).unwrap();
        assert_eq!(m.version, "v0.5.4");
        assert_eq!(m.files.len(), 2);
        assert_eq!(m.files[1].1, "Task manager.exe");
        assert_eq!(sha256_hex(b""), m.files[0].0);
    }

    #[test]
    fn changed_byte_or_other_key_is_refused() {
        let (mut t, s, k) = signed(GOOD);
        t[30] ^= 1;
        assert!(verify(&t, &s, &k).is_err());
        let (t, s, _) = signed(GOOD);
        let other = hex(SigningKey::from_bytes(&[8; 32]).verifying_key().as_bytes());
        assert!(verify(&t, &s, &other).is_err());
    }

    #[test]
    fn standby_key_signature_is_accepted_for_rotation() {
        let active = SigningKey::from_bytes(&[7; 32]);
        let standby = SigningKey::from_bytes(&[9; 32]);
        let ring = format!("# active\n{}\n# standby\n{}\n", hex(active.verifying_key().as_bytes()), hex(standby.verifying_key().as_bytes()));
        let sig = hex(&standby.sign(GOOD.as_bytes()).to_bytes());
        let m = verify(GOOD.as_bytes(), &sig, &ring).unwrap();
        assert_eq!(m.version, "v0.5.4");
        let other = hex(&SigningKey::from_bytes(&[11; 32]).sign(GOOD.as_bytes()).to_bytes());
        assert!(verify(GOOD.as_bytes(), &other, &ring).is_err());
    }

    #[test]
    fn unsafe_names_are_refused_even_when_signed() {
        for bad in [r"..\x.exe", "a/b.exe", "evil.dll", r"C:\x.exe"] {
            let (t, s, k) = signed(&format!("winrust-manifest 1\nversion v1\n{} {bad}\n", "0".repeat(64)));
            assert!(verify(&t, &s, &k).is_err(), "{bad}");
        }
    }

    #[test]
    fn versions_compare_by_number() {
        assert!(ver("v0.10.0") > ver("v0.9.9"));
        assert!(ver("v0.5.4") == ver("v0.5.4"));
        assert_eq!(ver("0.5.4"), None);
        assert_eq!(ver("v1.x"), None);
    }

    #[test]
    fn a_hand_run_newer_installer_outdates_the_marker() {
        assert!(marker_outdated("v0.8.4\n", "v0.8.5"));
        assert!(!marker_outdated("v0.8.5", "v0.8.5"));
        assert!(!marker_outdated("v0.8.6", "v0.8.5"));
        assert!(!marker_outdated("", "v0.8.5"));
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(unhex(&hex(&[0, 255, 16])), Some(vec![0, 255, 16]));
        assert_eq!(unhex("abc"), None);
        assert_eq!(unhex("zz"), None);
    }

    #[test]
    fn partial_update_retries_when_exe_is_newer_than_version_file() {
        let v3 = ver("v0.8.3").unwrap();
        let v4 = ver("v0.8.4").unwrap();
        let v5 = ver("v0.8.5").unwrap();
        // WinRust.exe updated to v0.8.4, another plugin failed so version.txt stayed at v0.8.3 (#648)
        assert_eq!(version_action(&v4, Some(&v3), Some(&v4)), VersionAction::Proceed);
        // Rollback below the already-updated WinRust.exe is still refused (#429)
        assert_eq!(version_action(&v3, Some(&v3), Some(&v4)), VersionAction::Rollback);
        // A still-newer release also proceeds
        assert_eq!(version_action(&v5, Some(&v3), Some(&v4)), VersionAction::Proceed);
    }

    #[test]
    fn fresh_and_complete_installs_keep_existing_version_guards() {
        let v3 = ver("v0.8.3").unwrap();
        let v4 = ver("v0.8.4").unwrap();
        let v5 = ver("v0.8.5").unwrap();
        // Fresh install before version.txt exists (#429)
        assert_eq!(version_action(&v3, None, Some(&v4)), VersionAction::Rollback);
        assert_eq!(version_action(&v4, None, Some(&v4)), VersionAction::UpToDate);
        assert_eq!(version_action(&v5, None, Some(&v4)), VersionAction::Proceed);
        // Complete install with matching version.txt
        assert_eq!(version_action(&v3, Some(&v4), Some(&v4)), VersionAction::Rollback);
        assert_eq!(version_action(&v4, Some(&v4), Some(&v4)), VersionAction::UpToDate);
        assert_eq!(version_action(&v5, Some(&v4), Some(&v4)), VersionAction::Proceed);
        // Running from outside Program Files (running_own is None)
        assert_eq!(version_action(&v4, Some(&v4), None), VersionAction::UpToDate);
        assert_eq!(version_action(&v4, None, None), VersionAction::Proceed);
    }
}
