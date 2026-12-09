//! Private per-launch Claude settings file for worktree-owned `BEADS_DIR` (Target D).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::control::ErrorCode;
use crate::supervisor::SupervisorError;

pub(crate) const CLAUDE_BEADS_SETTINGS_FILE: &str = "claude-beads-settings.json";

/// Rejects any symlink or path alias on `path` and requires it to be absolute.
fn verify_no_symlinks_or_alias(path: &Path) -> Result<(), SupervisorError> {
    if !path.is_absolute() {
        return Err(ErrorCode::InvalidConfiguration.into());
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur)?;
        if meta.file_type().is_symlink() {
            return Err(ErrorCode::InvalidConfiguration.into());
        }
    }
    if fs::canonicalize(path)? != path {
        return Err(ErrorCode::InvalidConfiguration.into());
    }
    Ok(())
}

/// Renders the exact single-key `env.BEADS_DIR` JSON (optionally combined with
/// `skipDangerousModePermissionPrompt` when an unsafe terminal launch also sets it,
/// so `--settings` is passed at most once).
pub(crate) fn render_settings_bytes(
    worktree: &Path,
    skip_dangerous_prompt: bool,
) -> Result<Vec<u8>, SupervisorError> {
    let beads_dir = worktree.join(".beads");
    let beads_str = beads_dir.to_str().ok_or(ErrorCode::InvalidConfiguration)?;
    let mut obj = serde_json::Map::new();
    let mut env = serde_json::Map::new();
    env.insert(
        "BEADS_DIR".into(),
        serde_json::Value::String(beads_str.into()),
    );
    obj.insert("env".into(), serde_json::Value::Object(env));
    if skip_dangerous_prompt {
        obj.insert(
            "skipDangerousModePermissionPrompt".into(),
            serde_json::Value::Bool(true),
        );
    }
    let mut bytes = serde_json::to_vec(&serde_json::Value::Object(obj))
        .map_err(|_| SupervisorError::Protocol)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Prepares (or verifies on replay) `<exec_dir>/claude-beads-settings.json` AFTER worktree
/// preparation and BEFORE the harness starts. Fails closed on any symlink/path alias,
/// unexpected pre-existing file on fresh launch, or write/verification failure.
pub(crate) fn prepare_for_launch(
    exec_dir: &Path,
    worktree: &Path,
    is_replay: bool,
    skip_dangerous_prompt: bool,
) -> Result<PathBuf, SupervisorError> {
    verify_no_symlinks_or_alias(exec_dir)?;
    verify_no_symlinks_or_alias(worktree)?;
    let beads_dir = worktree.join(".beads");
    match fs::symlink_metadata(&beads_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ErrorCode::InvalidConfiguration.into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    let expected = render_settings_bytes(worktree, skip_dangerous_prompt)?;
    let target = exec_dir.join(CLAUDE_BEADS_SETTINGS_FILE);

    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if !is_replay || meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ErrorCode::InvalidConfiguration.into());
            }
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&target)?;
            let fmeta = file.metadata()?;
            if !fmeta.is_file()
                || fmeta.uid() != xmsg::client::current_uid()
                || fmeta.mode() & 0o7777 != 0o600
            {
                return Err(ErrorCode::InvalidConfiguration.into());
            }
            let mut actual = Vec::new();
            file.read_to_end(&mut actual)?;
            if actual != expected {
                return Err(ErrorCode::InvalidConfiguration.into());
            }
            Ok(target)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut file: File = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&target)?;
            file.write_all(&expected)?;
            file.sync_all()?;
            Ok(target)
        }
        Err(e) => Err(e.into()),
    }
}

/// Verifies `<exec_dir>/claude-beads-settings.json` already exists as a private regular
/// non-symlink file owned by the current UID before passing it to Claude / `claude-agent-acp`.
pub(crate) fn verify_existing(exec_dir: &Path) -> Result<PathBuf, SupervisorError> {
    verify_no_symlinks_or_alias(exec_dir)?;
    let target = exec_dir.join(CLAUDE_BEADS_SETTINGS_FILE);
    let meta = fs::symlink_metadata(&target)?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.uid() != xmsg::client::current_uid()
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(ErrorCode::InvalidConfiguration.into());
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    use crate::capability::TrustProfile;
    use crate::control::{ClaudeSettingsEnv, OwnerConfig, OwnerProfile};
    use crate::protocol::Harness;

    fn sample_profile(harness: Harness, beads_dir_in_worktree: bool) -> OwnerProfile {
        OwnerProfile {
            id: "p1".into(),
            revision: "1".into(),
            project: "proj".into(),
            harness,
            environment: "env-a".into(),
            mode: TrustProfile::Safe,
            enabled: true,
            owner_selected: false,
            typed_choices: false,
            claude_settings_env: ClaudeSettingsEnv {
                beads_dir_in_worktree,
            },
        }
    }

    #[test]
    fn default_off_omits_field_and_non_claude_is_refused() {
        let off = sample_profile(Harness::Claude, false);
        let json = serde_json::to_value(&off).unwrap();
        assert!(json.get("claude_settings_env").is_none());

        for non_claude in [Harness::Codex, Harness::Agy, Harness::Demo] {
            let cfg = OwnerConfig {
                revision: 1,
                local_host: "host".into(),
                stall_leads: Default::default(),
                stall_notice_limits: Default::default(),
                grants: vec![],
                profiles: vec![sample_profile(non_claude, true)],
                defaults: vec![],
                approval: None,
            };
            assert!(cfg.validate_config(false).is_err());
        }
    }

    #[test]
    fn prepare_for_launch_renders_exact_json_and_fails_closed_on_all_arms() {
        let root = tempfile::tempdir().unwrap();
        let canon_root = fs::canonicalize(root.path()).unwrap();
        let exec_dir = canon_root.join("exec");
        let worktree = canon_root.join("wt");
        fs::create_dir(&exec_dir).unwrap();
        fs::create_dir(&worktree).unwrap();
        fs::set_permissions(&exec_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // Fresh launch writes private 0600 file with exact single env.BEADS_DIR key.
        let path = prepare_for_launch(&exec_dir, &worktree, false, false).unwrap();
        assert_eq!(path, exec_dir.join(CLAUDE_BEADS_SETTINGS_FILE));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let parsed: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "env": { "BEADS_DIR": worktree.join(".beads").to_str().unwrap() }
            })
        );
        // Nothing written inside worktree.
        assert!(!worktree.join(".claude").exists());

        // Replay is idempotent when bytes match.
        let replay_path = prepare_for_launch(&exec_dir, &worktree, true, false).unwrap();
        assert_eq!(replay_path, path);

        // Fresh launch fails closed if target file already exists.
        assert!(prepare_for_launch(&exec_dir, &worktree, false, false).is_err());

        // Replay fails closed if target bytes are tampered or permissions widened.
        fs::write(&path, b"{}\n").unwrap();
        assert!(prepare_for_launch(&exec_dir, &worktree, true, false).is_err());
        fs::remove_file(&path).unwrap();

        // Combined single-file case includes skipDangerousModePermissionPrompt.
        let combined = prepare_for_launch(&exec_dir, &worktree, false, true).unwrap();
        let combined_json: serde_json::Value =
            serde_json::from_slice(&fs::read(&combined).unwrap()).unwrap();
        assert_eq!(
            combined_json,
            serde_json::json!({
                "env": { "BEADS_DIR": worktree.join(".beads").to_str().unwrap() },
                "skipDangerousModePermissionPrompt": true
            })
        );
        fs::remove_file(&combined).unwrap();

        // Symlink on target fails closed.
        symlink("/tmp/other", &path).unwrap();
        assert!(prepare_for_launch(&exec_dir, &worktree, false, false).is_err());
        assert!(prepare_for_launch(&exec_dir, &worktree, true, false).is_err());
        fs::remove_file(&path).unwrap();

        // Symlink on worktree/.beads fails closed.
        symlink("/tmp/other-beads", worktree.join(".beads")).unwrap();
        assert!(prepare_for_launch(&exec_dir, &worktree, false, false).is_err());
        fs::remove_file(worktree.join(".beads")).unwrap();

        // Symlink on exec_dir fails closed.
        let link_exec = canon_root.join("exec-link");
        symlink(&exec_dir, &link_exec).unwrap();
        assert!(prepare_for_launch(&link_exec, &worktree, false, false).is_err());

        // Write failure (read-only exec_dir) fails closed.
        fs::set_permissions(&exec_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let res = prepare_for_launch(&exec_dir, &worktree, false, false);
        fs::set_permissions(&exec_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(res.is_err());
    }
}
