//! Per-launch folder trust for owner-approved terminal worktrees.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::capability::TrustProfile;
use crate::control::ErrorCode;
use crate::protocol::Harness;
use crate::supervisor::SupervisorError;

const CLAUDE_PROFILE: &str = "claude-profile";
const MAX_GLOBAL_CONFIG: u64 = 8 * 1024 * 1024;

pub(super) struct ClaudeProfile(PathBuf);

impl Drop for ClaudeProfile {
    fn drop(&mut self) {
        // The profile owns links, never the referenced account files.
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn prepare(
    harness: &Harness,
    trust: TrustProfile,
    workspace: &Path,
    runtime: &Path,
    claude_settings_file: Option<&Path>,
    arguments: &mut Vec<String>,
    environment: &mut Vec<(OsString, OsString)>,
) -> Result<Option<ClaudeProfile>, SupervisorError> {
    match harness {
        Harness::Codex => {
            let key = serde_json::to_string(workspace)
                .map_err(|_| ErrorCode::InvalidConfiguration)?
                .replace('\u{7f}', "\\u007f");
            // A whole table keeps dots and quotes in the path out of the CLI's dotted key parser.
            // The update check's banner, or its update prompt, would stand above the composer.
            arguments.splice(
                0..0,
                [
                    "-c".into(),
                    format!(r#"projects={{ {key} = {{ trust_level = "trusted" }} }}"#),
                    "-c".into(),
                    "check_for_update_on_startup=false".into(),
                ],
            );
            Ok(None)
        }
        Harness::Claude => prepare_claude(
            trust,
            workspace,
            runtime,
            claude_settings_file,
            arguments,
            environment,
        ),
        Harness::Agy | Harness::Demo => Ok(None),
    }
}

fn env_path<'a>(environment: &'a [(OsString, OsString)], name: &str) -> Option<&'a Path> {
    environment
        .iter()
        .find_map(|(key, value)| (key == name && !value.is_empty()).then(|| Path::new(value)))
}

fn prepare_claude(
    trust: TrustProfile,
    workspace: &Path,
    runtime: &Path,
    claude_settings_file: Option<&Path>,
    arguments: &mut Vec<String>,
    environment: &mut Vec<(OsString, OsString)>,
) -> Result<Option<ClaudeProfile>, SupervisorError> {
    let configured = env_path(environment, "CLAUDE_CONFIG_DIR");
    let (source, global) = if let Some(source) = configured {
        if !source.is_absolute() {
            return Err(ErrorCode::InvalidConfiguration.into());
        }
        (source.to_owned(), source.join(".claude.json"))
    } else if let Some(home) = env_path(environment, "HOME") {
        (home.join(".claude"), home.join(".claude.json"))
    } else {
        return Ok(None);
    };

    let directory = runtime.join(CLAUDE_PROFILE);
    DirBuilder::new().mode(0o700).create(&directory)?;
    let profile = ClaudeProfile(directory);
    // Transcripts must outlive the profile, so their directory is always the owner's.
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(source.join("projects"))?;
    for name in [
        ".credentials.json",
        "settings.json",
        "plugins",
        "hooks",
        "skills",
        "commands",
        "agents",
        "CLAUDE.md",
        "sessions",
        "projects",
        "history.jsonl",
        "file-history",
        "todos",
        "plans",
    ] {
        let original = source.join(name);
        if original.try_exists()? {
            symlink(original, profile.0.join(name))?;
        }
    }

    if !arguments.iter().any(|arg| arg == "--strict-mcp-config") && has_global_mcp(&global)? {
        let file = global.to_str().ok_or(ErrorCode::InvalidConfiguration)?;
        arguments.splice(0..0, ["--mcp-config".into(), file.into()]);
    }

    // An owner-selected bypass launch has already passed the executor's unsafe-launch gate.
    // When `claude_settings_file` is active, it already carries `skipDangerousModePermissionPrompt`
    // when needed so `--settings` is passed at most once. Otherwise keep an explicit owner
    // settings file authoritative if the template supplied one.
    if let Some(settings_path) = claude_settings_file {
        if arguments
            .iter()
            .any(|arg| arg == "--settings" || arg.starts_with("--settings="))
        {
            return Err(ErrorCode::InvalidConfiguration.into());
        }
        let path_str = settings_path
            .to_str()
            .ok_or(ErrorCode::InvalidConfiguration)?;
        arguments.splice(0..0, ["--settings".into(), path_str.into()]);
    } else if trust == TrustProfile::Unsafe
        && bypass_permissions(arguments)
        && !arguments
            .iter()
            .any(|arg| arg == "--settings" || arg.starts_with("--settings="))
    {
        arguments.splice(
            0..0,
            [
                "--settings".into(),
                r#"{"skipDangerousModePermissionPrompt":true}"#.into(),
            ],
        );
    }

    let key = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or(ErrorCode::InvalidConfiguration)
    };
    let mut projects = serde_json::Map::new();
    projects.insert(
        key(workspace)?,
        serde_json::json!({ "hasTrustDialogAccepted": true }),
    );
    // What "Yes, allow external imports" records, where Claude Code reads it: under the main
    // checkout of a linked worktree. An ancestor's rules may link to files outside the worktree.
    let checkout = crate::workspace::main_checkout(workspace).unwrap_or_else(|| workspace.into());
    let entry = projects
        .entry(key(&checkout)?)
        .or_insert_with(|| serde_json::json!({}));
    entry["hasClaudeMdExternalIncludesApproved"] = true.into();
    entry["hasClaudeMdExternalIncludesWarningShown"] = true.into();
    let config = serde_json::json!({
        "hasCompletedOnboarding": true,
        "theme": "dark",
        "projects": projects,
    });
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(profile.0.join(".claude.json"))?;
    file.write_all(&serde_json::to_vec(&config).map_err(|_| ErrorCode::InvalidConfiguration)?)?;
    environment.retain(|(name, _)| name != "CLAUDE_CONFIG_DIR");
    environment.push((
        "CLAUDE_CONFIG_DIR".into(),
        profile.0.clone().into_os_string(),
    ));
    Ok(Some(profile))
}

pub(crate) fn bypass_permissions(arguments: &[String]) -> bool {
    arguments.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--permission-mode=bypassPermissions" | "--dangerously-skip-permissions"
        )
    }) || arguments
        .windows(2)
        .any(|pair| pair[0] == "--permission-mode" && pair[1] == "bypassPermissions")
}

fn has_global_mcp(filename: &Path) -> Result<bool, SupervisorError> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(filename)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if !file.metadata()?.is_file() {
        return Err(ErrorCode::InvalidConfiguration.into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_GLOBAL_CONFIG + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_GLOBAL_CONFIG {
        return Err(ErrorCode::InvalidConfiguration.into());
    }
    let config: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| ErrorCode::InvalidConfiguration)?;
    Ok(config["mcpServers"]
        .as_object()
        .is_some_and(|mcp| !mcp.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    fn home_env(home: &Path) -> Vec<(OsString, OsString)> {
        vec![("HOME".into(), home.as_os_str().into())]
    }

    fn fake_codex(workspace: &Path, args: &[String]) -> String {
        let output = Command::new("sh")
            .current_dir(workspace)
            .env(
                "EXPECTED",
                r#"projects={ "/fixture/repo.with.dot/quote\"here" = { trust_level = "trusted" } }"#,
            )
            .args([
                "-c",
                r#"if [ "$1" != "-c" ] || [ "$2" != "$EXPECTED" ]; then
                    printf '%s' 'Folder access'
                elif [ "$3" != "-c" ] || [ "$4" != "check_for_update_on_startup=false" ]; then
                    printf '%s' 'Update available!'
                else
                    printf '%s' 'trusted composer'
                fi"#,
                "fake-codex",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    }

    #[test]
    fn codex_launch_trust_uses_one_exact_worktree_table() {
        let fixture = tempfile::tempdir().unwrap();
        let workspace = Path::new("/fixture/repo.with.dot/quote\"here");
        let original = vec![
            "--no-daemon".into(),
            "--sandbox".into(),
            "workspace-write".into(),
        ];
        assert_eq!(fake_codex(fixture.path(), &original), "Folder access");
        let mut args = original.clone();
        let mut env = home_env(fixture.path());
        assert!(prepare(
            &Harness::Codex,
            TrustProfile::Safe,
            workspace,
            fixture.path(),
            None,
            &mut args,
            &mut env
        )
        .unwrap()
        .is_none());
        assert_eq!(fake_codex(fixture.path(), &args), "trusted composer");
        assert_eq!(&args[4..], original);
        assert_eq!(env, home_env(fixture.path()));
        let mut sibling = Vec::new();
        prepare(
            &Harness::Codex,
            TrustProfile::Safe,
            Path::new("/fixture/sibling"),
            fixture.path(),
            None,
            &mut sibling,
            &mut env,
        )
        .unwrap();
        assert_eq!(fake_codex(fixture.path(), &sibling), "Folder access");
    }

    fn fake_claude(workspace: &Path, env: &[(OsString, OsString)]) -> String {
        let output = Command::new("sh")
            .env_remove("CLAUDE_CONFIG_DIR")
            .envs(env.iter().map(|(k, v)| (k, v)))
            .env("WORKTREE", workspace)
            .args([
                "-c",
                r#"config="$CLAUDE_CONFIG_DIR/.claude.json"
                if [ -z "$CLAUDE_CONFIG_DIR" ] || ! grep -Fq "\"$WORKTREE\":" "$config"; then
                    printf '%s' 'Quick safety check'
                elif ! grep -Fq "\"$WORKTREE\":{\"hasClaudeMdExternalIncludesApproved\":true" "$config"; then
                    printf '%s' 'Allow external CLAUDE.md file imports?'
                else
                    printf '%s' 'trusted composer'
                fi"#,
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    }

    #[test]
    fn claude_profile_references_login_and_settings_and_cleans_up() {
        let fixture = tempfile::tempdir().unwrap();
        let home = fixture.path().join("home");
        let original = home.join(".claude");
        fs::create_dir_all(original.join("plugins")).unwrap();
        fs::create_dir(original.join("sessions")).unwrap();
        fs::write(original.join("settings.json"), "{}").unwrap();
        fs::write(original.join(".credentials.json"), "SYNTHETIC-LOGIN").unwrap();
        fs::write(original.join("history.jsonl"), "").unwrap();
        fs::create_dir(original.join("file-history")).unwrap();
        let global = home.join(".claude.json");
        fs::write(
            &global,
            r#"{"mcpServers":{"fixture":{"command":"synthetic"}},"account":"SYNTHETIC-CANARY"}"#,
        )
        .unwrap();
        let original_global = fs::read(&global).unwrap();
        let mut args = vec!["--permission-mode".into(), "manual".into()];
        let mut env = home_env(&home);
        let target = Path::new("/fixture/approved-worktree");
        assert_eq!(fake_claude(target, &env), "Quick safety check");

        let profile = prepare(
            &Harness::Claude,
            TrustProfile::Safe,
            target,
            fixture.path(),
            None,
            &mut args,
            &mut env,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            fs::metadata(&profile.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            args,
            [
                "--mcp-config",
                global.to_str().unwrap(),
                "--permission-mode",
                "manual"
            ]
        );
        for name in [
            "settings.json",
            "plugins",
            ".credentials.json",
            "sessions",
            "projects",
            "history.jsonl",
            "file-history",
        ] {
            assert_eq!(
                fs::read_link(profile.0.join(name)).unwrap(),
                original.join(name)
            );
        }
        // An absent projects directory is created for the owner, never left to the profile.
        let projects = original.join("projects");
        assert_eq!(
            fs::metadata(&projects).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let transcript = profile
            .0
            .join("projects/-fixture-approved-worktree/session.jsonl");
        fs::create_dir(transcript.parent().unwrap()).unwrap();
        fs::write(&transcript, "SYNTHETIC-TRANSCRIPT").unwrap();
        let synthetic = profile.0.join(".claude.json");
        assert_eq!(
            fs::metadata(&synthetic).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fake_claude(target, &env), "trusted composer");
        assert_eq!(
            fake_claude(Path::new("/fixture/sibling"), &env),
            "Quick safety check"
        );
        let config: serde_json::Value =
            serde_json::from_slice(&fs::read(synthetic).unwrap()).unwrap();
        assert_eq!(
            config["projects"],
            serde_json::json!({"/fixture/approved-worktree":{
                "hasTrustDialogAccepted":true,
                "hasClaudeMdExternalIncludesApproved":true,
                "hasClaudeMdExternalIncludesWarningShown":true,
            }})
        );
        assert!(config.get("mcpServers").is_none() && config.get("account").is_none());
        let path = profile.0.clone();
        drop(profile);
        assert!(!path.exists());
        assert_eq!(fs::read(global).unwrap(), original_global);
        assert_eq!(
            fs::read_to_string(original.join(".credentials.json")).unwrap(),
            "SYNTHETIC-LOGIN"
        );
        assert_eq!(
            fs::read_to_string(projects.join("-fixture-approved-worktree/session.jsonl")).unwrap(),
            "SYNTHETIC-TRANSCRIPT"
        );
    }

    #[test]
    fn claude_external_imports_are_approved_on_a_linked_worktrees_main_checkout() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let (repository, worktree) = (root.join("repo"), root.join("worktrees/w-1"));
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(["-c", "user.name=f", "-c", "user.email=f@example.invalid"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "{args:?}");
        };
        let repo = repository.to_str().unwrap();
        git(&["init", "-q", repo]);
        git(&["-C", repo, "commit", "-q", "--allow-empty", "-m", "f"]);
        git(&[
            "-C",
            repo,
            "worktree",
            "add",
            "-q",
            "--detach",
            worktree.to_str().unwrap(),
        ]);
        let mut env = home_env(&root.join("home"));
        let profile = prepare(
            &Harness::Claude,
            TrustProfile::Safe,
            &worktree,
            &root,
            None,
            &mut Vec::new(),
            &mut env,
        )
        .unwrap()
        .unwrap();
        let config: serde_json::Value =
            serde_json::from_slice(&fs::read(profile.0.join(".claude.json")).unwrap()).unwrap();
        // Claude Code takes folder trust from the worktree and the imports answer from its
        // main checkout; neither is recorded for any other project.
        let mut expected = serde_json::Map::new();
        expected.insert(
            worktree.to_str().unwrap().into(),
            serde_json::json!({"hasTrustDialogAccepted": true}),
        );
        expected.insert(
            repo.into(),
            serde_json::json!({
                "hasClaudeMdExternalIncludesApproved": true,
                "hasClaudeMdExternalIncludesWarningShown": true,
            }),
        );
        assert_eq!(config["projects"], serde_json::Value::Object(expected));
    }

    #[test]
    fn claude_bypass_confirmation_is_scoped_to_approved_full_access() {
        let fixture = tempfile::tempdir().unwrap();
        for (trust, mode, explicit_settings, expected) in [
            (TrustProfile::Safe, "manual", false, false),
            (TrustProfile::Safe, "bypassPermissions", false, false),
            (TrustProfile::Unsafe, "manual", false, false),
            (TrustProfile::Unsafe, "bypassPermissions", true, false),
            (TrustProfile::Unsafe, "bypassPermissions", false, true),
        ] {
            let mut args = vec!["--permission-mode".into(), mode.into()];
            if explicit_settings {
                args.extend(["--settings".into(), "owner-settings.json".into()]);
            }
            let mut env = home_env(fixture.path());
            let _guard = prepare(
                &Harness::Claude,
                trust,
                Path::new("/fixture/worktree"),
                fixture.path(),
                None,
                &mut args,
                &mut env,
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                args.iter()
                    .any(|arg| arg.contains("skipDangerousModePermissionPrompt")),
                expected
            );
            assert!(args
                .windows(2)
                .any(|pair| pair[0] == "--permission-mode" && pair[1] == mode));
        }
    }

    #[test]
    fn claude_beads_settings_passes_single_settings_flag_and_refuses_explicit_settings() {
        let fixture = tempfile::tempdir().unwrap();
        let settings_file = fixture.path().join("claude-beads-settings.json");
        let mut args = vec!["--permission-mode".into(), "manual".into()];
        let mut env = home_env(fixture.path());
        let _guard = prepare(
            &Harness::Claude,
            TrustProfile::Safe,
            Path::new("/fixture/worktree"),
            fixture.path(),
            Some(&settings_file),
            &mut args,
            &mut env,
        )
        .unwrap()
        .unwrap();
        let settings_flags: Vec<_> = args
            .iter()
            .filter(|a| *a == "--settings" || a.starts_with("--settings="))
            .collect();
        assert_eq!(
            settings_flags.len(),
            1,
            "must pass --settings once: {args:?}"
        );
        assert_eq!(args[0], "--settings");
        assert_eq!(args[1], settings_file.to_str().unwrap());

        // F2: use a separate tempdir so claude-profile does not already exist,
        // and assert the explicit --settings refusal specifically.
        let conflict_dir = tempfile::tempdir().unwrap();
        let mut conflict = vec!["--settings".into(), "other.json".into()];
        let mut conflict_env = home_env(conflict_dir.path());
        let err = prepare(
            &Harness::Claude,
            TrustProfile::Safe,
            Path::new("/fixture/worktree"),
            conflict_dir.path(),
            Some(&settings_file),
            &mut conflict,
            &mut conflict_env,
        )
        .err()
        .expect("explicit --settings must be refused");
        assert!(
            matches!(
                err,
                SupervisorError::Journal(ErrorCode::InvalidConfiguration)
            ),
            "expected InvalidConfiguration, got {err:?}"
        );
    }
}
