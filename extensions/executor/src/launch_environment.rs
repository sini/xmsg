use crate::control::ErrorCode;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchEnvironment {
    #[serde(default)]
    pub search_path: Vec<PathBuf>,
    #[serde(default)]
    pub account_home: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass_env: Vec<String>,
}
impl LaunchEnvironment {
    pub fn validate(&self) -> Result<(), ErrorCode> {
        self.validate_config()
            .map_err(|_| ErrorCode::InvalidConfiguration)
    }
    pub(crate) fn validate_config(&self) -> Result<(), &'static str> {
        self.validate_paths().map_err(|_| {
            "launch_environment.search_path: expected at most 32 absolute existing directories"
        })?;
        let mut seen = BTreeSet::new();
        if self.pass_env.len() > 32
            || self
                .pass_env
                .iter()
                .any(|name| !valid_pass_env(name) || !seen.insert(name))
        {
            return Err(
                "launch_environment.pass_env: expected at most 32 unique permitted variable names",
            );
        }
        if let Some(home) = &self.account_home {
            let account = passwd_home().map_err(|_| {
                "launch_environment.account_home: no passwd home for the executor UID"
            })?;
            validate_home(home, &account).map_err(|_| {
                "launch_environment.account_home: expected the executor UID's canonical passwd home"
            })?;
        }
        Ok(())
    }
    fn validate_paths(&self) -> Result<(), ErrorCode> {
        if self.search_path.len() > 32 {
            return Err(ErrorCode::InvalidConfiguration);
        }
        for dir in &self.search_path {
            if !dir.is_absolute() || !dir.is_dir() {
                return Err(ErrorCode::InvalidConfiguration);
            }
        }
        std::env::join_paths(&self.search_path).map_err(|_| ErrorCode::InvalidConfiguration)?;
        Ok(())
    }
    pub(crate) fn apply(&self, command: &mut Command) -> Result<Vec<String>, ErrorCode> {
        let entries = self.snapshot()?;
        let names = entries
            .iter()
            .filter_map(|(name, _)| {
                name.to_str()
                    .filter(|name| !matches!(*name, "PATH" | "HOME"))
                    .map(str::to_owned)
            })
            .collect();
        command.env_clear().envs(entries);
        Ok(names)
    }
    pub(crate) fn snapshot(
        &self,
    ) -> Result<Vec<(std::ffi::OsString, std::ffi::OsString)>, ErrorCode> {
        self.validate()?;
        let mut entries = vec![(
            std::ffi::OsString::from("PATH"),
            std::env::join_paths(&self.search_path).map_err(|_| ErrorCode::InvalidConfiguration)?,
        )];
        if let Some(home) = &self.account_home {
            entries.push((
                std::ffi::OsString::from("HOME"),
                home.canonicalize()
                    .map_err(|_| ErrorCode::InvalidConfiguration)?
                    .into_os_string(),
            ));
        }
        entries.extend(
            self.pass_env
                .iter()
                .filter_map(|name| std::env::var_os(name).map(|value| (name.into(), value))),
        );
        Ok(entries)
    }
}

fn valid_pass_env(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !["LD_", "DYLD_", "NIX_LD", "XMSG_EXECUTOR_"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
        && !matches!(
            name,
            "PATH"
                | "HOME"
                | "CODEX_PATH"
                | "CLAUDE_CODE_EXECUTABLE"
                | "BASH_ENV"
                | "ENV"
                | "GCONV_PATH"
                | "LIBPATH"
                | "SHLIB_PATH"
                | "PYTHONHOME"
                | "PYTHONPATH"
                | "NODE_OPTIONS"
                | "NODE_PATH"
                | "RUBYOPT"
                | "RUBYLIB"
                | "PERL5OPT"
                | "PERL5LIB"
                | "JAVA_TOOL_OPTIONS"
                | "JDK_JAVA_OPTIONS"
                | "_JAVA_OPTIONS"
        )
}

fn validate_home(configured: &Path, actual: &Path) -> Result<(), ErrorCode> {
    if !configured.is_absolute() || !actual.is_absolute() {
        return Err(ErrorCode::InvalidConfiguration);
    }
    let configured = configured
        .canonicalize()
        .map_err(|_| ErrorCode::InvalidConfiguration)?;
    let actual = actual
        .canonicalize()
        .map_err(|_| ErrorCode::InvalidConfiguration)?;
    let metadata = std::fs::metadata(&configured).map_err(|_| ErrorCode::InvalidConfiguration)?;
    if configured != actual || !metadata.is_dir() || metadata.uid() != xmsg::client::current_uid() {
        return Err(ErrorCode::InvalidConfiguration);
    }
    Ok(())
}

fn passwd_home() -> Result<PathBuf, ErrorCode> {
    let uid = xmsg::client::current_uid();
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result = std::ptr::null_mut();
    let mut buffer = vec![0u8; 65536];
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut entry,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() || entry.pw_dir.is_null() || entry.pw_uid != uid {
        return Err(ErrorCode::InvalidConfiguration);
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) }.to_bytes();
    if bytes.is_empty() {
        return Err(ErrorCode::InvalidConfiguration);
    }
    let home = PathBuf::from(std::ffi::OsStr::from_bytes(bytes));
    if !home.is_absolute() {
        return Err(ErrorCode::InvalidConfiguration);
    }
    Ok(home)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owned_alternate_home_is_refused_and_canonical_alias_is_allowed() {
        let real = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let alias = real.path().join("home-alias");
        std::os::unix::fs::symlink(real.path(), &alias).unwrap();
        assert_eq!(validate_home(&alias, real.path()), Ok(()));
        assert_eq!(
            validate_home(other.path(), real.path()),
            Err(ErrorCode::InvalidConfiguration),
            "alternate account home was accepted"
        );
    }
    #[test]
    fn pass_env_rejects_loader_overrides_invalid_names_and_unbounded_lists() {
        for name in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "NIX_LD",
            "PATH",
            "HOME",
            "CODEX_PATH",
            "CLAUDE_CODE_EXECUTABLE",
            "XMSG_EXECUTOR_BOOTSTRAP",
            "BASH_ENV",
            "NODE_OPTIONS",
            "A=B",
            "A B",
            "9VAR",
            "lowercase",
            "",
        ] {
            assert_eq!(
                LaunchEnvironment {
                    pass_env: vec![name.into()],
                    ..Default::default()
                }
                .validate(),
                Err(ErrorCode::InvalidConfiguration),
                "{name:?}"
            );
        }
        for names in [
            vec!["XDG_RUNTIME_DIR".into(); 2],
            (0..33).map(|i| format!("VAR_{i}")).collect(),
            vec!["X".repeat(65)],
        ] {
            assert!(LaunchEnvironment {
                pass_env: names,
                ..Default::default()
            }
            .validate()
            .is_err());
        }
        assert!(LaunchEnvironment {
            pass_env: (0..32).map(|i| format!("VAR_{i}")).collect(),
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(serde_json::to_value(LaunchEnvironment::default())
            .unwrap()
            .get("pass_env")
            .is_none());
    }

    #[test]
    fn environment_is_fixed_and_has_no_arbitrary_provider_or_model_passthrough() {
        let root = tempfile::tempdir().unwrap();
        let mut command = Command::new("/fixture/not-run");
        command
            .env("CODEX_HOME", "untrusted")
            .env("OPENAI_API_KEY", "not-a-secret");
        let environment = LaunchEnvironment {
            search_path: vec![root.path().into()],
            account_home: None,
            pass_env: Vec::new(),
        };
        environment.apply(&mut command).unwrap();
        let keys: Vec<_> = command
            .get_envs()
            .filter_map(|(k, v)| v.map(|_| k.to_os_string()))
            .collect();
        assert_eq!(
            keys,
            vec![std::ffi::OsString::from("PATH")],
            "launch environment retained an unapproved inherited key"
        );
        assert!(serde_json::from_value::<LaunchEnvironment>(
            serde_json::json!({"environment":{"HOME":"other"}})
        )
        .is_err());
        assert!(LaunchEnvironment {
            search_path: vec!["relative".into()],
            ..Default::default()
        }
        .validate()
        .is_err());
    }
}
