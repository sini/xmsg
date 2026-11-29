use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::Path;

use super::standalone::Target;
use super::{extension_assets, Error, Request};

fn with_pins(payload: Vec<u8>, pins: &BTreeMap<&'static str, String>) -> Result<Vec<u8>, Error> {
    if pins.is_empty() {
        return Ok(payload);
    }
    let mut bytes = b"// programs.xmsg.server.sockets.dir\n".to_vec();
    for (name, path) in pins {
        if !matches!(
            *name,
            "XMSG_AGENT_SOCK" | "XMSG_HTTP_SOCK" | "XMSG_REGISTER_SOCK"
        ) {
            return Err(Error::Unsupported);
        }
        let quoted = serde_json::to_string(path).map_err(|_| Error::Unsupported)?;
        bytes.extend_from_slice(format!("process.env.{name} ??= {quoted};\n").as_bytes());
    }
    bytes.extend(payload);
    Ok(bytes)
}

fn reject_alternate_plugin(plugins: &Path) -> Result<(), Error> {
    match plugins.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err(Error::Unsafe),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(Error::Io),
    }
    match plugins.join("xmsg.ts").symlink_metadata() {
        Ok(_) => Err(Error::Conflict),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Error::Io),
    }
}

pub(super) fn targets(
    name: &str,
    request: &Request,
    home: &Path,
    pins: &BTreeMap<&'static str, String>,
) -> Result<Vec<Target>, Error> {
    let (source, plugin, alternate) = match name {
        "pi" => ("pi/index.ts", "extensions/xmsg-pi.ts", None),
        "opencode" => (
            "opencode/xmsg.ts",
            "plugin/xmsg.ts",
            Some(home.join("plugins")),
        ),
        _ => return Err(Error::Unsupported),
    };
    let executable = request.executable.clone();
    let uid = request.uid;
    let pins = pins.clone();
    let cached = std::cell::OnceCell::<Vec<u8>>::new();
    Ok(vec![
        Target {
            path: home.join(plugin),
            render: Box::new(move |before| {
                if before.is_some() {
                    return Err(Error::Conflict);
                }
                if let Some(plugins) = &alternate {
                    reject_alternate_plugin(plugins)?;
                }
                if let Some(bytes) = cached.get() {
                    return Ok(bytes.clone());
                }
                let payload = extension_assets::payload(&executable, Path::new(source), uid)?;
                let bytes = with_pins(payload, &pins)?;
                Ok(cached.get_or_init(|| bytes).clone())
            }),
        },
        Target {
            path: home.join("skills/xmsg/SKILL.md"),
            render: Box::new(|before| {
                if before.is_some() {
                    return Err(Error::Conflict);
                }
                Ok(super::claude::SKILL.to_vec())
            }),
        },
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_bytes_and_pinned_environment_defaults_match_home_manager() {
        let payload = b"opaque byte fixture\r\n".to_vec();
        assert_eq!(
            with_pins(payload.clone(), &BTreeMap::new()).unwrap(),
            payload
        );
        let pins = BTreeMap::from([
            ("XMSG_REGISTER_SOCK", "/socket dir/register.sock".into()),
            ("XMSG_AGENT_SOCK", "/socket dir/agent\".sock".into()),
            ("XMSG_HTTP_SOCK", "/socket 'dir/http.sock".into()),
        ]);
        assert_eq!(
            with_pins(payload, &pins).unwrap(),
            concat!(
                "// programs.xmsg.server.sockets.dir\n",
                "process.env.XMSG_AGENT_SOCK ??= \"/socket dir/agent\\\".sock\";\n",
                "process.env.XMSG_HTTP_SOCK ??= \"/socket 'dir/http.sock\";\n",
                "process.env.XMSG_REGISTER_SOCK ??= \"/socket dir/register.sock\";\n",
                "opaque byte fixture\r\n",
            )
            .as_bytes()
        );
    }

    #[test]
    fn opencode_refuses_alternate_plugin_and_alias_without_removing_either() {
        let home = tempfile::tempdir().unwrap();
        let plugins = home.path().join("plugins");
        assert_eq!(reject_alternate_plugin(&plugins), Ok(()));
        std::fs::create_dir(&plugins).unwrap();
        let sibling = plugins.join("other.ts");
        std::fs::write(&sibling, b"unrelated").unwrap();
        assert_eq!(reject_alternate_plugin(&plugins), Ok(()));
        let alternate = plugins.join("xmsg.ts");
        std::os::unix::fs::symlink("absent.ts", &alternate).unwrap();
        assert_eq!(reject_alternate_plugin(&plugins), Err(Error::Conflict));
        assert_eq!(
            std::fs::read_link(alternate).unwrap(),
            Path::new("absent.ts")
        );
        assert_eq!(std::fs::read(sibling).unwrap(), b"unrelated");
        let alias = home.path().join("alias");
        std::os::unix::fs::symlink(&plugins, &alias).unwrap();
        assert_eq!(reject_alternate_plugin(&alias), Err(Error::Unsafe));
    }
}
