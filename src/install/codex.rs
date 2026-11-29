use std::path::Path;

use serde_json::{json, Value};

use super::json_edit::{Document, Kind};
use super::standalone::Target;
use super::{Error, Request};

const EVENTS: [(&str, u64); 7] = [
    ("SessionStart", 5),
    ("UserPromptSubmit", 5),
    ("PreModelRequest", 5),
    ("SubagentStart", 5),
    ("SubagentStop", 5),
    ("Stop", 5),
    ("SessionEnd", 1),
];

fn absolute_path(path: &Path) -> Result<&str, Error> {
    let text = path.to_str().ok_or(Error::Unsupported)?;
    if !path.is_absolute() || text.contains('\0') {
        return Err(Error::Unsafe);
    }
    Ok(text)
}

fn shell_arg(path: &str) -> String {
    if path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b",._+:@%/-".contains(&byte))
    {
        path.to_owned()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

fn mcp_config(bytes: Option<&[u8]>, wanted: &toml::Table) -> Result<Vec<u8>, Error> {
    let source = std::str::from_utf8(bytes.unwrap_or_default()).map_err(|_| Error::Unsupported)?;
    let mut expected = source
        .parse::<toml::Table>()
        .map_err(|_| Error::Unsupported)?;
    let servers = expected
        .entry("mcp_servers")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .ok_or(Error::Unsupported)?;
    if servers.contains_key("xmsg") {
        return Err(Error::Conflict);
    }
    servers.insert("xmsg".into(), toml::Value::Table(wanted.clone()));
    let mut rendered = source.to_owned();
    if !source.is_empty() {
        if !source.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push('\n');
    }
    rendered.push_str("[mcp_servers.xmsg]\n");
    rendered.push_str(&toml::to_string(wanted).map_err(|_| Error::Unsupported)?);
    // A parent declared as an inline table cannot be extended by appending a table.
    if rendered
        .parse::<toml::Table>()
        .map_err(|_| Error::Unsupported)?
        != expected
    {
        return Err(Error::Unsupported);
    }
    Ok(rendered.into_bytes())
}

fn lifecycle_registration(command: &str) -> bool {
    let words = command
        .split(|ch: char| ch.is_ascii_whitespace() || matches!(ch, '\'' | '"'))
        .filter(|part| !part.is_empty());
    let mut after_register = false;
    for word in words {
        if after_register && word == "codex" {
            return true;
        }
        after_register = word == "register";
    }
    false
}

fn hooks_config(bytes: Option<&[u8]>, groups: &[(&str, Value)]) -> Result<Vec<u8>, Error> {
    let mut out = bytes.unwrap_or(b"{}\n").to_vec();
    for (event, group) in groups {
        let document = Document::parse(&out).map_err(|_| Error::InvalidJson)?;
        if !matches!(document.root.kind, Kind::Object(_)) {
            return Err(Error::Unsupported);
        }
        let parent = document.at(&["hooks"]).map_err(|_| Error::Unsupported)?;
        let edit = match parent {
            None => document
                .set_member(&document.root, "hooks", &json!({(*event): [group]}))
                .map_err(|_| Error::Unsupported)?
                .ok_or(Error::Conflict)?,
            Some(parent) => match document
                .at(&["hooks", event])
                .map_err(|_| Error::Unsupported)?
            {
                None => document
                    .set_member(parent, event, &json!([group]))
                    .map_err(|_| Error::Unsupported)?
                    .ok_or(Error::Conflict)?,
                Some(array) => {
                    let Kind::Array(existing) = &array.kind else {
                        return Err(Error::Unsupported);
                    };
                    for old in existing {
                        let old = document.value(old).map_err(|_| Error::InvalidJson)?;
                        let handlers = old["hooks"].as_array().ok_or(Error::Unsupported)?;
                        for handler in handlers {
                            let handler = handler.as_object().ok_or(Error::Unsupported)?;
                            if let Some(command) = handler.get("command") {
                                let command = command.as_str().ok_or(Error::Unsupported)?;
                                if lifecycle_registration(command) {
                                    return Err(Error::Conflict);
                                }
                            }
                        }
                    }
                    document
                        .append_element(array, group)
                        .map_err(|_| Error::Unsupported)?
                }
            },
        };
        out = document.render(&[edit]).map_err(|_| Error::InvalidJson)?;
    }
    Ok(out)
}

pub(super) fn targets(request: &Request, home: &Path) -> Result<Vec<Target>, Error> {
    let executable = absolute_path(&request.executable)?;
    let agent = request
        .agent_socket
        .as_deref()
        .map(absolute_path)
        .transpose()?;
    let http = request
        .http_socket
        .as_deref()
        .map(absolute_path)
        .transpose()?;
    let mut args = vec!["mcp"];
    if let Some(agent) = agent {
        args.extend(["--agent-sock", agent]);
    }
    if let Some(http) = http {
        args.extend(["--http-sock", http]);
    }
    let mcp = toml::Table::from_iter([
        ("command".into(), toml::Value::from(executable)),
        ("args".into(), toml::Value::from(args)),
        (
            "env_vars".into(),
            toml::Value::from(vec!["XDG_RUNTIME_DIR"]),
        ),
        (
            "default_tools_approval_mode".into(),
            toml::Value::from("approve"),
        ),
    ]);
    let executable = shell_arg(executable);
    let sockets = agent.map_or_else(String::new, |path| format!(" --sock {}", shell_arg(path)));
    let groups = EVENTS.map(|(event, timeout)| {
        let command = format!("{executable} register codex --hook --event {event}{sockets}");
        (
            event,
            json!({"hooks":[{"type":"command", "command":command, "timeout":timeout}]}),
        )
    });
    Ok(vec![
        Target {
            path: home.join("config.toml"),
            render: Box::new(move |prior| mcp_config(prior, &mcp)),
        },
        Target {
            path: home.join("hooks.json"),
            render: Box::new(move |prior| hooks_config(prior, &groups)),
        },
        Target {
            path: home.join("skills/xmsg/SKILL.md"),
            render: Box::new(|prior| match prior {
                Some(_) => Err(Error::Conflict),
                None => Ok(super::claude::SKILL.to_vec()),
            }),
        },
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_append_preserves_comments_trust_and_line_endings() {
        let prior = b"# user comment\r\n[hooks.state.my-hook]\r\ntrusted_hash = 'keep' # inline";
        let wanted = toml::Table::from_iter([
            (
                "command".into(),
                toml::Value::from("/path with ' and \\ /xmsg"),
            ),
            ("args".into(), toml::Value::from(vec!["mcp"])),
        ]);
        let out = mcp_config(Some(prior), &wanted).unwrap();
        assert!(out.starts_with(prior));
        let data = std::str::from_utf8(&out)
            .unwrap()
            .parse::<toml::Table>()
            .unwrap();
        assert_eq!(data["mcp_servers"]["xmsg"].as_table(), Some(&wanted));
        assert_eq!(
            data["hooks"]["state"]["my-hook"]["trusted_hash"].as_str(),
            Some("keep")
        );
        assert_eq!(
            mcp_config(
                Some(b"mcp_servers = { other = { command = 'tool' } }"),
                &wanted
            ),
            Err(Error::Unsupported)
        );
        assert_eq!(mcp_config(Some(&out), &wanted), Err(Error::Conflict));
    }

    #[test]
    fn hook_groups_are_appended_and_a_register_hook_is_a_collision() {
        let group = json!({"hooks":[{"type":"command","command":"/bin/xmsg register codex --hook --event Stop","timeout":5}]});
        let baseline = b"{ \r\n \"hooks\": { \"Stop\": [ { \"hooks\": [ { \"command\":\"/bin/other\" } ] } ] }, \"ext\" : true }\n";
        let first =
            b"{ \r\n \"hooks\": { \"Stop\": [ { \"hooks\": [ { \"command\":\"/bin/other\" } ] }";
        let suffix = &baseline[first.len()..];
        let with = hooks_config(Some(baseline), &[("Stop", group.clone())]).unwrap();
        assert!(with.starts_with(first));
        assert!(with.ends_with(suffix));
        let decoded: Value = serde_json::from_slice(&with).unwrap();
        assert_eq!(
            decoded["hooks"]["Stop"][0]["hooks"][0]["command"],
            "/bin/other"
        );
        assert_eq!(decoded["hooks"]["Stop"][1], group);
        assert_eq!(
            hooks_config(Some(&with), &[("Stop", group)]),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn shell_argument_quoting_matches_safe_and_quoted_home_manager_paths() {
        assert_eq!(
            shell_arg("/home/fixture/bin/xmsg"),
            "/home/fixture/bin/xmsg"
        );
        assert_eq!(shell_arg("/home/a b/c'd"), "'/home/a b/c'\\''d'");
        assert!(lifecycle_registration(
            "'/home/a b/bin/xmsg' 'register' \"codex\" --hook --event Stop"
        ));
    }
}
