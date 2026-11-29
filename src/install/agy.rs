use std::fs;
use std::io;
use std::path::Path;

use serde_json::{json, Value};

use super::{json_edit::Document, standalone::Target, Error, Request};

const SKILL: &[u8] = include_bytes!("../../assets/claude/xmsg/SKILL.md");

pub(super) fn targets(request: &Request, register: Option<&Path>) -> Result<Vec<Target>, Error> {
    let root = request.account_home.join(".gemini");
    let client = root.join("antigravity-cli");
    match fs::symlink_metadata(client.join("mcp_config.json")) {
        Ok(_) => return Err(Error::Unsupported),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::Io),
    }

    let executable = path_text(&request.executable)?;
    let mut args = vec!["mcp"];
    for (flag, socket) in [
        ("--agent-sock", request.agent_socket.as_deref()),
        ("--http-sock", request.http_socket.as_deref()),
    ] {
        if let Some(socket) = socket {
            args.extend([flag, path_text(socket)?]);
        }
    }
    let mcp = json!({"command": executable, "args": args});

    let mut suffix = String::new();
    for (flag, socket) in [
        ("--sock", register),
        ("--agent-sock", request.agent_socket.as_deref()),
    ] {
        if let Some(socket) = socket {
            suffix.push(' ');
            suffix.push_str(flag);
            suffix.push(' ');
            suffix.push_str(&quote(path_text(socket)?));
        }
    }
    let exe = quote(executable);
    let command = |event| format!("{exe} register agy --hook --event {event}{suffix}");
    let hooks = json!({
        "PreInvocation": [{"type": "command", "command": command("pre-invocation")}],
        "PreToolUse": [{
            "matcher": "call_mcp_tool|mcp_xmsg_.*",
            "hooks": [{"type": "command", "command": command("pre-tool-use"), "timeout": 5}]
        }],
        "Stop": [{"type": "command", "command": command("stop"), "timeout": 5}]
    });

    Ok(vec![
        Target {
            path: root.join("config/mcp_config.json"),
            render: Box::new(move |baseline| {
                add_member(baseline, Some("mcpServers"), "xmsg", &mcp)
            }),
        },
        Target {
            path: root.join("config/hooks.json"),
            render: Box::new(move |baseline| add_member(baseline, None, "xmsg-register", &hooks)),
        },
        Target {
            path: client.join("skills/xmsg/SKILL.md"),
            render: Box::new(|baseline| {
                if baseline.is_some() {
                    Err(Error::Conflict)
                } else {
                    Ok(SKILL.to_vec())
                }
            }),
        },
    ])
}

fn path_text(path: &Path) -> Result<&str, Error> {
    let text = path.to_str().ok_or(Error::Unsupported)?;
    if !path.is_absolute() || text.contains('\0') {
        return Err(Error::Unsafe);
    }
    Ok(text)
}

fn quote(text: &str) -> String {
    if text
        .bytes()
        .all(|ch| ch.is_ascii_alphanumeric() || b",._+:@%/-".contains(&ch))
    {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

fn add_member(
    baseline: Option<&[u8]>,
    container: Option<&str>,
    key: &str,
    value: &Value,
) -> Result<Vec<u8>, Error> {
    let document = Document::parse(baseline.unwrap_or(b"{}\n")).map_err(|_| Error::InvalidJson)?;
    let parent = match container {
        Some(name) => match document.at(&[name]).map_err(|_| Error::InvalidJson)? {
            Some(parent) => parent,
            None => {
                let mut members = serde_json::Map::new();
                members.insert(key.into(), value.clone());
                let edit = document
                    .set_member(&document.root, name, &Value::Object(members))
                    .map_err(|_| Error::InvalidJson)?
                    .ok_or(Error::Conflict)?;
                return document.render(&[edit]).map_err(|_| Error::InvalidJson);
            }
        },
        None => &document.root,
    };
    let mut locator: Vec<&str> = container.into_iter().collect();
    locator.push(key);
    if document
        .at(&locator)
        .map_err(|_| Error::InvalidJson)?
        .is_some()
    {
        return Err(Error::Conflict);
    }
    let edit = document
        .set_member(parent, key, value)
        .map_err(|_| Error::InvalidJson)?
        .ok_or(Error::Conflict)?;
    document.render(&[edit]).map_err(|_| Error::InvalidJson)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_only_the_selected_object_and_refuses_existing_owned_names() {
        let before =
            b"{ \"mcpServers\" : { \"other\" : { \"command\" : \"keep\" } }, \"extra\" : 2 }\n";
        let expected = b"{ \"mcpServers\" : { \"other\" : { \"command\" : \"keep\" },\"xmsg\":{\"command\":\"/bin/xmsg\"} }, \"extra\" : 2 }\n";
        let entry = json!({"command": "/bin/xmsg"});
        let after = add_member(Some(before), Some("mcpServers"), "xmsg", &entry).unwrap();
        assert_eq!(after, expected);
        assert_eq!(
            add_member(Some(&after), Some("mcpServers"), "xmsg", &entry),
            Err(Error::Conflict)
        );
        assert_eq!(
            add_member(
                Some(br#"{"xmsg-register": {}}"#),
                None,
                "xmsg-register",
                &json!({})
            ),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn strict_json_and_shell_paths() {
        let entry = json!({});
        for invalid in [
            br#"{"mcpServers":null}"#.as_slice(),
            br#"{"mcpServers":{},"mcpServers":{}}"#.as_slice(),
            br#"{/* JSONC */}"#.as_slice(),
        ] {
            assert_eq!(
                add_member(Some(invalid), Some("mcpServers"), "xmsg", &entry),
                Err(Error::InvalidJson)
            );
        }
        assert_eq!(quote("/tmp/plain.sock"), "/tmp/plain.sock");
        assert_eq!(quote("/tmp/user's socket"), "'/tmp/user'\\''s socket'");
    }
}
