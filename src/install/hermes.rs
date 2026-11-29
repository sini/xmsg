use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::ops::Range;
use std::path::Path;

use super::{
    extension_assets, json_edit::Document, standalone::Target, transaction, Error, Request,
};

const PLUGIN: &str = "xmsg";
const PINS: &[&str] = &["XMSG_AGENT_SOCK", "XMSG_HTTP_SOCK", "XMSG_REGISTER_SOCK"];
const MAX_EDIT_DEPTH: usize = 48;

pub(super) fn targets(
    request: &Request,
    home: &Path,
    pins: &BTreeMap<&'static str, String>,
    include_env: bool,
) -> Result<Vec<Target>, Error> {
    let plugins = home.join("plugins");
    let uid = request.uid;
    let mut all = vec![
        Target {
            path: home.join("config.yaml"),
            render: Box::new(move |baseline| {
                reject_duplicate_plugins(&plugins, uid)?;
                edit_config(baseline.unwrap_or_default())
            }),
        },
        Target {
            path: home.join("skills/xmsg/SKILL.md"),
            render: Box::new(|baseline| {
                if baseline.is_some() {
                    return Err(Error::Conflict);
                }
                Ok(super::claude::SKILL.to_vec())
            }),
        },
    ];

    for file in ["__init__.py", "plugin.yaml"] {
        let executable = request.executable.clone();
        let relative = Path::new("hermes").join(file);
        let cached = OnceCell::<Vec<u8>>::new();
        all.push(Target {
            path: home.join("plugins/xmsg").join(file),
            render: Box::new(move |baseline| {
                if baseline.is_some() {
                    return Err(Error::Conflict);
                }
                if let Some(bytes) = cached.get() {
                    return Ok(bytes.clone());
                }
                let bytes = extension_assets::payload(&executable, &relative, uid)?;
                if file == "plugin.yaml" && yaml_name(&bytes)?.as_deref() != Some(PLUGIN) {
                    return Err(Error::Unsupported);
                }
                Ok(cached.get_or_init(|| bytes).clone())
            }),
        });
    }
    if include_env {
        let pins = pins.clone();
        all.push(Target {
            path: home.join(".env"),
            render: Box::new(move |baseline| edit_env(baseline.unwrap_or_default(), &pins)),
        });
    }
    Ok(all)
}

fn exists(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::Io),
    }
}

fn reject_duplicate_plugins(plugins: &Path, uid: u32) -> Result<(), Error> {
    transaction::canonical(plugins)?;
    if !exists(plugins)? {
        return Ok(());
    }

    let own = plugins.join(PLUGIN);
    transaction::canonical(&own)?;
    if exists(&own.join("plugin.yml"))? || exists(&own.join("plugin.json"))? {
        return Err(Error::Conflict);
    }
    scan_plugins(plugins, uid, false)
}

fn scan_plugins(root: &Path, uid: u32, category: bool) -> Result<(), Error> {
    for child in fs::read_dir(root).map_err(|_| Error::Io)? {
        let child = child.map_err(|_| Error::Io)?;
        let name = child.file_name();
        if name.to_str().is_some_and(|name| {
            name.starts_with("__") && name.ends_with("__")
                || matches!(
                    name,
                    ".claude-plugin"
                        | ".codex-plugin"
                        | ".cursor-plugin"
                        | ".devin-plugin"
                        | ".kimi-plugin"
                )
        }) {
            continue;
        }
        if name == "nix-managed-xmsg" || (category && name == PLUGIN) {
            return Err(Error::Conflict);
        }
        if !category && name == PLUGIN {
            continue;
        }
        let kind = child.file_type().map_err(|_| Error::Io)?;
        if kind.is_symlink() {
            return Err(Error::Unsafe);
        }
        if !kind.is_dir() {
            continue;
        }

        let path = child.path();
        let mut manifest_found = false;
        for file in ["plugin.yaml", "plugin.yml", "plugin.json"] {
            let Some(snapshot) = transaction::read(&path.join(file), uid)? else {
                continue;
            };
            manifest_found = true;
            let identity = if file == "plugin.json" {
                let doc = Document::parse(&snapshot.bytes).map_err(|_| Error::Unsupported)?;
                let node = doc
                    .at(&["name"])
                    .map_err(|_| Error::Unsupported)?
                    .ok_or(Error::Unsupported)?;
                Some(
                    doc.value(node)
                        .map_err(|_| Error::Unsupported)?
                        .as_str()
                        .ok_or(Error::Unsupported)?
                        .to_owned(),
                )
            } else {
                yaml_name(&snapshot.bytes)?
            };
            if identity.as_deref() == Some(PLUGIN) {
                return Err(Error::Conflict);
            }
        }
        if !manifest_found && !category {
            scan_plugins(&path, uid, true)?;
        }
    }
    Ok(())
}

fn source(bytes: &[u8]) -> Result<&str, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Unsupported)?;
    if text.starts_with('\u{feff}')
        || text.ends_with('\r')
        || text
            .as_bytes()
            .windows(2)
            .any(|pair| pair[0] == b'\r' && pair[1] != b'\n')
        || text.chars().any(|ch| {
            (ch.is_control() && !matches!(ch, '\t' | '\r' | '\n'))
                || matches!(ch, '\u{2028}' | '\u{2029}')
        })
    {
        return Err(Error::Unsupported);
    }
    Ok(text)
}

fn newline(text: &str) -> &str {
    if text
        .split_once('\n')
        .is_some_and(|(line, _)| line.ends_with('\r'))
    {
        "\r\n"
    } else {
        "\n"
    }
}

fn yaml_name(bytes: &[u8]) -> Result<Option<String>, Error> {
    let root = Yaml::parse(source(bytes)?)?;
    match root.fields.get("name").map(|entry| &entry.value) {
        Some(Value::Scalar(name)) => Ok(Some(name.clone())),
        Some(_) => Err(Error::Unsupported),
        None => Ok(None),
    }
}

fn edit_config(baseline: &[u8]) -> Result<Vec<u8>, Error> {
    let text = source(baseline)?;
    let root = Yaml::parse(text)?;
    if root.fields.keys().any(|name| name.starts_with("plugins.")) {
        return Err(Error::Unsupported);
    }
    let mut edit = Edit::new(text);
    let Some(plugins) = root.fields.get("plugins") else {
        edit.block(
            root.end,
            0,
            &[
                (0, "plugins:"),
                (2, "enabled:"),
                (4, "- xmsg"),
                (2, "entries:"),
                (4, "xmsg:"),
                (6, "allow_gateway_injection: true"),
            ],
        );
        return Ok(edit.finish());
    };
    let fields = match &plugins.value {
        Value::Map(fields) => fields,
        Value::Empty | Value::EmptyMap(_) => {
            edit.empty_map(plugins)?;
            edit.block(
                plugins.end,
                plugins.indent + 2,
                &[
                    (0, "enabled:"),
                    (2, "- xmsg"),
                    (0, "entries:"),
                    (2, "xmsg:"),
                    (4, "allow_gateway_injection: true"),
                ],
            );
            return Ok(edit.finish());
        }
        _ => return Err(Error::Unsupported),
    };

    if fields.fields.keys().any(|name| {
        ["enabled.", "disabled.", "entries."]
            .iter()
            .any(|prefix| name.starts_with(prefix))
    }) {
        return Err(Error::Unsupported);
    }
    if let Some(disabled) = fields.fields.get("disabled") {
        if disabled.sequence()?.iter().any(|name| name == PLUGIN) {
            return Err(Error::Conflict);
        }
    }
    if let Some(enabled) = fields.fields.get("enabled") {
        if enabled.sequence()?.iter().any(|name| name == PLUGIN) {
            return Err(Error::Conflict);
        }
        match &enabled.value {
            Value::BlockList { indent, .. } => edit.block(enabled.end, *indent, &[(0, "- xmsg")]),
            Value::FlowList { values, close } => {
                edit.replace(
                    *close..*close,
                    if values.is_empty() { "xmsg" } else { ", xmsg" }.into(),
                );
            }
            _ => return Err(Error::Unsupported),
        }
    } else {
        edit.block(fields.end, fields.indent, &[(0, "enabled:"), (2, "- xmsg")]);
    }

    if let Some(entries) = fields.fields.get("entries") {
        match &entries.value {
            Value::Map(fields) => {
                if fields.fields.contains_key(PLUGIN) {
                    return Err(Error::Conflict);
                }
                if fields.fields.keys().any(|name| name.starts_with("xmsg.")) {
                    return Err(Error::Unsupported);
                }
                edit.block(
                    fields.end,
                    fields.indent,
                    &[(0, "xmsg:"), (2, "allow_gateway_injection: true")],
                );
            }
            Value::Empty | Value::EmptyMap(_) => {
                edit.empty_map(entries)?;
                edit.block(
                    entries.end,
                    entries.indent + 2,
                    &[(0, "xmsg:"), (2, "allow_gateway_injection: true")],
                );
            }
            _ => return Err(Error::Unsupported),
        }
    } else {
        edit.block(
            fields.end,
            fields.indent,
            &[
                (0, "entries:"),
                (2, "xmsg:"),
                (4, "allow_gateway_injection: true"),
            ],
        );
    }
    Ok(edit.finish())
}

struct Edit<'a> {
    text: &'a str,
    patches: Vec<(Range<usize>, String)>,
}

impl<'a> Edit<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            patches: Vec::new(),
        }
    }

    fn replace(&mut self, span: Range<usize>, value: String) {
        self.patches.push((span, value));
    }

    fn empty_map(&mut self, entry: &Entry) -> Result<(), Error> {
        match &entry.value {
            Value::Empty => Ok(()),
            Value::EmptyMap(span) => {
                self.replace(span.clone(), String::new());
                Ok(())
            }
            _ => Err(Error::Unsupported),
        }
    }

    fn block(&mut self, at: usize, indent: usize, lines: &[(usize, &str)]) {
        let eol = newline(self.text);
        let mut block = String::new();
        if at > 0
            && self.text.as_bytes()[at - 1] != b'\n'
            && !self
                .patches
                .iter()
                .any(|(span, _)| span.start == at && span.is_empty())
        {
            block.push_str(eol);
        }
        for (extra, line) in lines {
            block.push_str(&" ".repeat(indent + extra));
            block.push_str(line);
            block.push_str(eol);
        }
        self.replace(at..at, block);
    }

    fn finish(mut self) -> Vec<u8> {
        self.patches.sort_by_key(|(span, _)| (span.start, span.end));
        let mut position = 0;
        let mut output = String::with_capacity(self.text.len());
        for (span, value) in self.patches {
            output.push_str(&self.text[position..span.start]);
            output.push_str(&value);
            position = span.end;
        }
        output.push_str(&self.text[position..]);
        output.into_bytes()
    }
}

struct Mapping {
    indent: usize,
    end: usize,
    fields: BTreeMap<String, Entry>,
}

struct Entry {
    indent: usize,
    end: usize,
    value: Value,
}

impl Entry {
    fn sequence(&self) -> Result<&[String], Error> {
        let values = match &self.value {
            Value::BlockList { values, .. } | Value::FlowList { values, .. } => values,
            _ => return Err(Error::Unsupported),
        };
        if values.iter().any(|name| {
            name.is_empty() || name.contains("${") || name.chars().any(char::is_control)
        }) {
            return Err(Error::Unsupported);
        }
        Ok(values)
    }
}

enum Value {
    Map(Mapping),
    BlockList { indent: usize, values: Vec<String> },
    FlowList { close: usize, values: Vec<String> },
    Scalar(String),
    Empty,
    EmptyMap(Range<usize>),
}

#[derive(Clone, Copy)]
struct Line<'a> {
    offset: usize,
    end: usize,
    indent: usize,
    code: &'a str,
}

struct Yaml<'a> {
    lines: Vec<Line<'a>>,
    position: usize,
}

impl<'a> Yaml<'a> {
    fn parse(text: &'a str) -> Result<Mapping, Error> {
        let mut lines = Vec::new();
        let mut offset = 0;
        for raw in text.split_inclusive('\n') {
            let end = offset + raw.len();
            let line = raw
                .strip_suffix('\n')
                .map_or(raw, |line| line.strip_suffix('\r').unwrap_or(line));
            let without_comment = &line[..outside(line, b'#')?.unwrap_or(line.len())];
            let code = without_comment.trim_matches(' ');
            if !code.is_empty() {
                if code.contains(['\t', '\r']) {
                    return Err(Error::Unsupported);
                }
                let indent = line.len() - line.trim_start_matches(' ').len();
                lines.push(Line {
                    offset: offset + indent,
                    end,
                    indent,
                    code,
                });
            }
            offset = end;
        }
        if lines.is_empty() {
            return Ok(Mapping {
                indent: 0,
                end: text.len(),
                fields: BTreeMap::new(),
            });
        }
        let mut parser = Self { lines, position: 0 };
        let map = parser.mapping(0, 0)?;
        if parser.position != parser.lines.len() || map.fields.is_empty() {
            return Err(Error::Unsupported);
        }
        Ok(map)
    }

    fn mapping(&mut self, indent: usize, depth: usize) -> Result<Mapping, Error> {
        if depth > MAX_EDIT_DEPTH {
            return Err(Error::Unsupported);
        }
        let mut fields = BTreeMap::new();
        let mut end = 0;
        while let Some(line) = self.lines.get(self.position).copied() {
            if line.indent < indent {
                break;
            }
            if line.indent != indent {
                return Err(Error::Unsupported);
            }
            let colon = outside(line.code, b':')?.ok_or(Error::Unsupported)?;
            let (key, rest) = line.code.split_at(colon);
            let key = key.trim_end();
            if !key.starts_with(['\'', '"'])
                && !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-/".contains(&byte))
            {
                return Err(Error::Unsupported);
            }
            let key = scalar(key)?;
            if key.is_empty() || key == "<<" {
                return Err(Error::Unsupported);
            }
            let rest = &rest[1..];
            if !rest.is_empty() && !rest.starts_with(' ') {
                return Err(Error::Unsupported);
            }
            let value = rest.trim_start_matches(' ');
            self.position += 1;
            end = line.end;
            let next = self.lines.get(self.position).copied();
            let value = if !value.is_empty() {
                let value_offset = line.offset + line.code.len() - value.len();
                inline(value, value_offset)?
            } else if let Some(next) = next.filter(|next| {
                next.indent > indent || (next.indent == indent && list_item(next.code).is_some())
            }) {
                if list_item(next.code).is_some() {
                    let (values, list_end) = self.list(next.indent)?;
                    end = list_end;
                    Value::BlockList {
                        indent: next.indent,
                        values,
                    }
                } else {
                    let child = self.mapping(next.indent, depth + 1)?;
                    end = child.end;
                    Value::Map(child)
                }
            } else {
                Value::Empty
            };
            if fields.insert(key, Entry { indent, end, value }).is_some() {
                return Err(Error::Unsupported);
            }
        }
        Ok(Mapping {
            indent,
            end,
            fields,
        })
    }

    fn list(&mut self, indent: usize) -> Result<(Vec<String>, usize), Error> {
        let mut values = Vec::new();
        let mut end = 0;
        while let Some(line) = self.lines.get(self.position) {
            if line.indent != indent {
                break;
            }
            let Some(item) = list_item(line.code) else {
                break;
            };
            values.push(scalar(item)?);
            end = line.end;
            self.position += 1;
        }
        Ok((values, end))
    }
}

fn list_item(line: &str) -> Option<&str> {
    line.strip_prefix("- ").map(str::trim_start)
}

fn inline(value: &str, offset: usize) -> Result<Value, Error> {
    if let Some(inner) = value
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
    {
        let mut values = Vec::new();
        let mut rest = inner.trim();
        while !rest.is_empty() {
            if let Some(comma) = outside(rest, b',')? {
                values.push(scalar(rest[..comma].trim())?);
                rest = rest[comma + 1..].trim();
                if rest.is_empty() {
                    return Err(Error::Unsupported);
                }
            } else {
                values.push(scalar(rest)?);
                break;
            }
        }
        Ok(Value::FlowList {
            close: offset + value.len() - 1,
            values,
        })
    } else if value
        .strip_prefix('{')
        .and_then(|text| text.strip_suffix('}'))
        .is_some_and(|text| text.trim().is_empty())
    {
        Ok(Value::EmptyMap(offset..offset + value.len()))
    } else {
        scalar(value).map(Value::Scalar)
    }
}

fn outside(text: &str, delimiter: u8) -> Result<Option<usize>, Error> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        let boundary = i == 0 || b" [:,-".contains(&bytes[i - 1]);
        if byte == delimiter && (delimiter != b'#' || i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            return Ok(Some(i));
        }
        if boundary && matches!(byte, b'\'' | b'"') {
            i += quoted_end(&text[i..], byte, true)?;
        } else {
            i += 1;
        }
    }
    Ok(None)
}

fn quoted_end(text: &str, quote: u8, yaml: bool) -> Result<usize, Error> {
    let bytes = text.as_bytes();
    let mut i = 1;
    while i < bytes.len() {
        if quote == b'"' && bytes[i] == b'\\' {
            i += 2;
        } else if bytes[i] == quote {
            if yaml && quote == b'\'' && bytes.get(i + 1) == Some(&quote) {
                i += 2;
            } else {
                return Ok(i + 1);
            }
        } else {
            i += 1;
        }
    }
    Err(Error::Unsupported)
}

fn scalar(value: &str) -> Result<String, Error> {
    let first = *value.as_bytes().first().ok_or(Error::Unsupported)?;
    if matches!(first, b'\'' | b'"') {
        if quoted_end(value, first, true)? != value.len() {
            return Err(Error::Unsupported);
        }
        if first == b'\'' {
            return Ok(value[1..value.len() - 1].replace("''", "'"));
        }
        return serde_json::from_str(value).map_err(|_| Error::Unsupported);
    }
    if b"!&*{}[]>,|?%@`".contains(&first)
        || matches!(value, "---" | "..." | "-")
        || value.contains(['[', ']', '{', '}'])
        || value
            .as_bytes()
            .windows(2)
            .any(|pair| pair[0] == b':' && pair[1].is_ascii_whitespace())
        || value.ends_with(':')
    {
        return Err(Error::Unsupported);
    }
    Ok(value.to_owned())
}

fn edit_env(baseline: &[u8], pins: &BTreeMap<&'static str, String>) -> Result<Vec<u8>, Error> {
    let text = source(baseline)?;
    let mut keys = BTreeSet::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let (key, value) = line.split_once('=').ok_or(Error::Unsupported)?;
        let key = key.trim();
        if !key.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_')
            || key
                .bytes()
                .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'_'))
            || !keys.insert(key)
        {
            return Err(Error::Unsupported);
        }
        if pins.contains_key(key) {
            return Err(Error::Conflict);
        }
        let value = value.trim();
        if let Some(first @ (b'\'' | b'"')) = value.as_bytes().first().copied() {
            let end = quoted_end(value, first, false)?;
            let suffix = value[end..].trim_start();
            if !suffix.is_empty() && !suffix.starts_with('#') {
                return Err(Error::Unsupported);
            }
        } else if value.ends_with('\\') || value.contains('\r') {
            return Err(Error::Unsupported);
        }
    }

    let mut output = text.to_owned();
    let eol = newline(text);
    if !output.is_empty() && !output.ends_with('\n') && !pins.is_empty() {
        output.push_str(eol);
    }
    for (key, value) in pins {
        if !PINS.contains(key)
            || value.is_empty()
            || value.chars().any(char::is_control)
            || value.contains("${")
        {
            return Err(Error::Arguments);
        }
        output.push_str(key);
        output.push_str("=\"");
        output.push_str(&value.replace('\\', "\\\\").replace('"', "\\\""));
        output.push('"');
        output.push_str(eol);
    }
    Ok(output.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt};

    #[test]
    fn preserves_hermes_indentation_comments_and_unowned_bytes() {
        let before = b"agent:\r\n  model: 'owner model' # keep\r\nplugins:\r\n  enabled:\r\n  - other # keep\r\n  entries:\r\n    other:\r\n      setting: true\r\n  disabled:\r\n  - previous";
        let expected = b"agent:\r\n  model: 'owner model' # keep\r\nplugins:\r\n  enabled:\r\n  - other # keep\r\n  - xmsg\r\n  entries:\r\n    other:\r\n      setting: true\r\n    xmsg:\r\n      allow_gateway_injection: true\r\n  disabled:\r\n  - previous";
        assert_eq!(edit_config(before).unwrap(), expected);
        assert_eq!(edit_config(expected), Err(Error::Conflict));
    }

    #[test]
    fn edits_empty_or_flow_plugin_sections_without_reformatting() {
        assert_eq!(
            edit_config(b"plugins: { } # chosen\n").unwrap(),
            b"plugins:  # chosen\n  enabled:\n    - xmsg\n  entries:\n    xmsg:\n      allow_gateway_injection: true\n"
        );
        assert_eq!(
            edit_config(b"plugins:\n  enabled: ['one,two', \"user\"] # keep\n  entries: {}").unwrap(),
            b"plugins:\n  enabled: ['one,two', \"user\", xmsg] # keep\n  entries: \n    xmsg:\n      allow_gateway_injection: true\n"
        );
        assert_eq!(
            edit_config(b"plugins:\n  disabled: [other]").unwrap(),
            b"plugins:\n  disabled: [other]\n  enabled:\n    - xmsg\n  entries:\n    xmsg:\n      allow_gateway_injection: true\n"
        );
    }

    #[test]
    fn rejects_unowned_settings_and_structures_it_cannot_edit_losslessly() {
        for before in [
            "plugins:\n  enabled: [\"\\u0078msg\"]\n",
            "plugins:\n  disabled:\n  - xmsg\n",
            "plugins:\n  entries:\n    'xmsg':\n      allow_gateway_injection: false\n",
        ] {
            assert_eq!(edit_config(before.as_bytes()), Err(Error::Conflict));
        }
        for before in [
            "plugins: {}\n'plugins': {}\n",
            "plugins:\n  entries:\n    other: {}\n    other: {}\n",
            "plugins:\n  enabled: &shared [other]\n",
            "plugins:\n  entries:\n    <<: *shared\n",
            "plugins: {enabled: [other]}\n",
            "plugins:\n  enabled: other\n",
            "plugins:\n  enabled:\n    - name: other\n",
            "plugins:\n  enabled: []\n---\n",
            "plugins.enabled: [other]\n",
            "plugins:\n  enabled: [\"${REVIEW_REQUIRED}\"]\n",
        ] {
            assert_eq!(edit_config(before.as_bytes()), Err(Error::Unsupported));
        }
    }

    #[test]
    fn dotenv_appends_only_pins_and_refuses_collisions_without_secret_values() {
        let baseline = b"# user bytes\r\nexport CREDENTIAL = \"dummy \\\"quoted\\\" value\" # keep\r\nUNRELATED=foo#bar";
        let pins = BTreeMap::from([
            (
                "XMSG_AGENT_SOCK",
                "/socket paths/owner's \"quoted\"\\a".to_owned(),
            ),
            ("XMSG_REGISTER_SOCK", "/register".to_owned()),
        ]);
        let mut expected = baseline.to_vec();
        expected.extend_from_slice(
            b"\r\nXMSG_AGENT_SOCK=\"/socket paths/owner's \\\"quoted\\\"\\\\a\"\r\nXMSG_REGISTER_SOCK=\"/register\"\r\n",
        );
        assert_eq!(edit_env(baseline, &pins).unwrap(), expected);
        assert_eq!(
            edit_env(b" export XMSG_AGENT_SOCK = user-supplied-value\n", &pins),
            Err(Error::Conflict)
        );
        for bad in [
            b"UNRELATED=\"ambiguous\nXMSG_AGENT_SOCK=masked\n".as_slice(),
            b"UNRELATED=one\nUNRELATED=two\n",
            b"UNRELATED=ok\rXMSG_AGENT_SOCK=masked",
        ] {
            assert_eq!(edit_env(bad, &pins), Err(Error::Unsupported));
        }
    }

    #[test]
    fn duplicate_identity_checks_native_manifest_names_and_home_manager_links() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap().join("plugins");
        let uid = fs::metadata(directory.path()).unwrap().uid();
        let other = root.join("other");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("plugin.yml"), "# native\n'name': 'xmsg'\n").unwrap();
        assert_eq!(reject_duplicate_plugins(&root, uid), Err(Error::Conflict));

        fs::write(other.join("plugin.yml"), "name: other\n").unwrap();
        assert_eq!(reject_duplicate_plugins(&root, uid), Ok(()));
        let nested = root.join("category/alternate");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("plugin.json"), "{\"name\":\"xmsg\"}").unwrap();
        assert_eq!(reject_duplicate_plugins(&root, uid), Err(Error::Conflict));
        fs::remove_file(nested.join("plugin.json")).unwrap();

        symlink(
            directory.path().join("missing"),
            root.join("nix-managed-xmsg"),
        )
        .unwrap();
        assert_eq!(reject_duplicate_plugins(&root, uid), Err(Error::Conflict));
    }
}
