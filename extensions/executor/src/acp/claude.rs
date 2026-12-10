use serde_json::{json, Value};

pub(super) const ADAPTER_VERSION: &str = "0.108.0";
pub(super) const RUNTIME_VERSION: &str = "2.1.327";
pub(super) const REVISION: &str = "a6ba98ff3cf065d681abfe21042a8ce7ee292a09";

pub(super) fn session_meta(
    skip_permissions: bool,
    settings_file: Option<&str>,
    claude_session_mcp: bool,
) -> Value {
    let mut options = serde_json::Map::new();
    options.insert(
        "allowDangerouslySkipPermissions".into(),
        Value::Bool(skip_permissions),
    );
    if let Some(settings) = settings_file {
        options.insert("settings".into(), Value::String(settings.into()));
    }
    if claude_session_mcp {
        options.insert(
            "disallowedTools".into(),
            Value::Array(vec![Value::String("mcp__xmsg-session".into())]),
        );
    }
    json!({"claudeCode":{"options": Value::Object(options)}})
}

pub(super) fn approval_mode(mode: &str) -> bool {
    mode == "default"
}
