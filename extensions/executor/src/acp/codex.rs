pub(super) const ADAPTER_VERSION: &str = "2.7.0";
pub(super) const RUNTIME_VERSION: &str = "0.169.1";
pub(super) const REVISION: &str = "7c98a1608022cbb2b7e425ae7a1df5fde86c6ff2";

pub(super) fn approval_mode(mode: &str) -> bool {
    matches!(mode, "read-only" | "workspace-write")
}

/// Splits a Codex `modelId[effort]` string (e.g. `gpt-6.3-astra[low]`) into `(base, effort)`.
pub(crate) fn split_model_effort(model_id: &str) -> Option<(&str, &str)> {
    let rest = model_id.strip_suffix(']')?;
    let (base, effort) = rest.split_once('[')?;
    if base.is_empty() || effort.is_empty() || effort.contains('[') {
        return None;
    }
    Some((base, effort))
}

/// The select option codex-acp appends to an `isOther` question (`USER_INPUT_OTHER_OPTION` in
/// `CodexElicitationHandler.ts` at the pinned revision). Picking it means "see my note", and the
/// executor never fills the note, so the option is never offered.
const OTHER_OPTION: &str = "None of the above";

/// Drops the "other" option from each select that the form ties to a free-text note property
/// (`_meta.codex.role == "user_note"`, `_meta.codex.questionId` naming the select).
pub(super) fn drop_note_options(
    properties: &serde_json::Map<String, serde_json::Value>,
    selects: &mut [super::form::Select],
) {
    for property in properties.values() {
        let Some(note) = property.pointer("/_meta/codex") else {
            continue;
        };
        if note.get("role").and_then(serde_json::Value::as_str) != Some("user_note") {
            continue;
        }
        let Some(question) = note.get("questionId").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if let Some(select) = selects.iter_mut().find(|select| select.name == question) {
            select.options.retain(|option| option.value != OTHER_OPTION);
        }
    }
}
