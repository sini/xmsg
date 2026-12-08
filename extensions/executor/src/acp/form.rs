//! The typed-choice allowlist: which `elicitation/create` forms the executor answers, and how.
//!
//! A form is admitted when every `required` property is a select and at least one property is.
//! Optional free-text properties are admitted but never shown or filled. Everything else is
//! refused, and the caller answers the request `{"action":"cancel"}`.

use super::Error;
use crate::protocol::Harness;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// At most this many select properties per form; each may carry one optional free-text companion,
/// so a form has at most twice this many properties.
pub const MAX_FORM_SELECTS: usize = 4;
/// At most this many options per select (the permission option bound).
pub const MAX_SELECT_OPTIONS: usize = 16;
const MAX_LABEL_BYTES: usize = 4096;

/// One option a caller may pick: the value sent back and its display title.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChoiceOption {
    pub value: String,
    pub title: String,
}

/// One select property as offered to a caller. Free-text properties never appear here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Select {
    pub name: String,
    pub title: Option<String>,
    pub multi: bool,
    pub required: bool,
    pub options: Vec<ChoiceOption>,
}

/// The view of an admitted form: its message and its selects only. Held by the live driver,
/// never journaled.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Form {
    pub message: String,
    pub selects: Vec<Select>,
}

/// What the journal may hold about a select: its name, shape and option digests, never labels.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SelectShape {
    pub name: String,
    pub multi: bool,
    pub required: bool,
    /// `option_digest(request_digest, value)` of each offered value.
    pub options: Vec<String>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Digest of one option value, salted with the request digest so equal labels in different
/// requests do not share a digest.
pub fn option_digest(request_digest: &str, value: &str) -> String {
    sha256_hex(format!("{request_digest}\0{value}").as_bytes())
}

/// Digest of an answer set; the journal records this, never the values.
pub fn answer_digest(answers: &BTreeMap<String, Vec<String>>) -> String {
    sha256_hex(&serde_json::to_vec(answers).unwrap_or_default())
}

impl Form {
    pub fn shapes(&self, request_digest: &str) -> Vec<SelectShape> {
        self.selects
            .iter()
            .map(|select| SelectShape {
                name: select.name.clone(),
                multi: select.multi,
                required: select.required,
                options: select
                    .options
                    .iter()
                    .map(|option| option_digest(request_digest, &option.value))
                    .collect(),
            })
            .collect()
    }

    /// The accept content for exactly these picks: a string for a single select, an array for a
    /// multi-select, and nothing for an unpicked select or any free-text property.
    pub fn accept_content(&self, answers: &BTreeMap<String, Vec<String>>) -> Result<Value, Error> {
        let request = "";
        let shapes = self.shapes(request);
        check_answers(&shapes, request, answers)?;
        let mut content = Map::new();
        for select in &self.selects {
            let Some(values) = answers.get(&select.name) else {
                continue;
            };
            if values
                .iter()
                .any(|value| !select.options.iter().any(|option| option.value == *value))
            {
                return Err(Error::Choice);
            }
            content.insert(
                select.name.clone(),
                if select.multi {
                    json!(values)
                } else {
                    json!(values[0])
                },
            );
        }
        Ok(Value::Object(content))
    }
}

/// Checks picks against the selects' shapes: known selects only, every required select answered,
/// one value for a single select, at least one value overall, no repeats, offered values only.
pub fn check_answers(
    shapes: &[SelectShape],
    request_digest: &str,
    answers: &BTreeMap<String, Vec<String>>,
) -> Result<(), Error> {
    if answers.is_empty() {
        return Err(Error::Choice);
    }
    for (name, values) in answers {
        let shape = shapes
            .iter()
            .find(|shape| shape.name == *name)
            .ok_or(Error::Choice)?;
        if values.is_empty()
            || (!shape.multi && values.len() != 1)
            || values
                .iter()
                .enumerate()
                .any(|(i, value)| values[..i].contains(value))
            || values.iter().any(|value| {
                !shape
                    .options
                    .contains(&option_digest(request_digest, value))
            })
        {
            return Err(Error::Choice);
        }
    }
    if shapes
        .iter()
        .any(|shape| shape.required && !answers.contains_key(&shape.name))
    {
        return Err(Error::Choice);
    }
    Ok(())
}

fn label(value: &Value) -> Option<String> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= MAX_LABEL_BYTES && !s.contains('\0'))
        .map(str::to_owned)
}

fn options(list: &Value) -> Result<Vec<ChoiceOption>, &'static str> {
    let list = list.as_array().ok_or("options")?;
    let mut options = Vec::new();
    for item in list {
        let option = if item.is_string() {
            let value = label(item).ok_or("option_label")?;
            ChoiceOption {
                title: value.clone(),
                value,
            }
        } else {
            let value = label(item.get("const").ok_or("option_const")?).ok_or("option_label")?;
            let title = match item.get("title") {
                Some(title) => label(title).ok_or("option_label")?,
                None => value.clone(),
            };
            ChoiceOption { value, title }
        };
        if options
            .iter()
            .any(|known: &ChoiceOption| known.value == option.value)
        {
            return Err("duplicate_option");
        }
        options.push(option);
    }
    if options.is_empty() || options.len() > MAX_SELECT_OPTIONS {
        return Err("option_count");
    }
    Ok(options)
}

/// A select's options, or `None` when the property is not a select.
fn select_options(
    property: &Map<String, Value>,
) -> Result<Option<(bool, Vec<ChoiceOption>)>, &'static str> {
    match property.get("type").and_then(Value::as_str) {
        Some("string") => match (property.get("enum"), property.get("oneOf")) {
            (Some(list), None) | (None, Some(list)) => Ok(Some((false, options(list)?))),
            (None, None) => Ok(None),
            _ => Err("ambiguous_select"),
        },
        Some("array") => {
            let items = property
                .get("items")
                .and_then(Value::as_object)
                .ok_or("array_items")?;
            match (items.get("enum"), items.get("anyOf")) {
                (Some(list), None) | (None, Some(list)) => Ok(Some((true, options(list)?))),
                _ => Err("array_items"),
            }
        }
        _ => Err("property_type"),
    }
}

/// Admits a form request's schema, or names why it is refused.
pub fn admit(harness: &Harness, params: &Value) -> Result<Form, &'static str> {
    let message = params
        .get("message")
        .and_then(Value::as_str)
        .filter(|m| m.len() <= crate::protocol::MAX_TEXT_BYTES && !m.contains('\0'))
        .ok_or("message")?
        .to_owned();
    let schema = params
        .get("requestedSchema")
        .and_then(Value::as_object)
        .ok_or("schema")?;
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err("schema_type");
    }
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or("properties")?;
    let required: Vec<&str> = match schema.get("required") {
        None => Vec::new(),
        Some(list) => list
            .as_array()
            .ok_or("required")?
            .iter()
            .map(|name| name.as_str().ok_or("required"))
            .collect::<Result<_, _>>()?,
    };
    if required.iter().any(|name| !properties.contains_key(*name)) {
        return Err("required");
    }
    let mut selects = Vec::new();
    let mut free_text = 0;
    for (name, property) in properties {
        let property = property.as_object().ok_or("property")?;
        if label(&Value::String(name.clone())).is_none() {
            return Err("property_name");
        }
        let is_required = required.contains(&name.as_str());
        match select_options(property)? {
            Some((multi, options)) => {
                let title = match property.get("title") {
                    Some(title) => Some(label(title).ok_or("title")?),
                    None => None,
                };
                selects.push(Select {
                    name: name.clone(),
                    title,
                    multi,
                    required: is_required,
                    options,
                });
            }
            None => {
                // Free text is never filled, so it is admitted only where nothing is owed:
                // optional, and not a credential, secret or URL entry.
                if is_required
                    || property.contains_key("format")
                    || property.get("writeOnly").and_then(Value::as_bool) == Some(true)
                {
                    return Err("required_free_text");
                }
                free_text += 1;
            }
        }
    }
    if selects.is_empty() {
        return Err("no_select");
    }
    if selects.len() > MAX_FORM_SELECTS || free_text > selects.len() {
        return Err("form_size");
    }
    if *harness == Harness::Codex {
        super::codex::drop_note_options(properties, &mut selects);
        if selects.iter().any(|select| select.options.is_empty()) {
            return Err("option_count");
        }
    }
    Ok(Form { message, selects })
}
