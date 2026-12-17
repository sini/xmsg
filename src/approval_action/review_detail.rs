use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_ITEMS: usize = 16;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewAction {
    Execute,
    Read,
    Edit,
    Delete,
    Move,
    Fetch,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Command,
    Location,
    Destination,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Withholding {
    Redacted,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewItem {
    pub kind: ItemKind,
    pub withholding: Withholding,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewCounts {
    pub total_items: u32,
    pub omitted_items: u32,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewDetail {
    pub action: ReviewAction,
    pub items: Vec<ReviewItem>,
    pub counts: Option<ReviewCounts>,
}

impl ReviewDetail {
    pub fn revalidated(self) -> Option<Self> {
        if self.items.len() > MAX_ITEMS
            || self.counts.as_ref().is_some_and(|counts| {
                counts.total_items.checked_sub(counts.omitted_items)
                    != Some(self.items.len() as u32)
            })
        {
            return None;
        }
        Some(self)
    }
}

pub fn project(raw: &Value, disclose_location_shape: bool) -> Option<ReviewDetail> {
    let call = raw.get("toolCall")?;
    let input = call.get("rawInput");
    let (action, kind, present) = match call.get("kind")?.as_str()? {
        "execute" => (
            ReviewAction::Execute,
            ItemKind::Command,
            input
                .and_then(|v| v.get("command"))
                .and_then(Value::as_str)
                .is_some(),
        ),
        "fetch" => (
            ReviewAction::Fetch,
            ItemKind::Destination,
            input
                .and_then(|v| v.get("url"))
                .and_then(Value::as_str)
                .is_some(),
        ),
        "read" | "edit" | "delete" | "move" => {
            let action = match call["kind"].as_str()? {
                "read" => ReviewAction::Read,
                "edit" => ReviewAction::Edit,
                "delete" => ReviewAction::Delete,
                "move" => ReviewAction::Move,
                _ => return None,
            };
            if disclose_location_shape {
                if let Some(locations) = call.get("locations").and_then(Value::as_array) {
                    let items = locations
                        .iter()
                        .take(MAX_ITEMS)
                        .map(|location| {
                            withheld(
                                ItemKind::Location,
                                location.get("path").and_then(Value::as_str).is_some(),
                            )
                        })
                        .collect::<Vec<_>>();
                    let counts =
                        u32::try_from(locations.len())
                            .ok()
                            .map(|total_items| ReviewCounts {
                                total_items,
                                omitted_items: total_items - items.len() as u32,
                            });
                    return Some(ReviewDetail {
                        action,
                        items,
                        counts,
                    });
                }
            }
            (
                action,
                ItemKind::Location,
                call.get("locations").and_then(Value::as_array).is_some(),
            )
        }
        _ => return None,
    };
    Some(ReviewDetail {
        action,
        items: vec![withheld(kind, present)],
        counts: None,
    })
}

fn withheld(kind: ItemKind, present: bool) -> ReviewItem {
    ReviewItem {
        kind,
        withholding: if present {
            Withholding::Redacted
        } else {
            Withholding::Unavailable
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bounds_entries_and_withholds_shape_when_disabled() {
        let locations = vec![json!({"path": "secret-path"}); 19];
        let raw = json!({"toolCall":{"kind":"edit","locations":locations}});
        let visible = project(&raw, true).unwrap();
        assert_eq!(
            visible.items,
            vec![withheld(ItemKind::Location, true); MAX_ITEMS]
        );
        assert_eq!(
            visible.counts,
            Some(ReviewCounts {
                total_items: 19,
                omitted_items: 3
            })
        );
        let hidden = project(&raw, false).unwrap();
        assert_eq!(hidden.items, vec![withheld(ItemKind::Location, true)]);
        assert_eq!(hidden.counts, None);
    }

    #[test]
    fn command_text_does_not_enter_the_projection() {
        let command = |text| json!({"toolCall":{"kind":"execute","rawInput":{"command":text}}});
        assert_eq!(
            project(&command("echo short-secret"), true),
            project(&command("another secret"), false)
        );
        assert_eq!(
            project(&command("echo short-secret"), true).unwrap().counts,
            None
        );
    }
}
