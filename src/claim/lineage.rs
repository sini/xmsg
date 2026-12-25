use super::{ClaimObservations, FileWitness, ProcLiveness, SessionFileEntry};
use crate::{registry::encode_claude_project_dir, transcript_fs};
use rusqlite::{Connection, Result};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

#[derive(Hash, PartialEq, Eq)]
struct Registration {
    id: String,
    pid: u32,
    start: String,
}

impl From<&SessionFileEntry> for Registration {
    fn from(entry: &SessionFileEntry) -> Self {
        Self {
            id: entry.session_id.clone(),
            pid: entry.pid,
            start: entry.proc_start.clone(),
        }
    }
}

pub(super) fn settled(db: &Connection) -> Result<HashSet<String>> {
    let mut stmt = db.prepare(
        "SELECT p.id FROM instance_claims c JOIN label_pins p ON p.id=c.id AND p.harness='claude'
         WHERE c.released=0 AND c.suffix=1 AND (p.source!='cwd' OR p.lineage IS NOT NULL)",
    )?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    rows.collect()
}

#[derive(Default)]
pub(super) struct Roots(HashMap<Registration, Option<(PathBuf, String)>>);

#[derive(Default)]
pub(super) struct Observations(HashMap<Registration, Evidence>);

struct Evidence {
    parent: String,
    path: PathBuf,
    witness: FileWitness,
}

impl Roots {
    pub(super) fn observe(&mut self, root: &Path, entry: &SessionFileEntry) {
        let origin = Some((root.to_owned(), entry.cwd.clone()));
        self.0
            .entry(entry.into())
            .and_modify(|known| {
                if *known != origin {
                    *known = None;
                }
            })
            .or_insert(origin);
    }

    pub(super) fn read(
        mut self,
        scan: &ClaimObservations,
        settled: &HashSet<String>,
    ) -> Observations {
        let mut out = Observations::default();
        let complete = !scan.partial
            && !scan
                .entries
                .iter()
                .any(|(_, live)| *live == ProcLiveness::Uncertain);
        for (entry, live) in &scan.entries {
            if *live != ProcLiveness::Live || settled.contains(&entry.session_id) {
                continue;
            }
            let key = Registration::from(entry);
            let Some(Some((root, cwd))) = self.0.remove(&key) else {
                continue;
            };
            if let Some(evidence) = read(&root, &cwd, &key.id) {
                if complete
                    || scan.entries.iter().any(|(other, state)| {
                        other.session_id == evidence.parent && *state == ProcLiveness::Live
                    })
                {
                    out.0.insert(key, evidence);
                }
            }
        }
        out
    }
}

impl Observations {
    pub(super) fn parent(&self, entry: &SessionFileEntry) -> Option<&str> {
        self.0.get(&entry.into()).map(|r| r.parent.as_str())
    }

    pub(super) fn current(&self) -> bool {
        self.0
            .values()
            .all(|r| super::witness_still_current(&r.path, Some(&r.witness)))
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    session_id: String,
    forked_from: Parent,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Parent {
    session_id: String,
}

fn read(sessions: &Path, cwd: &str, child: &str) -> Option<Evidence> {
    if cwd.is_empty() || !super::is_uuid_shaped(child) {
        return None;
    }
    let root = sessions.parent()?;
    transcript_fs::open_owned_directory(root).ok()?;
    let dir = root.join("projects").join(encode_claude_project_dir(cwd));
    let directory = transcript_fs::open_owned_directory(&dir).ok()?;
    let name = format!("{child}.jsonl");
    let file = transcript_fs::open_owned_file(&directory, name.as_ref()).ok()?;
    let witness = FileWitness::from(&file.metadata().ok()?);
    let mut reader = BufReader::new(file.take(64 * 1024));
    let mut line = Vec::new();
    for _ in 0..64 {
        line.clear();
        reader.read_until(b'\n', &mut line).ok()?;
        if !line.ends_with(b"\n") {
            break;
        }
        let Ok(row) = serde_json::from_slice::<Row>(&line) else {
            continue;
        };
        let parent = row.forked_from.session_id;
        if row.session_id == child
            && super::is_uuid_shaped(&parent)
            && !child.eq_ignore_ascii_case(&parent)
        {
            return Some(Evidence {
                parent,
                path: dir.join(name),
                witness,
            });
        }
    }
    None
}

#[cfg(test)]
#[path = "lineage_tests.rs"]
mod tests;
