//! Disposable group-send model, compiled only for this package's synthetic tests.

#[cfg(test)]
mod candidate {
    use serde::Deserialize;
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, HashSet};

    #[derive(Debug, PartialEq, Eq)]
    enum Error {
        Invalid,
        Bound,
        Unattested,
        Missing,
        Conflict,
        Expired,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Target<'a> {
        Direct(&'a str),
        Group(&'a str, Option<&'a str>),
    }

    fn name(value: &str) -> bool {
        value.len() <= 64
            && value
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
            })
    }

    fn qualified(value: &str) -> Result<(&str, Option<&str>), Error> {
        match value.split_once('@') {
            Some((reference, node)) if !reference.is_empty() && name(node) => {
                Ok((reference, Some(node)))
            }
            Some(_) | None if value.is_empty() || value.contains('@') => Err(Error::Invalid),
            None => Ok((value, None)),
            Some(_) => Err(Error::Invalid),
        }
    }

    fn classify(value: &str, enabled: bool) -> Result<Target<'_>, Error> {
        if enabled {
            if let Some(group) = value.strip_prefix('#') {
                let (group, node) = qualified(group)?;
                return if name(group) {
                    Ok(Target::Group(group, node))
                } else {
                    Err(Error::Invalid)
                };
            }
        }
        Ok(Target::Direct(value))
    }

    fn member(value: &str, allow_pattern: bool) -> bool {
        let Ok((reference, node)) = qualified(value) else {
            return false;
        };
        if allow_pattern && reference == "*" {
            return node.is_some();
        }
        reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/~".contains(&byte))
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        version: u32,
        groups: BTreeMap<String, Group>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Group {
        members: Vec<String>,
        allow_from: Vec<String>,
        allowed_targets: Vec<String>,
    }

    impl Config {
        fn parse(json: &str, cap: usize) -> Result<Self, Error> {
            let config: Self = serde_json::from_str(json).map_err(|_| Error::Invalid)?;
            if config.version != 1 || cap == 0 {
                return Err(Error::Invalid);
            }
            for (group, entry) in &config.groups {
                if entry.members.len() > cap {
                    return Err(Error::Bound);
                }
                if !name(group)
                    || !entry.members.iter().all(|item| member(item, false))
                    || !entry
                        .allow_from
                        .iter()
                        .chain(&entry.allowed_targets)
                        .all(|item| member(item, true))
                {
                    return Err(Error::Invalid);
                }
            }
            Ok(config)
        }
    }

    #[derive(Clone, Copy)]
    enum Sender<'a> {
        Attested(&'a str),
        Unattested(&'a str),
    }

    impl<'a> Sender<'a> {
        fn direct_scope(self) -> String {
            match self {
                Self::Attested(identity) => identity.to_owned(),
                Self::Unattested(label) => format!("anon:{label}"),
            }
        }
    }

    #[derive(Clone, Copy)]
    struct Request<'a> {
        sender: Sender<'a>,
        key: &'a str,
        submitted: &'a str,
        body: &'a str,
        attachments: &'a [&'a str],
    }

    fn digest(domain: &[u8], fields: &[&[u8]]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(domain);
        for field in fields {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
        hash.finalize().into()
    }

    impl Request<'_> {
        fn fingerprint(self) -> [u8; 32] {
            let mut attachments: Vec<_> = self
                .attachments
                .iter()
                .map(|item| item.as_bytes())
                .collect();
            attachments.sort_unstable();
            attachments.dedup();
            digest(
                b"send.group.intent.v1",
                &[
                    self.submitted.as_bytes(),
                    &Sha256::digest(self.body),
                    &digest(b"send.group.attachments.v1", &attachments),
                ],
            )
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Receipt {
        group_message_id: u64,
        group: String,
        admitted_at: u64,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Child {
        target: String,
        id: [u8; 32],
    }

    struct Reservation {
        fingerprint: [u8; 32],
        receipt: Receipt,
        children: Vec<Child>,
        terminal_or_recovered_at: Option<u64>,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Direct {
        target: String,
        id: u64,
    }

    type Key = (String, String);

    struct Model {
        config: Option<Config>,
        cap: usize,
        retry_window: u64,
        direct: BTreeMap<Key, Direct>,
        groups: BTreeMap<Key, Reservation>,
    }

    impl Default for Model {
        fn default() -> Self {
            Self {
                config: None,
                cap: 32,
                retry_window: 10,
                direct: BTreeMap::new(),
                groups: BTreeMap::new(),
            }
        }
    }

    impl Model {
        fn reload(&mut self, json: &str) -> Result<(), Error> {
            self.config = Some(Config::parse(json, self.cap)?);
            Ok(())
        }

        fn direct(&mut self, request: Request<'_>) -> Result<&Direct, Error> {
            let key = (request.sender.direct_scope(), request.key.to_owned());
            let next = self.direct.len() as u64 + 1;
            if self.config.is_some()
                && request.submitted.starts_with('#')
                && !self.direct.contains_key(&key)
            {
                return Err(Error::Invalid);
            }
            let stored = self.direct.entry(key).or_insert_with(|| Direct {
                target: request.submitted.to_owned(),
                id: next,
            });
            if stored.target != request.submitted {
                return Err(Error::Conflict);
            }
            Ok(stored)
        }

        fn group(
            &mut self,
            request: Request<'_>,
            now: u64,
            expand: impl FnOnce(&[String]) -> Vec<String>,
        ) -> Result<Receipt, Error> {
            let config = self.config.as_ref().ok_or(Error::Missing)?;
            let Sender::Attested(principal) = request.sender else {
                return Err(Error::Unattested);
            };
            let Target::Group(group, _) = classify(request.submitted, true)? else {
                return Err(Error::Invalid);
            };
            if principal.is_empty() || request.key.is_empty() {
                return Err(Error::Invalid);
            }

            let key = (principal.to_owned(), request.key.to_owned());
            let fingerprint = request.fingerprint();
            if let Some(saved) = self.groups.get(&key) {
                if saved
                    .terminal_or_recovered_at
                    .is_some_and(|boundary| now.saturating_sub(boundary) >= self.retry_window)
                {
                    return Err(Error::Expired);
                }
                if fingerprint != saved.fingerprint {
                    return Err(Error::Conflict);
                }
                return Ok(saved.receipt.clone());
            }

            let entry = config.groups.get(group).ok_or(Error::Missing)?;
            let expanded = expand(&entry.members);
            if expanded.len() > self.cap {
                return Err(Error::Bound);
            }
            let mut seen = HashSet::new();
            let id = self.groups.len() as u64 + 1;
            let children: Vec<_> = expanded
                .into_iter()
                .filter(|target| target != principal && seen.insert(target.clone()))
                .enumerate()
                .map(|(ordinal, target)| Child {
                    target,
                    id: digest(
                        b"send.group.child.v1",
                        &[&id.to_be_bytes(), &(ordinal as u64).to_be_bytes()],
                    ),
                })
                .collect();
            if children.is_empty() {
                return Err(Error::Missing);
            }
            let receipt = Receipt {
                group_message_id: id,
                group: group.to_owned(),
                admitted_at: now,
            };
            self.groups.insert(
                key,
                Reservation {
                    fingerprint,
                    receipt: receipt.clone(),
                    children,
                    terminal_or_recovered_at: None,
                },
            );
            Ok(receipt)
        }
    }

    fn config(members: &[&str]) -> String {
        serde_json::json!({
            "version": 1,
            "groups": {
                "oncall": {
                    "members": members,
                    "allow_from": ["*@fixture"],
                    "allowed_targets": ["agent@fixture"]
                }
            }
        })
        .to_string()
    }

    fn request() -> Request<'static> {
        Request {
            sender: Sender::Attested("sender@fixture"),
            key: "key",
            submitted: "#oncall@fixture",
            body: "brief",
            attachments: &["ref-a", "ref-b"],
        }
    }

    fn group_store(members: &[&str]) -> Model {
        let mut model = Model::default();
        model.reload(&config(members)).unwrap();
        model
    }

    #[test]
    fn parser_bounds_reserve_hash_only_when_enabled() {
        for literal in ["#oncall", "#oncall@fixture"] {
            assert_eq!(classify(literal, false), Ok(Target::Direct(literal)));
        }
        assert_eq!(classify("#oncall", true), Ok(Target::Group("oncall", None)));
        assert_eq!(
            classify("#oncall@fixture", true),
            Ok(Target::Group("oncall", Some("fixture")))
        );
        for invalid in ["#", "#A", "#a@", "#a@b@c", "#a*", "#-a"] {
            assert_eq!(classify(invalid, true), Err(Error::Invalid));
        }
        assert!(classify(&format!("#{}", "a".repeat(64)), true).is_ok());
        assert_eq!(
            classify(&format!("#{}", "a".repeat(65)), true),
            Err(Error::Invalid)
        );
        assert_eq!(
            classify("agent@fixture", true),
            Ok(Target::Direct("agent@fixture"))
        );
    }

    #[test]
    fn reload_and_expand_check_raw_and_pre_dedup_caps() {
        let mut model = group_store(&["agent@fixture"]);
        assert_eq!(
            model.reload(&config(&["agent@fixture"; 33])),
            Err(Error::Bound)
        );
        for invalid in ["#nested", "*@fixture", "name@"] {
            assert_eq!(model.reload(&config(&[invalid])), Err(Error::Invalid));
        }
        assert_eq!(
            model.reload(&config(&["agent@fixture"]).replace("\"version\":1", "\"version\":2")),
            Err(Error::Invalid)
        );
        assert_eq!(
            model.group(request(), 1, |members| {
                assert_eq!(members, ["agent@fixture"]);
                vec![members[0].clone(); 33]
            }),
            Err(Error::Bound)
        );
        assert!(model.groups.is_empty());
        model.cap = 64;
        model.reload(&config(&["agent@fixture"; 40])).unwrap();
        assert_eq!(
            model.reload(&config(&["agent@fixture"; 65])),
            Err(Error::Bound)
        );
        assert_eq!(
            model.group(request(), 1, |members| vec![members[0].clone(); 65]),
            Err(Error::Bound)
        );
        model
            .group(request(), 1, |members| members.to_vec())
            .unwrap();
        assert_eq!(model.groups.values().next().unwrap().children.len(), 1);

        let mut only_sender = group_store(&["sender@fixture"]);
        assert_eq!(
            only_sender.group(request(), 1, |members| members.to_vec()),
            Err(Error::Missing)
        );
        assert!(only_sender.groups.is_empty());
    }

    #[test]
    fn replay_keeps_receipt_and_ordered_children_after_reload() {
        let mut model = group_store(&["b@fixture", "sender@fixture", "a@fixture", "b@fixture"]);
        let first = model
            .group(request(), 10, |members| members.to_vec())
            .unwrap();
        let children = || unreachable!("retry must not expand");
        model.reload(&config(&["other@fixture"])).unwrap();
        let mut equivalent = request();
        equivalent.attachments = &["ref-b", "ref-a", "ref-a"];
        assert_eq!(model.group(equivalent, 99, |_| children()), Ok(first));
        let reservation = model.groups.values().next().unwrap();
        assert_eq!(
            reservation
                .children
                .iter()
                .map(|child| child.target.as_str())
                .collect::<Vec<_>>(),
            ["b@fixture", "a@fixture"]
        );
        let ids: Vec<_> = reservation.children.iter().map(|child| child.id).collect();
        assert_ne!(ids[0], ids[1]);
        for changed in [
            Request {
                body: "changed",
                ..request()
            },
            Request {
                submitted: "#oncall",
                ..request()
            },
            Request {
                attachments: &["other"],
                ..request()
            },
        ] {
            assert_eq!(
                model.group(changed, 99, |_| children()),
                Err(Error::Conflict)
            );
        }
        assert_eq!(model.groups.len(), 1);
        assert_eq!(
            model
                .groups
                .values()
                .next()
                .unwrap()
                .children
                .iter()
                .map(|child| child.id)
                .collect::<Vec<_>>(),
            ids
        );
    }

    #[test]
    fn unattested_same_label_gets_no_group_receipt_or_reservation() {
        let mut model = group_store(&["a@fixture"]);
        model
            .group(request(), 1, |members| members.to_vec())
            .unwrap();
        let mut spoof = request();
        spoof.sender = Sender::Unattested("sender@fixture");
        assert_eq!(
            model.group(spoof, 2, |_| panic!("unattested request reached expansion")),
            Err(Error::Unattested)
        );
        assert_eq!(model.groups.len(), 1);
        assert!(model.direct.is_empty());
    }

    #[test]
    fn expiry_starts_at_terminal_or_recovery_boundary() {
        let mut model = group_store(&["a@fixture"]);
        let original = model
            .group(request(), 1, |members| members.to_vec())
            .unwrap();
        let no_expand = |_: &[String]| panic!("replay or expired request must not expand");
        assert_eq!(model.group(request(), 30, no_expand), Ok(original.clone()));
        model
            .groups
            .values_mut()
            .next()
            .unwrap()
            .terminal_or_recovered_at = Some(30);
        assert_eq!(model.group(request(), 39, no_expand), Ok(original));
        assert_eq!(model.group(request(), 40, no_expand), Err(Error::Expired));
        assert_eq!(model.group(request(), 41, no_expand), Err(Error::Expired));
        assert_eq!(model.groups.len(), 1);
        assert_eq!(model.groups.values().next().unwrap().children.len(), 1);
    }

    #[test]
    fn disabled_legacy_unicast_stays_direct_across_toggles() {
        let mut model = Model::default();
        let original = model.direct(request()).unwrap().id;
        let anonymous = Request {
            sender: Sender::Unattested("sender@fixture"),
            submitted: "#oncall",
            ..request()
        };
        let anon_id = model.direct(anonymous).unwrap().id;
        assert_ne!(original, anon_id);
        assert_eq!(
            model.group(request(), 1, |_| panic!("groups disabled")),
            Err(Error::Missing)
        );
        assert!(model.groups.is_empty());

        model.reload(&config(&["a@fixture"])).unwrap();
        let group = model
            .group(request(), 2, |members| members.to_vec())
            .unwrap();
        assert_eq!(model.direct(request()).unwrap().id, original);
        assert_eq!(model.direct(anonymous).unwrap().id, anon_id);
        let new_literal = Request {
            key: "new",
            ..request()
        };
        assert_eq!(model.direct(new_literal), Err(Error::Invalid));
        assert_eq!(model.direct.len(), 2);
        model.config = None;
        assert_eq!(model.direct(request()).unwrap().id, original);
        assert_eq!(model.groups.values().next().unwrap().receipt, group);
        assert_eq!(
            model.group(request(), 3, |_| panic!("groups disabled")),
            Err(Error::Missing)
        );
    }
}
