use super::*;

struct Fx {
    _dir: tempfile::TempDir,
    base: PathBuf,
    conn: Connection,
}

impl Fx {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        Fx {
            _dir: dir,
            base,
            conn,
        }
    }

    fn dir(&self, rel: &str) -> PathBuf {
        let path = self.base.join(rel);
        std::fs::create_dir_all(&path).unwrap();
        path.canonicalize().unwrap()
    }

    /// repo rule on, `den` public, `nix-config` private, label boundary `den-worktrees`.
    fn config(&self) -> Config {
        Config {
            rules: BTreeSet::from([Rule::Repo]),
            public_roots: vec![self.dir("den")],
            private_roots: vec![self.dir("nix-config")],
            label_boundary: Boundary {
                roots: vec![self.dir("den-worktrees")],
                launch_profiles: vec![profile("den-public")],
            },
            name_patterns: vec!["den-*".into(), "genie-support".into()],
            cli_override_boundary: None,
            launch_journal: None,
        }
    }

    fn obs(&self, key: &Key, cwd: &str, name: &str) -> Observation {
        Observation {
            harness: Harness::Claude,
            key: key.clone(),
            tuple: format!("{key:?}"),
            cwd: self.dir(cwd),
            name: name.into(),
            ancestors: vec![(4242, "4242-start".into())],
            position: Some(0),
        }
    }

    fn record(&mut self, config: &Config, key: &Key, cwd: &str, name: &str) {
        let observation = self.obs(key, cwd, name);
        reconcile(&mut self.conn, config, &[observation], 1).unwrap();
    }

    fn verdict(&self, config: &Config, key: &Key) -> Verdict {
        verdict(&self.conn, config, key).unwrap()
    }

    fn cli(&mut self, key: &Key, action: Action, activation: Activation) {
        write_override(
            &mut self.conn,
            key,
            Source::Cli,
            action,
            activation,
            "test-cli",
            2,
        )
        .unwrap();
    }

    fn mc(&mut self, key: &Key, action: Action, activation: Activation) {
        write_override(
            &mut self.conn,
            key,
            Source::Mc,
            action,
            activation,
            "test-mc",
            2,
        )
        .unwrap();
    }

    /// A row written straight into the DB, bypassing `write_override`.
    fn raw(&self, key: &Key, source: &str, action: &str, activation: &str) {
        self.conn
            .execute(
                "INSERT INTO public_overrides(session_id,generation,source,action,activation,at,actor) VALUES (?1,?2,?3,?4,?5,3,'raw')",
                params![key.session_id, key.generation, source, action, activation],
            )
            .unwrap();
    }

    fn reconcile(&mut self, config: &Config, live: &[Observation]) -> Vec<Change> {
        reconcile(&mut self.conn, config, live, 5).unwrap()
    }

    fn releasable(&self, config: &Config, record: &str, key: &Key) -> bool {
        releasable(&self.conn, config, record, std::slice::from_ref(key)).unwrap()
    }
}

fn profile(id: &str) -> LaunchProfile {
    LaunchProfile {
        id: id.into(),
        revision: "r1".into(),
    }
}

fn claude(uuid: &str, pid: u32, start: &str) -> Key {
    let claim = crate::claim::InstanceClaim {
        id: uuid.into(),
        pid,
        proc_start: start.into(),
        suffix: 1,
        released: false,
        created_at: 1_700_000_000,
    };
    Key::new(uuid, claim.reg())
}

const UUID_A: &str = "11111111-1111-4111-8111-111111111111";
const UUID_B: &str = "22222222-2222-4222-8222-222222222222";

const PUBLIC: Verdict = Verdict::Public(Activation::Forward);

#[test]
fn n1_private_root_beats_a_spoofed_label_inside_the_boundary() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    config.rules = BTreeSet::from([Rule::Repo, Rule::Label]);
    // The boundary covers nix-config's parent, so only step 3 keeps this private.
    config.label_boundary.roots = vec![fx.base.clone()];
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "nix-config/sub", "den-spoof");
    assert_eq!(
        fx.verdict(&config, &key),
        Verdict::Private(Why::PrivateRoot),
        "N-1 spoofed label under a private root"
    );
    // Positive control: the same name and boundary outside the private root is public.
    let control = claude(UUID_B, 101, "101-start");
    fx.record(&config, &control, "elsewhere", "den-spoof");
    assert_eq!(fx.verdict(&config, &control), PUBLIC);
}

#[test]
fn n2_label_outside_the_boundary_is_private() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    config.rules = BTreeSet::from([Rule::Repo, Rule::Label]);
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "side-project", "den-x");
    assert_eq!(
        fx.verdict(&config, &key),
        Verdict::Private(Why::NoRule),
        "N-2 label outside the boundary"
    );
    let control = claude(UUID_B, 101, "101-start");
    fx.record(&config, &control, "den-worktrees/w1", "den-x");
    assert_eq!(fx.verdict(&config, &control), PUBLIC);
}

#[test]
fn n3a_cwd_latch_is_private_until_an_exact_force_public() {
    let mut fx = Fx::new();
    let config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "den/a", "den-a");
    assert_eq!(
        fx.verdict(&config, &key),
        PUBLIC,
        "control: repo-public before the latch"
    );
    let moved = fx.obs(&key, "den/b", "den-a");
    fx.reconcile(&config, &[moved]);
    assert_eq!(
        fx.verdict(&config, &key),
        Verdict::Private(Why::Latched),
        "N-3a moved cwd must trip the latch"
    );
    fx.cli(&key, Action::Public, Activation::Forward);
    assert_eq!(
        fx.verdict(&config, &key),
        PUBLIC,
        "N-3a exact force-public wins over the latch"
    );
}

#[test]
fn n3b_force_public_on_an_unrecorded_identity_never_applies() {
    let mut fx = Fx::new();
    let config = fx.config();
    let recorded = claude(UUID_A, 100, "100-start");
    fx.record(&config, &recorded, "nix-config", "nixos");
    // The same UUID and pid, reused with a different proc_start: a different tuple.
    let reused = claude(UUID_A, 100, "999-start");
    let unknown = Key::new(UUID_B, "claude:7:7:7");
    for key in [&reused, &unknown] {
        assert!(matches!(
            write_override(
                &mut fx.conn,
                key,
                Source::Cli,
                Action::Public,
                Activation::Forward,
                "cli",
                2
            ),
            Err(Error::Unrecorded(..))
        ));
        fx.raw(key, "cli", "public", "forward");
        fx.raw(key, "mc", "public", "backfill");
        assert_eq!(
            fx.verdict(&config, key),
            Verdict::Private(Why::Unrecorded),
            "N-3b unrecorded identity"
        );
    }
    assert_eq!(
        fx.verdict(&config, &recorded),
        Verdict::Private(Why::PrivateRoot)
    );
    // Positive control: the recorded tuple's own force-public applies.
    fx.cli(&recorded, Action::Public, Activation::Forward);
    assert_eq!(fx.verdict(&config, &recorded), PUBLIC);
}

#[test]
fn n4_an_override_is_keyed_by_generation_not_name_or_uuid() {
    let mut fx = Fx::new();
    let config = fx.config();
    let reg1 = claude(UUID_A, 100, "100-start");
    let reg2 = claude(UUID_A, 200, "200-start");
    fx.record(&config, &reg1, "side", "den-x");
    fx.cli(&reg1, Action::Public, Activation::Forward);
    fx.record(&config, &reg2, "side", "den-x");
    assert_eq!(fx.verdict(&config, &reg1), PUBLIC);
    assert_eq!(
        fx.verdict(&config, &reg2),
        Verdict::Private(Why::NoRule),
        "N-4 reg2 inherits nothing"
    );
}

#[test]
fn n8_force_public_wins_over_private_roots_but_a_label_does_not() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    config.rules = BTreeSet::from([Rule::Repo, Rule::Label]);
    config.label_boundary.roots = vec![fx.base.clone()];
    let first = claude(UUID_A, 100, "100-start");
    let second = claude(UUID_B, 200, "200-start");
    fx.record(&config, &first, "nix-config", "nixos");
    fx.record(&config, &second, "nix-config/w", "den-y");
    fx.cli(&first, Action::Public, Activation::Forward);
    assert_eq!(
        fx.verdict(&config, &first),
        PUBLIC,
        "N-8 exact force-public wins"
    );
    assert_eq!(
        fx.verdict(&config, &second),
        Verdict::Private(Why::PrivateRoot),
        "N-8 label inside a private root"
    );
}

#[test]
fn n9_cli_rule_off_publishes_with_attribution() {
    let mut fx = Fx::new();
    let config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "nix-config", "nixos");
    let actor = cli_actor();
    write_override(
        &mut fx.conn,
        &key,
        Source::Cli,
        Action::Public,
        Activation::Forward,
        &actor,
        2,
    )
    .unwrap();
    assert_eq!(fx.verdict(&config, &key), PUBLIC);
    let (source, recorded): (String, String) = fx
        .conn
        .query_row("SELECT source,actor FROM public_overrides", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(source, "cli");
    let recorded: serde_json::Value = serde_json::from_str(&recorded).unwrap();
    assert_eq!(recorded["pid"], std::process::id());
    assert!(recorded["uid"].is_u64() && recorded["exe"].is_string());
}

#[test]
fn n9_cli_rule_on_ignores_cli_rows_outside_and_honours_mc() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    config.cli_override_boundary = Some(Boundary {
        roots: vec![fx.dir("den")],
        launch_profiles: vec![],
    });
    let cli_key = claude(UUID_A, 100, "100-start");
    let raw_key = claude(UUID_A, 101, "101-start");
    let mc_key = claude(UUID_A, 102, "102-start");
    let inside = claude(UUID_B, 103, "103-start");
    for key in [&cli_key, &raw_key, &mc_key] {
        fx.record(&config, key, "nix-config", "nixos");
    }
    fx.record(&config, &inside, "den/x", "den-x");
    fx.cli(&cli_key, Action::Public, Activation::Forward);
    fx.raw(&raw_key, "cli", "public", "backfill");
    fx.mc(&mc_key, Action::Public, Activation::Forward);
    assert_eq!(
        fx.verdict(&config, &raw_key),
        Verdict::Private(Why::PrivateRoot),
        "N-9 DB-written cli row outside the boundary"
    );
    assert_eq!(
        fx.verdict(&config, &cli_key),
        Verdict::Private(Why::PrivateRoot),
        "N-9 cli row outside the boundary"
    );
    assert_eq!(
        fx.verdict(&config, &mc_key),
        PUBLIC,
        "N-9 MC row is not limited"
    );
    // Positive control: a CLI backfill inside the boundary is honoured.
    fx.cli(&inside, Action::Public, Activation::Backfill);
    assert_eq!(
        fx.verdict(&config, &inside),
        Verdict::Public(Activation::Backfill)
    );
    // Force-private from the CLI is always honoured, outside the boundary too.
    fx.cli(&mc_key, Action::Private, Activation::Forward);
    assert_eq!(
        fx.verdict(&config, &mc_key),
        Verdict::Private(Why::ForcePrivate)
    );
}

#[test]
fn n9_rejected_cli_backfill_does_not_widen_a_forward_share() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    config.cli_override_boundary = Some(Boundary {
        roots: vec![fx.dir("den")],
        launch_profiles: vec![],
    });
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "nix-config", "nixos");
    // A record exchanged before the generation was public carries no stamp.
    assert_eq!(
        stamp(&fx.conn, "early", std::slice::from_ref(&key)).unwrap(),
        0
    );
    fx.mc(&key, Action::Public, Activation::Forward);
    fx.cli(&key, Action::Public, Activation::Backfill);
    assert_eq!(
        fx.verdict(&config, &key),
        PUBLIC,
        "N-9 rejected cli backfill widened the share"
    );
    assert!(
        !fx.releasable(&config, "early", &key),
        "N-9 rejected cli backfill released history"
    );
    // Control: without the rule the same CLI backfill applies and releases history.
    config.cli_override_boundary = None;
    assert_eq!(
        fx.verdict(&config, &key),
        Verdict::Public(Activation::Backfill)
    );
    assert!(fx.releasable(&config, "early", &key));
}

#[test]
fn n9_force_private_from_either_source_wins_and_clear_is_per_source() {
    let mut fx = Fx::new();
    let config = fx.config();
    let a = claude(UUID_A, 100, "100-start");
    let b = claude(UUID_A, 101, "101-start");
    fx.record(&config, &a, "side", "x");
    fx.record(&config, &b, "side", "x");
    fx.cli(&a, Action::Public, Activation::Forward);
    fx.mc(&a, Action::Private, Activation::Forward);
    fx.mc(&b, Action::Public, Activation::Forward);
    fx.cli(&b, Action::Private, Activation::Forward);
    assert_eq!(
        fx.verdict(&config, &a),
        Verdict::Private(Why::ForcePrivate),
        "N-9 MC force-private beats CLI force-public"
    );
    assert_eq!(
        fx.verdict(&config, &b),
        Verdict::Private(Why::ForcePrivate),
        "N-9 CLI force-private beats MC force-public"
    );
    // `clear` from MC removes only MC's force-private; the CLI's force-public stands.
    fx.mc(&a, Action::Clear, Activation::Forward);
    assert_eq!(
        fx.verdict(&config, &a),
        PUBLIC,
        "N-9 MC clear left the CLI override"
    );
    // `clear` from the CLI removes only the CLI's force-private; MC's force-public stands.
    fx.cli(&b, Action::Clear, Activation::Forward);
    assert_eq!(
        fx.verdict(&config, &b),
        PUBLIC,
        "N-9 CLI clear left the MC override"
    );
    fx.mc(&b, Action::Clear, Activation::Forward);
    assert_eq!(fx.verdict(&config, &b), Verdict::Private(Why::NoRule));
}

fn journal(fx: &Fx, rows: &[(&str, u32, &str)]) -> PathBuf {
    let path = fx.base.join("executor.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE public_launch_records(profile_id TEXT NOT NULL,profile_revision TEXT NOT NULL,pid INTEGER NOT NULL,proc_start TEXT NOT NULL)")
        .unwrap();
    for (id, pid, start) in rows {
        db.execute(
            "INSERT INTO public_launch_records VALUES (?1,'r1',?2,?3)",
            params![id, pid, start],
        )
        .unwrap();
    }
    path
}

#[test]
fn n11_profile_launch_under_tmux_joins_on_a_recorded_ancestor() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    config.rules = BTreeSet::from([Rule::Label]);
    // The executor launched pid 10 (systemd-run); tmux forked 20; Claude is 30.
    config.launch_journal = Some(journal(
        &fx,
        &[("den-public", 10, "s10"), ("other", 20, "s20x")],
    ));
    let chain = vec![
        (30, "s30".to_string()),
        (20, "s20".to_string()),
        (10, "s10".to_string()),
        (1, "s1".to_string()),
    ];
    let key = claude(UUID_A, 30, "s30");
    let mut observation = fx.obs(&key, "side", "den-x");
    observation.ancestors = chain.clone();
    fx.reconcile(&config, &[observation]);
    assert_eq!(
        fx.verdict(&config, &key),
        PUBLIC,
        "N-11 launch record on an ancestor"
    );
    // Control: the same chain with the launch pid's start reused is not the launch.
    let other = claude(UUID_B, 31, "s31");
    let mut observation = fx.obs(&other, "side", "den-x");
    observation.ancestors = vec![(31, "s31".into()), (10, "s10-reused".into())];
    fx.reconcile(&config, &[observation]);
    assert_eq!(fx.verdict(&config, &other), Verdict::Private(Why::NoRule));
}

#[test]
fn n11_unreadable_launch_journal_reads_unavailable_not_empty() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    config.rules = BTreeSet::from([Rule::Label]);
    config.launch_journal = Some(fx.base.join("missing.sqlite"));
    let key = claude(UUID_A, 30, "s30");
    fx.record(&config, &key, "side", "den-x");
    let generation = load_generation(&fx.conn, &key).unwrap().unwrap();
    assert_eq!(
        generation.launch_join, "unavailable",
        "N-11 unreadable journal must not read as no launch"
    );
    assert_eq!(fx.verdict(&config, &key), Verdict::Private(Why::NoRule));
    // Once the journal is readable the next attestation joins on the recorded chain.
    let mut observation = fx.obs(&key, "side", "den-x");
    config.launch_journal = Some(journal(&fx, &[("den-public", 4242, "4242-start")]));
    observation.ancestors.clear();
    fx.reconcile(&config, &[observation]);
    let generation = load_generation(&fx.conn, &key).unwrap().unwrap();
    assert_eq!(generation.launch_join, "ok");
    assert_eq!(fx.verdict(&config, &key), PUBLIC);
}

#[cfg(target_os = "linux")]
#[test]
fn n11_live_ancestry_records_the_chain_above_the_harness_process() {
    let chain: Vec<_> = crate::process::Ancestry::new(Path::new("/proc"), std::process::id())
        .take(MAX_ANCESTORS)
        .collect();
    assert_eq!(chain.first().map(|(pid, _)| *pid), Some(std::process::id()));
    let parent = std::os::unix::process::parent_id();
    assert!(chain.iter().any(|(pid, _)| *pid == parent), "{chain:?}");
}

#[test]
fn s3c_republication_resurrects_nothing_and_reveals_no_gap() {
    let mut fx = Fx::new();
    let config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "den", "den-a");
    assert_eq!(
        stamp(&fx.conn, "interval-1", std::slice::from_ref(&key)).unwrap(),
        1
    );
    fx.cli(&key, Action::Private, Activation::Forward);
    assert_eq!(
        stamp(&fx.conn, "gap", std::slice::from_ref(&key)).unwrap(),
        0,
        "S-3c gap record stamped"
    );
    fx.cli(&key, Action::Clear, Activation::Forward);
    let changes = fx.reconcile(&config, &[]);
    assert_eq!(changes, vec![Change::Opened(key.clone(), 2)]);
    assert_eq!(
        stamp(&fx.conn, "interval-3", std::slice::from_ref(&key)).unwrap(),
        1
    );
    assert!(
        !fx.releasable(&config, "interval-1", &key),
        "S-3c interval-1 record resurrected"
    );
    assert!(
        !fx.releasable(&config, "gap", &key),
        "S-3c gap record revealed"
    );
    assert!(
        fx.releasable(&config, "interval-3", &key),
        "S-3c interval-3 record withheld"
    );
}

#[test]
fn s3d_unrelated_config_edit_keeps_the_interval_open() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "den", "den-a");
    stamp(&fx.conn, "r1", std::slice::from_ref(&key)).unwrap();
    let before = epoch(&fx.conn).unwrap();
    config.private_roots.push(fx.dir("unrelated"));
    assert_eq!(
        fx.reconcile(&config, &[]),
        vec![],
        "S-3d unrelated edit closed the interval"
    );
    assert!(
        epoch(&fx.conn).unwrap() > before,
        "control: the edit bumped the epoch"
    );
    assert!(
        fx.releasable(&config, "r1", &key),
        "S-3d record withheld after an unrelated edit"
    );
}

#[test]
fn s3e_a_page_fetched_before_a_close_is_not_released() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "den", "den-a");
    stamp(&fx.conn, "r1", std::slice::from_ref(&key)).unwrap();
    let held = Held::fetch(&fx.conn, &config, "r1", std::slice::from_ref(&key))
        .unwrap()
        .expect("control: fetched while open");
    let control = held.clone();
    assert!(control.release(&fx.conn, &config).unwrap());
    config.public_roots.clear();
    assert_eq!(
        fx.reconcile(&config, &[]),
        vec![Change::Closed(key.clone())]
    );
    assert!(
        !held.release(&fx.conn, &config).unwrap(),
        "S-3e fetched page released after the close"
    );
}

#[test]
fn s8_an_ended_generation_keeps_its_verdict_and_force_private_still_withdraws() {
    let mut fx = Fx::new();
    let config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "den", "den-a");
    stamp(&fx.conn, "r1", std::slice::from_ref(&key)).unwrap();
    // The process has ended: no observation names it any more.
    assert_eq!(
        fx.reconcile(&config, &[]),
        vec![],
        "S-8 ended generation lost its interval"
    );
    assert_eq!(fx.verdict(&config, &key), PUBLIC);
    assert!(fx.releasable(&config, "r1", &key));
    // An ended generation with retained records accepts an override.
    fx.mc(&key, Action::Private, Activation::Forward);
    assert!(
        !fx.releasable(&config, "r1", &key),
        "S-8 force-private did not withdraw"
    );
}

#[test]
fn absent_rules_and_unknown_fields() {
    let config: Config = serde_json::from_str(r#"{"public_roots":["/x"]}"#).unwrap();
    assert_eq!(config.rules, BTreeSet::from([Rule::Repo]));
    assert!(serde_json::from_str::<Config>(r#"{"rules":["explicit"]}"#).is_err());
    assert!(serde_json::from_str::<Config>(r#"{"publish":true}"#).is_err());
    let relative: Config = serde_json::from_str(r#"{"public_roots":["den"]}"#).unwrap();
    assert!(relative.validate().is_err());
    let pattern: Config = serde_json::from_str(r#"{"name_patterns":["den/../*"]}"#).unwrap();
    assert!(pattern.validate().is_err());
    assert!(glob("den-*", "den-ag-design-1") && !glob("den-*", "xden-1") && glob("a*b*c", "aXbYc"));
}
