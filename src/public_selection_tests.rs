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
            public_read_slots: DEFAULT_PUBLIC_READ_SLOTS,
            public_reads_per_minute: DEFAULT_PUBLIC_READS_PER_MINUTE,
        }
    }

    fn obs(&self, key: &Key, cwd: &str, name: &str) -> Observation {
        let pid = std::process::id();
        let live = Path::new(crate::process::LIVE_PROC_ROOT);
        Observation {
            harness: Harness::Claude,
            key: key.clone(),
            tuple: format!("{key:?}"),
            cwd: self.dir(cwd),
            name: name.into(),
            ancestors: vec![(4242, "4242-start".into())],
            position: Some(0),
            pid: Some(pid),
            proc_start: crate::process::starttime(live, pid).ok(),
            boot_id: crate::process_identity::launch_boot_id(),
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
    db.execute_batch("CREATE TABLE public_launch_records(profile_id TEXT NOT NULL,profile_revision TEXT NOT NULL,pid INTEGER NOT NULL,proc_start TEXT NOT NULL,boot_id TEXT NOT NULL)")
        .unwrap();
    for (id, pid, start) in rows {
        db.execute(
            "INSERT INTO public_launch_records VALUES (?1,'r1',?2,?3,?4)",
            params![
                id,
                pid,
                start,
                crate::process_identity::launch_boot_id().unwrap()
            ],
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
    assert!(glob("den-*", "den-example-1") && !glob("den-*", "xden-1") && glob("a*b*c", "aXbYc"));
}

// Gate probes P1-P8, F1 and F2 (PR 489 review).

#[test]
fn gate489_p1_nested_private_root_inside_public_root() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    config.private_roots.push(fx.dir("den/secret"));
    let inner = claude(UUID_A, 100, "100-start");
    fx.record(&config, &inner, "den/secret/x", "den-a");
    let outer = claude(UUID_B, 101, "101-start");
    fx.record(&config, &outer, "den/open", "den-a");
    eprintln!(
        "P1 inner={:?} outer={:?}",
        fx.verdict(&config, &inner),
        fx.verdict(&config, &outer)
    );
    assert_eq!(
        fx.verdict(&config, &inner),
        Verdict::Private(Why::PrivateRoot),
        "GATE489-P1 private root under a public root"
    );
    assert_eq!(fx.verdict(&config, &outer), PUBLIC, "GATE489-P1 control");
}

#[test]
fn gate489_p2_public_root_inside_private_root() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    config.private_roots = vec![fx.dir("p")];
    config.public_roots = vec![fx.dir("p/den")];
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "p/den/x", "den-a");
    eprintln!("P2 {:?}", fx.verdict(&config, &key));
    assert_eq!(
        fx.verdict(&config, &key),
        Verdict::Private(Why::PrivateRoot),
        "GATE489-P2 public root under a private root"
    );
}

#[test]
fn gate489_p3_rules_select_the_rules() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "den/x", "nomatch");
    assert_eq!(
        fx.verdict(&config, &key),
        PUBLIC,
        "GATE489-P3 control: repo on"
    );
    config.rules = BTreeSet::from([Rule::Label]);
    assert_eq!(
        fx.verdict(&config, &key),
        Verdict::Private(Why::NoRule),
        "GATE489-P3 repo off must not match public_roots"
    );
    config.rules = BTreeSet::new();
    assert_eq!(
        fx.verdict(&config, &key),
        Verdict::Private(Why::NoRule),
        "GATE489-P3 explicit-only"
    );
    fx.cli(&key, Action::Public, Activation::Forward);
    assert_eq!(
        fx.verdict(&config, &key),
        PUBLIC,
        "GATE489-P3 explicit-only force-public"
    );
}

#[test]
fn gate489_p4_containment_is_component_wise() {
    let mut fx = Fx::new();
    let config = fx.config();
    // den-worktrees shares the byte prefix "den" with the public root but is not under it.
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "den-worktrees/w", "nomatch");
    eprintln!("P4 {:?}", fx.verdict(&config, &key));
    assert_eq!(
        fx.verdict(&config, &key),
        Verdict::Private(Why::NoRule),
        "GATE489-P4 sibling prefix matched a root"
    );
}

#[test]
fn gate489_p5_latch_is_sticky_and_force_private_beats_force_public_on_a_latched_generation() {
    let mut fx = Fx::new();
    let config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "den/a", "den-a");
    assert_eq!(fx.verdict(&config, &key), PUBLIC, "GATE489-P5 control");
    let moved = fx.obs(&key, "den/b", "den-a");
    fx.reconcile(&config, &[moved]);
    let back = fx.obs(&key, "den/a", "den-a");
    fx.reconcile(&config, &[back]);
    assert_eq!(
        fx.verdict(&config, &key),
        Verdict::Private(Why::Latched),
        "GATE489-P5 latch reset on return"
    );
    fx.mc(&key, Action::Public, Activation::Backfill);
    assert_eq!(
        fx.verdict(&config, &key),
        Verdict::Public(Activation::Backfill),
        "GATE489-P5 force-public over latch"
    );
    fx.cli(&key, Action::Private, Activation::Forward);
    assert_eq!(
        fx.verdict(&config, &key),
        Verdict::Private(Why::ForcePrivate),
        "GATE489-P5 force-private over force-public"
    );
}

#[test]
fn gate489_p6_override_identity_is_the_exact_pair() {
    let mut fx = Fx::new();
    let config = fx.config();
    let a = claude(UUID_A, 100, "100-start");
    fx.record(&config, &a, "side", "x");
    for key in [
        Key::new(UUID_A, ""),
        Key::new(UUID_A, UUID_A),
        Key::new(UUID_B, a.generation.clone()),
        Key::new("", a.generation.clone()),
    ] {
        let r = write_override(
            &mut fx.conn,
            &key,
            Source::Cli,
            Action::Public,
            Activation::Forward,
            "cli",
            2,
        );
        assert!(
            matches!(r, Err(Error::Unrecorded(..))),
            "GATE489-P6 {key:?} accepted"
        );
    }
    assert_eq!(fx.verdict(&config, &a), Verdict::Private(Why::NoRule));
    fx.cli(&a, Action::Public, Activation::Forward);
    assert_eq!(fx.verdict(&config, &a), PUBLIC, "GATE489-P6 control");
}

#[test]
fn gate489_p7_epoch_and_position() {
    let mut fx = Fx::new();
    let config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    let mut o = fx.obs(&key, "den/x", "den-a");
    o.position = Some(77);
    fx.reconcile(&config, &[o]);
    assert_eq!(
        activation_position(&fx.conn, &key).unwrap(),
        Some(77),
        "GATE489-P7 activation position not recorded"
    );
    let before = epoch(&fx.conn).unwrap();
    fx.cli(&key, Action::Public, Activation::Forward);
    assert!(
        epoch(&fx.conn).unwrap() > before,
        "GATE489-P7 override did not bump the epoch"
    );
}

#[test]
fn gate489_p8_journal_without_the_table_is_unavailable() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    config.rules = BTreeSet::from([Rule::Label]);
    let path = fx.base.join("empty.sqlite");
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE other(x)")
        .unwrap();
    config.launch_journal = Some(path);
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "side", "den-x");
    let g = load_generation(&fx.conn, &key).unwrap().unwrap();
    assert_eq!(g.launch_join, "unavailable", "GATE489-P8");
    assert_eq!(fx.verdict(&config, &key), Verdict::Private(Why::NoRule));
}

/// FINDING probe: a record captured after `clear` made the verdict private, before the next
/// reconcile, is stamped with the still-open interval and released after a fresh force-public.
#[test]
fn gate489_f1_gap_after_clear_is_never_releasable() {
    let mut fx = Fx::new();
    let config = fx.config();
    // Arm A: clear then set-public with no reconcile between.
    let a = claude(UUID_A, 100, "100-start");
    fx.record(&config, &a, "nix-config", "nixos");
    fx.cli(&a, Action::Public, Activation::Forward);
    fx.reconcile(&config, &[]);
    fx.cli(&a, Action::Clear, Activation::Forward);
    let gap_verdict_a = fx.verdict(&config, &a);
    let stamped_a = stamp(&fx.conn, "gap-a", std::slice::from_ref(&a)).unwrap();
    fx.cli(&a, Action::Public, Activation::Forward);
    let released_a = fx.releasable(&config, "gap-a", &a);
    // Arm B (control): the same, with a reconcile inside the gap.
    let b = claude(UUID_B, 200, "200-start");
    fx.record(&config, &b, "nix-config", "nixos");
    fx.cli(&b, Action::Public, Activation::Forward);
    fx.reconcile(&config, &[]);
    fx.cli(&b, Action::Clear, Activation::Forward);
    fx.reconcile(&config, &[]);
    let stamped_b = stamp(&fx.conn, "gap-b", std::slice::from_ref(&b)).unwrap();
    fx.cli(&b, Action::Public, Activation::Forward);
    fx.reconcile(&config, &[]);
    let released_b = fx.releasable(&config, "gap-b", &b);
    eprintln!("F1 armA gap_verdict={gap_verdict_a:?} stamped={stamped_a} released={released_a}; armB stamped={stamped_b} released={released_b}");
    assert_eq!(
        gap_verdict_a,
        Verdict::Private(Why::PrivateRoot),
        "GATE489-F1 control: the gap is private"
    );
    assert!(!released_b, "GATE489-F1 control arm B released");
    assert!(!released_a, "GATE489-F1 gap record released (arm A)");
}

/// FINDING probe: removing the selection config (serve without --public-selection-config) runs
/// no reconcile, so open intervals stay open; on re-enable, interval-1 and removal-period records
/// are released.
#[test]
fn gate489_f2_config_removal_is_a_private_period() {
    let mut fx = Fx::new();
    let config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "den", "den-a");
    stamp(&fx.conn, "before", std::slice::from_ref(&key)).unwrap();
    // Config absent: every verdict is private (spec §2.2 "An absent block means nothing is
    // public"). Serve runs no reconcile; at start it calls `disable`, as `xmsg serve` does.
    disable(&fx.conn, 3).unwrap();
    let during = stamp(&fx.conn, "during", std::slice::from_ref(&key)).unwrap();
    // Re-enabled.
    let changes = fx.reconcile(&config, &[]);
    let (before, during_released) = (
        fx.releasable(&config, "before", &key),
        fx.releasable(&config, "during", &key),
    );
    // Control arm: the same sequence where the private period is a config that selects nothing.
    let other = claude(UUID_B, 200, "200-start");
    fx.record(&config, &other, "den", "den-b");
    stamp(&fx.conn, "before-b", std::slice::from_ref(&other)).unwrap();
    let mut nothing = config.clone();
    nothing.public_roots.clear();
    fx.reconcile(&nothing, &[]);
    fx.reconcile(&config, &[]);
    let control = fx.releasable(&config, "before-b", &other);
    eprintln!("F2 removal: stamped_during={during} changes={changes:?} before={before} during={during_released}; control(before-b)={control}");
    assert!(!control, "GATE489-F2 control arm released");
    assert!(
        !before && !during_released,
        "GATE489-F2 resurrection across a config removal"
    );
}

/// A node with a fake proc root: `(pid, start, ppid, cwd)` per process, the Claude sessions
/// file per `(uuid, pid, start, cwd)`, and an active claim per sessions entry.
fn observed_node(
    dir: &Path,
    procs: &[(u32, &str, u32, &Path)],
    sessions: &[(&str, u32, &str, &Path)],
) -> std::sync::Arc<crate::fed::FedState> {
    use std::sync::{atomic::AtomicU64, Arc, Mutex};
    let proc_root = dir.join("proc");
    for (pid, start, ppid, cwd) in procs {
        let entry = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&entry).unwrap();
        let mut fields = vec!["S".to_string(), ppid.to_string()];
        fields.extend(std::iter::repeat_n("0".to_string(), 17));
        fields.push(start.to_string());
        std::fs::write(
            entry.join("stat"),
            format!("{pid} (claude) {}", fields.join(" ")),
        )
        .unwrap();
        std::os::unix::fs::symlink(cwd, entry.join("cwd")).unwrap();
    }
    let sessions_dir = dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).unwrap();
    let conn = Connection::open(dir.join("xmsg.db")).unwrap();
    crate::storage::init_db(&conn).unwrap();
    for (uuid, pid, start, cwd) in sessions {
        let entry = serde_json::json!({
            "pid": pid, "sessionId": uuid, "name": "den-a", "cwd": cwd, "status": "idle",
            "kind": "interactive", "startedAt": 1, "updatedAt": 1, "procStart": start,
            "messagingSocketPath": dir.join("msg").join(format!("{pid}.sock")),
        });
        std::fs::write(sessions_dir.join(format!("{pid}.json")), entry.to_string()).unwrap();
        conn.execute(
            "INSERT INTO instance_claims (id, pid, proc_start, suffix, released, created_at) VALUES (?1, ?2, ?3, 1, 0, 1700000000)",
            params![uuid, pid, start],
        )
        .unwrap();
    }
    let agy_config = crate::agy::AgyConfig {
        proc_root,
        ..Default::default()
    };
    Arc::new(crate::fed::FedState {
        discovery: Default::default(),
        node_name: "node-a".into(),
        peers: Arc::new(crate::fed::PeersMap::empty()).into(),
        cert_der: Vec::new(),
        cert_chain_der: Vec::new(),
        key_der: Vec::new(),
        rate_limiter: Arc::new(crate::fed::RateLimiter::new(60, 20)),
        db: Arc::new(Mutex::new(conn)),
        sessions_dirs: vec![sessions_dir],
        agy_config,
        agy_store: crate::agy::new_agy_store(),
        pi_store: crate::pi::new_pi_store(),
        pi_notify_tx: tokio::sync::broadcast::channel(16).0,
        svc_store: crate::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        notify_tx: tokio::sync::broadcast::channel(16).0,
        max_body: 65536,
        max_attachment_bytes: 8 * 1024 * 1024,
        is_leaf: false,
        leaf_principal: None,
        outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
        dynamic_tls: Default::default(),
        reply_ttl: std::time::Duration::from_secs(3600),
        list_queries: Default::default(),
        plugin_snapshot_cache: Default::default(),
    })
}

#[test]
fn observe_keys_claude_by_generation_and_requires_the_sessions_cwd() {
    let fx = Fx::new();
    let (work, elsewhere) = (fx.dir("den/work"), fx.dir("side"));
    // 30 is the Claude process; 20 its parent (tmux); 31 a Claude whose process cwd differs
    // from the cwd its sessions file reports.
    let fs = observed_node(
        &fx.base,
        &[
            (30, "3000", 20, &work),
            (20, "2000", 1, &work),
            (31, "3100", 20, &elsewhere),
        ],
        &[(UUID_A, 30, "3000", &work), (UUID_B, 31, "3100", &work)],
    );
    let observations = observe(&fs);
    let keys: Vec<_> = observations.iter().map(|o| o.key.clone()).collect();
    assert_eq!(
        keys,
        vec![claude(UUID_A, 30, "3000")],
        "observe() must key Claude by (uuid, reg) and drop a sessions-cwd mismatch"
    );
    let observed = &observations[0];
    assert_eq!(observed.cwd, work);
    assert_eq!(
        observed.ancestors,
        vec![(30, "3000".to_string()), (20, "2000".to_string())],
        "the recorded chain starts at the claim pid"
    );
}

#[test]
fn gate531_observe_writes_boot_id_and_claude_proc_start() {
    let fx = Fx::new();
    let work = fx.dir("den/work");
    let fs = observed_node(
        &fx.base,
        &[(30, "3000", 1, &work)],
        &[(UUID_A, 30, "3000", &work)],
    );
    std::fs::create_dir_all(fs.agy_config.proc_root.join("sys/kernel/random")).unwrap();
    std::fs::write(
        fs.agy_config.proc_root.join("sys/kernel/random/boot_id"),
        "obs-boot-1\n",
    )
    .unwrap();
    let observations = observe(&fs);
    assert_eq!(observations.len(), 1);
    let observed = &observations[0];
    assert_eq!(observed.pid, Some(30));
    assert_eq!(observed.boot_id.as_deref(), Some("obs-boot-1"));
    assert_eq!(
        observed.proc_start,
        crate::process::starttime(&fs.agy_config.proc_root, 30).ok()
    );
    #[cfg(target_os = "linux")]
    assert_eq!(observed.proc_start.as_deref(), Some("3000"));
}

#[test]
fn clear_that_leaves_the_generation_private_closes_its_interval() {
    let mut fx = Fx::new();
    let config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "nix-config", "nixos");
    fx.cli(&key, Action::Public, Activation::Forward);
    fx.reconcile(&config, &[]);
    assert!(
        open_interval(&fx.conn, &key).unwrap().is_some(),
        "control: public and open"
    );
    fx.cli(&key, Action::Clear, Activation::Forward);
    assert_eq!(
        open_interval(&fx.conn, &key).unwrap(),
        None,
        "C1 clear to a private verdict left the interval open"
    );
}

#[test]
fn stamp_refuses_a_generation_whose_verdict_is_private() {
    let mut fx = Fx::new();
    let config = fx.config();
    let key = claude(UUID_A, 100, "100-start");
    fx.record(&config, &key, "den", "den-a");
    assert!(
        open_interval(&fx.conn, &key).unwrap().is_some(),
        "control: public and open"
    );
    // A row written straight into the DB (same-UID) closes nothing until the next reconcile.
    fx.raw(&key, "mc", "private", "forward");
    assert_eq!(
        stamp(&fx.conn, "r1", std::slice::from_ref(&key)).unwrap(),
        0,
        "C1 stamp ignored a private verdict"
    );
}

#[test]
fn an_old_boot_launch_cannot_publish_a_matching_process() {
    let mut fx = Fx::new();
    let mut config = fx.config();
    config.rules = BTreeSet::from([Rule::Label]);
    let path = journal(&fx, &[("den-public", 10, "same-start")]);
    let db = Connection::open(&path).unwrap();
    db.execute_batch("UPDATE public_launch_records SET boot_id='previous-boot'")
        .unwrap();
    config.launch_journal = Some(path);
    let key = claude(UUID_A, 10, "same-start");
    let mut observation = fx.obs(&key, "side", "den-x");
    observation.ancestors = vec![(10, "same-start".into())];
    fx.reconcile(&config, &[observation]);
    assert_eq!(fx.verdict(&config, &key), Verdict::Private(Why::NoRule));
}

#[test]
fn override_status_preserves_generation_and_decisive_source() {
    let mut fx = Fx::new();
    let cfg = fx.config();
    let first = Key::new("session", "claim-1");
    let second = Key::new("session", "claim-2");
    assert!(override_status(&fx.conn, "session", None)
        .unwrap()
        .is_none());
    fx.record(&cfg, &first, "den", "first");
    assert!(override_status(&fx.conn, "session", Some(&second))
        .unwrap()
        .is_none());
    fx.record(&cfg, &second, "den", "second");
    assert!(override_status(&fx.conn, "session", None)
        .unwrap()
        .is_none());
    fx.cli(&second, Action::Private, Activation::Forward);
    fx.mc(&second, Action::Public, Activation::Backfill);
    let status = override_status(&fx.conn, "session", Some(&second))
        .unwrap()
        .unwrap();
    assert_eq!(status.key, second);
    assert_eq!(status.verdict, Verdict::Private(Why::ForcePrivate));
    assert_eq!(status.source, VerdictSource::Cli);
    fx.cli(&second, Action::Clear, Activation::Forward);
    let status = override_status(&fx.conn, "session", Some(&second))
        .unwrap()
        .unwrap();
    assert_eq!(status.verdict, Verdict::Public(Activation::Backfill));
    assert_eq!(status.source, VerdictSource::Mc);
}

#[test]
fn sharing_ignores_mutable_routing_labels_even_under_a_wildcard() {
    let mut fx = Fx::new();
    use crate::labels::writes::{set, Authority, Target};
    let mut config = fx.config();
    config.rules = BTreeSet::from([Rule::Label]);
    config.name_patterns.push("*".into());
    let work = fx.dir("den-worktrees/test");
    let fs = observed_node(
        &fx.base,
        &[(100, "100", 1, &work)],
        &[(UUID_A, 100, "100", &work)],
    );
    let key = claude(UUID_A, 100, "100");
    let mut state = crate::labels::tests::test_app_state();
    state.db = fs.db.clone();
    let caller = crate::registry::Session {
        session_id: UUID_A.into(),
        pid: 100,
        harness: "claude".into(),
        name: None,
        cwd: work.display().to_string(),
        status: "idle".into(),
        kind: "interactive".into(),
        entrypoint: None,
        version: None,
        started_at: 1,
        updated_at: 1,
        registered: Some(true),
    };
    let target = || Target {
        session: &caller,
        registration: &key.generation,
        codex_owner: None,
    };
    crate::labels::register(
        &fs.db.lock().unwrap(),
        "claude",
        UUID_A,
        &key.generation,
        None,
        work.to_str(),
    )
    .unwrap();
    let receipt = set(
        &state,
        target(),
        Authority::WholeSession { expected: None },
        "agent",
        "den-public",
    )
    .unwrap();
    let mut shared = || {
        let observations = observe(&fs);
        assert_eq!(observations.len(), 1);
        reconcile(&mut fx.conn, &config, &observations, 1).unwrap();
        fx.verdict(&config, &key) == PUBLIC
    };
    assert!(!shared(), "self label matched a sharing pattern");
    set(
        &state,
        target(),
        Authority::Owner {
            principal: "human",
            expected: receipt.revision as u64,
        },
        "owner",
        "den-public",
    )
    .unwrap();
    assert!(shared(), "same spelling, now explicitly selected by owner");
    for source in ["inherited", "cwd", "legacy", "launch"] {
        fs.db
            .lock()
            .unwrap()
            .execute("UPDATE label_pins SET source=?", [source])
            .unwrap();
        assert_eq!(shared(), source == "launch", "{source}");
    }
    fs.db
        .lock()
        .unwrap()
        .execute("UPDATE label_pins SET witness='replaced'", [])
        .unwrap();
    assert!(!shared());
}
