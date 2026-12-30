use clap::Args;
use serde_json::{json, Value};
use std::io::{self, Read};
use std::path::PathBuf;
use std::time::Duration;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Args, Debug)]
pub struct Options {
    /// HTTP Unix socket (defaults to the daemon's runtime directory)
    #[arg(long, env = "XMSG_HTTP_SOCK")]
    http_sock: Option<PathBuf>,
    /// Print the server's JSON response on one line
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
pub struct ListArgs {
    #[command(flatten)]
    options: Options,
    /// Query only this node
    #[arg(long)]
    node: Option<String>,
    #[arg(long, value_parser = ["service", "instance", "subagent"])]
    kind: Option<String>,
    #[arg(long, value_parser = ["live", "inactive"])]
    status: Option<String>,
    /// Only live whole instances carrying this exact tag
    #[arg(long)]
    tag: Option<String>,
    /// Maximum recipients after filtering (newest first)
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u16).range(1..=500))]
    limit: u16,
}

#[derive(Args, Debug)]
pub struct LabelArgs {
    /// Agent socket for the calling session
    #[arg(long, global = true, env = "XMSG_AGENT_SOCK")]
    agent_sock: Option<PathBuf>,
    /// Print the response on one line
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    action: LabelAction,
}

#[derive(clap::Subcommand, Debug)]
enum LabelAction {
    /// Show the calling session's label, source and revision
    Show,
    /// Set a reusable label on the calling session
    Set {
        label: String,
        /// Refuse unless the current revision matches
        #[arg(long)]
        if_revision: Option<u64>,
        /// Owner control requires a separately authenticated channel
        #[arg(long, requires = "if_revision", value_name = "ID@NODE")]
        session: Option<String>,
    },
}

pub fn label(args: LabelArgs) -> Result<()> {
    let response = match args.action {
        LabelAction::Set {
            session: Some(_), ..
        } => json!({
            "status":"error", "error":"unsupported",
            "detail":"No authenticated owner control channel is available."
        }),
        action => {
            let socket = match args.agent_sock {
                Some(path) => path,
                None => xmsg::agent::default_agent_sock_path()?,
            };
            let id = ulid::Ulid::new().to_string();
            let write = match &action {
                LabelAction::Show => None,
                LabelAction::Set {
                    label, if_revision, ..
                } => Some((label.as_str(), *if_revision, id.as_str())),
            };
            xmsg::mcp::label::request(&socket, &Default::default(), write)
        }
    };
    if args.json {
        print_json(&response, true)?;
    }
    if response["status"] != "ok" {
        return Err(format!(
            "{}: {}",
            response["error"].as_str().unwrap_or("error"),
            response["detail"]
                .as_str()
                .unwrap_or("label request refused")
        )
        .into());
    }
    if !args.json {
        let label = response["label"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("(no label)");
        println!(
            "{}  {}  {}  revision {}",
            response["address"].as_str().unwrap(),
            label,
            response["source"].as_str().unwrap(),
            response["revision"]
        );
    }
    Ok(())
}

#[derive(Args, Debug)]
pub struct TagArgs {
    /// Agent socket path (defaults to XMSG_AGENT_SOCK or the managed runtime directory's agent.sock)
    #[arg(long, global = true, env = "XMSG_AGENT_SOCK")]
    agent_sock: Option<PathBuf>,
    /// Print the server's JSON response on one line
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    action: TagAction,
}

#[derive(clap::Subcommand, Debug)]
pub enum TagAction {
    /// Add a tag to the calling session
    Add { name: String },
    /// Remove a tag from the calling session
    Remove { name: String },
}

#[derive(Args, Debug)]
pub struct SendArgs {
    #[command(flatten)]
    options: Options,
    /// Recipient address or unique label
    to: String,
    /// Message text; '-' or omission reads stdin
    text: Option<String>,
    /// Anonymous display label; the daemon determines sender identity
    #[arg(long, default_value = "cli", value_parser = plain_label)]
    from: String,
    #[arg(long)]
    idempotency_key: Option<String>,
}

#[derive(Args, Debug)]
pub struct RepliesArgs {
    #[command(flatten)]
    options: Options,
    message_id: String,
    /// Wait up to this many seconds for the first reply
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u64).range(0..=60))]
    wait: u64,
}

#[derive(Args, Debug)]
pub struct ShowArgs {
    #[command(flatten)]
    options: Options,
    message_id: String,
}

fn plain_label(value: &str) -> std::result::Result<String, String> {
    if value.contains(['@', '/']) {
        return Err("--from is a plain label and must not contain '@' or '/'".into());
    }
    Ok(value.into())
}

fn endpoint(segments: &[&str]) -> reqwest::Url {
    let mut url = reqwest::Url::parse("http://localhost").unwrap();
    url.path_segments_mut().unwrap().extend(segments);
    url
}

fn request(
    options: &Options,
    method: &str,
    url: reqwest::Url,
    body: Option<Value>,
    timeout: Duration,
) -> Result<Value> {
    request_inner(options, method, url, body, timeout, false)
}

fn request_inner(
    options: &Options,
    method: &str,
    url: reqwest::Url,
    body: Option<Value>,
    timeout: Duration,
    suppress_unknown_label_details_json: bool,
) -> Result<Value> {
    let socket = match &options.http_sock {
        Some(socket) => socket.clone(),
        None => xmsg::http::default_http_sock_path()?,
    };
    let mut path = url.path().to_owned();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let body = body.map(|body| body.to_string());
    let (status, body) =
        xmsg::http::http_request_unix_within(&socket, method, &path, body.as_deref(), timeout)?;
    let value: Value = serde_json::from_str(&body)?;
    if !status.is_success() {
        let code = value["error"].as_str().unwrap_or("http_error");
        let detail = value["detail"].as_str().unwrap_or("request refused");
        let msg = format!("{code}: {detail} (HTTP {status})");
        let suppress =
            suppress_unknown_label_details_json && xmsg::mcp::is_unknown_label_details_error(&msg);
        if options.json && !suppress {
            println!("{value}");
        }
        if let Ok(detail) = serde_json::from_value::<xmsg::resolution_failure::ResolutionFailure>(
            value["resolution_failure"].clone(),
        ) {
            if value["error"] == detail.code {
                return Err(format!("{}: {detail}", detail.code).into());
            }
        }
        return Err(msg.into());
    }
    Ok(value)
}

fn print_json(value: &Value, compact: bool) -> Result<()> {
    if compact {
        println!("{value}");
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

fn print_context(context: &xmsg::session_context::SessionContext) {
    let fields = &context.fields;
    let values = [
        ("repo", fields.repo.as_deref()),
        ("branch", fields.branch.as_deref()),
        ("worktree", fields.worktree.as_deref()),
        ("task", fields.task.as_deref()),
        ("pr", fields.pr.as_deref()),
    ];
    let tags = values
        .into_iter()
        .filter_map(|(key, value)| {
            value.map(|value| format!("{key}={}", xmsg::locator::inert(value)))
        })
        .collect::<Vec<_>>();
    let stale = if context.stale { " [stale]" } else { "" };
    println!("  {}{stale}", tags.join("  "));
}

pub fn list(args: ListArgs) -> Result<()> {
    let build_url = |with_label_details: bool| {
        let mut url = endpoint(&["v1", "recipients"]);
        for (key, value) in [
            ("node", args.node.as_deref()),
            ("kind", args.kind.as_deref()),
            ("status", args.status.as_deref()),
            ("tag", args.tag.as_deref()),
        ] {
            if let Some(value) = value {
                url.query_pairs_mut().append_pair(key, value);
            }
        }
        url.query_pairs_mut()
            .append_pair("limit", &args.limit.to_string());
        if with_label_details {
            url.query_pairs_mut().append_pair("label_details", "true");
        }
        url
    };
    let value = match request_inner(
        &args.options,
        "GET",
        build_url(true),
        None,
        xmsg::fed::LIST_CLIENT_TIMEOUT,
        true,
    ) {
        Ok(value) => value,
        Err(e) if xmsg::mcp::is_unknown_label_details_error(&e.to_string()) => request(
            &args.options,
            "GET",
            build_url(false),
            None,
            xmsg::fed::LIST_CLIENT_TIMEOUT,
        )?,
        Err(e) => return Err(e),
    };
    if args.options.json {
        return print_json(&value, true);
    }
    let text = |value: &Value| value.as_str().unwrap_or("-").to_owned();
    let label_source = |row: &Value| -> String {
        let Some(src) = row["label_source"].as_str() else {
            return "-".to_owned();
        };
        let base = match row["label_revision"].as_u64() {
            Some(rev) => format!("{src}:{rev}"),
            None => src.to_owned(),
        };
        if row["label_shadowed"].as_bool() == Some(true) {
            format!("{base} [shadowed]")
        } else {
            base
        }
    };
    println!(
        "{:<36} {:<9} {:<20} {:<16} {:<8} NODE",
        "ADDRESS", "KIND", "LABEL", "SOURCE", "STATUS"
    );
    for row in value["recipients"].as_array().ok_or("missing recipients")? {
        println!(
            "{:<36} {:<9} {:<20} {:<16} {:<8} {}",
            text(&row["address"]),
            text(&row["kind"]),
            text(&row["label"]),
            label_source(row),
            text(&row["status"]),
            text(&row["node"])
        );
        if let Some(context) = row.get("context") {
            print_context(&serde_json::from_value(context.clone())?);
        }
        if let Some(tags) = row.get("tags").and_then(Value::as_array) {
            let names: Vec<&str> = tags.iter().filter_map(Value::as_str).collect();
            if !names.is_empty() {
                println!("  tags: {}", names.join(", "));
            }
        }
    }
    println!("\nNODE\tSTATUS");
    for row in value["nodes"].as_array().ok_or("missing nodes")? {
        let alias = row["alias"].as_str();
        let detail = row["detail"].as_str();
        let extra = match (alias, detail) {
            (Some(a), Some(d)) => format!(" (alias: {a}; {d})"),
            (Some(a), None) => format!(" (alias: {a})"),
            (None, Some(d)) => format!(" ({d})"),
            (None, None) => String::new(),
        };
        println!("{}\t{}{}", text(&row["node"]), text(&row["status"]), extra);
    }
    if value["truncated"] == true {
        println!(
            "\nShowing {} of {}; narrow filters or raise --limit.",
            value["recipients"]
                .as_array()
                .ok_or("missing recipients")?
                .len(),
            value["total"]
        );
    }
    if let Some(cov) = value.get("coverage").filter(|c| !c.is_null()) {
        if cov["complete"] == false {
            println!(
                "\ncoverage incomplete (unanswered: {:?}, tag_incapable: {:?})",
                cov["unanswered"], cov["tag_incapable"]
            );
        }
    }
    Ok(())
}

pub fn send(args: SendArgs) -> Result<()> {
    let text = match args.text.as_deref() {
        Some(text) if text != "-" => text.to_owned(),
        _ => {
            let mut text = String::new();
            io::stdin().read_to_string(&mut text)?;
            text
        }
    };
    let key = args
        .idempotency_key
        .unwrap_or_else(|| ulid::Ulid::new().to_string());
    let mut body = json!({
        "to": args.to,
        "text": text,
        "from": args.from,
        "idempotency_key": key,
    });
    let value = match request(
        &args.options,
        "POST",
        endpoint(&["v1", "messages"]),
        Some(body.take()),
        Duration::from_secs(5),
    ) {
        Ok(value) => value,
        Err(err) if is_timeout(err.as_ref()) => resolve_timed_out_send(
            &args.options,
            &key,
            Duration::from_secs(30),
            Duration::from_millis(200),
        )?,
        Err(err) => return Err(err),
    };
    if args.options.json {
        print_json(&value, true)
    } else {
        println!(
            "{} {} {}",
            value["message_id"].as_str().ok_or("missing message id")?,
            value["outcome"].as_str().ok_or("missing outcome")?,
            value["address"].as_str().ok_or("missing address")?
        );
        Ok(())
    }
}

fn is_timeout(err: &(dyn std::error::Error + 'static)) -> bool {
    err.downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
}

fn resolve_timed_out_send(
    options: &Options,
    key: &str,
    window: Duration,
    poll_interval: Duration,
) -> Result<Value> {
    let socket = match &options.http_sock {
        Some(socket) => socket.clone(),
        None => xmsg::http::default_http_sock_path()?,
    };
    let path = endpoint(&["v1", "messages", "idempotency", key])
        .path()
        .to_owned();
    let deadline = std::time::Instant::now() + window;
    let mut saw_pending = false;

    loop {
        match xmsg::http::http_request_unix_within(
            &socket,
            "GET",
            &path,
            None,
            Duration::from_secs(5),
        ) {
            Ok((status, _body)) if status == reqwest::StatusCode::NOT_FOUND => {}
            Ok((status, body)) if status.is_success() => {
                let value: Value = serde_json::from_str(&body)?;
                match value["outcome"].as_str() {
                    Some("pending") => {
                        saw_pending = true;
                    }
                    Some("failed") => {
                        return Err(format!("send failed (idempotency_key={key})").into());
                    }
                    _ => return Ok(value),
                }
            }
            Ok((status, body)) => {
                let value: Value =
                    serde_json::from_str(&body).unwrap_or_else(|_| json!({ "error": body }));
                if options.json {
                    println!("{value}");
                }
                return Err(format!(
                    "send status lookup failed with HTTP {}: {value}",
                    status.as_u16()
                )
                .into());
            }
            Err(err) if err.kind() == io::ErrorKind::TimedOut => {}
            Err(err) => return Err(err.into()),
        }

        let now = std::time::Instant::now();
        if now >= deadline {
            if saw_pending {
                return Err(format!(
                    "send timed out and is still pending (idempotency_key={key}); check status before resending"
                )
                .into());
            }
            return Err(format!(
                "send timed out with unknown outcome (idempotency_key={key}); check or retry with the same --idempotency-key {key}"
            )
            .into());
        }
        std::thread::sleep(poll_interval.min(deadline - now));
    }
}

pub fn replies(args: RepliesArgs) -> Result<()> {
    let mut url = endpoint(&["v1", "messages", &args.message_id, "replies"]);
    url.query_pairs_mut()
        .append_pair("wait", &args.wait.to_string());
    let value = request(
        &args.options,
        "GET",
        url,
        None,
        Duration::from_secs(args.wait + 5),
    )?;
    print_json(&value, args.options.json)
}

pub fn show(args: ShowArgs) -> Result<()> {
    let value = request(
        &args.options,
        "GET",
        endpoint(&["v1", "messages", &args.message_id]),
        None,
        Duration::from_secs(5),
    )?;
    print_json(&value, args.options.json)
}

#[derive(Args, Debug)]
#[command(group(clap::ArgGroup::new("target").required(true).args(["address", "label"])))]
pub struct LocateArgs {
    #[command(flatten)]
    options: Options,
    address: Option<String>,
    #[arg(long)]
    label: Option<String>,
    #[arg(long)]
    detail: bool,
    /// Viewer-only TOML preferences and display-only reach hints
    #[arg(long)]
    locate_config: Option<PathBuf>,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocateFile {
    #[serde(default)]
    locate: LocatePreferences,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocatePreferences {
    #[serde(default)]
    detail: bool,
    #[serde(default)]
    reach: std::collections::BTreeMap<String, String>,
}

pub fn locate(args: LocateArgs) -> Result<()> {
    let config: LocateFile = match &args.locate_config {
        Some(file) => toml::from_str(&std::fs::read_to_string(file)?)?,
        None => LocateFile::default(),
    };
    let detail = args.detail && config.locate.detail;
    let mut url = endpoint(&["v1", "locate"]);
    if let Some(address) = &args.address {
        url.query_pairs_mut().append_pair("address", address);
    }
    if let Some(label) = &args.label {
        url.query_pairs_mut().append_pair("label", label);
    }
    url.query_pairs_mut()
        .append_pair("detail", if detail { "true" } else { "false" });
    let raw = request(&args.options, "GET", url, None, Duration::from_secs(10))?;
    let mut result: xmsg::locator::Located = serde_json::from_value(raw)?;
    if !detail {
        for item in &mut result.locators {
            item.cwd = None;
            if let Some(env) = &mut item.env {
                env.reference = None;
            }
        }
    }
    if args.options.json {
        return print_json(&serde_json::to_value(result)?, true);
    }
    let inert = xmsg::locator::inert;
    if result.locators.is_empty() {
        println!("No matching sessions in the nodes that answered.");
    }
    for item in result.locators {
        let row = item.recipient;
        println!(
            "{}  harness={}  status={}  label={}",
            inert(&row.address),
            inert(row.harness.as_deref().unwrap_or("unknown")),
            inert(&row.status),
            inert(row.label.as_deref().unwrap_or("-"))
        );
        let resume_display = match &item.resume {
            Some(argv) => format!(
                "[{}]",
                argv.iter()
                    .map(|token| inert(token))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            None => "none".to_string(),
        };
        println!(
            "  native_id={}  resume={} ({})",
            inert(item.native_id.as_deref().unwrap_or("unknown")),
            resume_display,
            inert(&item.reason)
        );
        if let Some(env) = item.env {
            println!(
                "  env={}{}",
                serde_json::to_string(&env.kind)?,
                env.reference
                    .map(|s| format!(" ref={}", inert(&s)))
                    .unwrap_or_default()
            );
        }
        if let Some(context) = &row.context {
            print_context(context);
        }
        if let Some(cwd) = item.cwd {
            println!("  cwd={}", inert(&cwd));
        }
        if item.native_id.is_none() {
            println!(
                "  For local detail, run xmsg locate on {}.",
                inert(&row.node)
            );
        }
    }
    for node in result.nodes {
        println!(
            "node {}: {}{}",
            inert(&node.node),
            inert(&node.status),
            node.detail
                .map(|s| format!(" ({})", inert(&s)))
                .unwrap_or_default()
        );
        if let Some(hint) = config.locate.reach.get(&node.node) {
            println!("\nReach hint (display only):\n  {}\n", inert(hint));
        }
    }
    Ok(())
}

#[derive(Args, Debug)]
pub struct HarnessArgs {
    #[command(subcommand)]
    pub action: HarnessAction,
}

#[derive(clap::Subcommand, Debug)]
pub enum HarnessAction {
    /// Immediately security-revoke a declared harness on the local daemon (zero drain delay)
    Revoke {
        name: String,
        #[command(flatten)]
        options: Options,
    },
    /// Atomically reload --harnesses-file on the local daemon
    Reload {
        #[command(flatten)]
        options: Options,
    },
}

pub fn harness(args: HarnessArgs) -> Result<()> {
    match args.action {
        HarnessAction::Revoke { name, options } => {
            let value = request(
                &options,
                "POST",
                endpoint(&["v1", "harnesses", &name, "revoke"]),
                None,
                Duration::from_secs(5),
            )?;
            if options.json {
                print_json(&value, true)
            } else {
                println!("revoked harness {}", xmsg::locator::inert(&name));
                Ok(())
            }
        }
        HarnessAction::Reload { options } => {
            let value = request(
                &options,
                "POST",
                endpoint(&["v1", "harnesses", "reload"]),
                None,
                Duration::from_secs(5),
            )?;
            if options.json {
                print_json(&value, true)
            } else {
                println!("reloaded harnesses file");
                Ok(())
            }
        }
    }
}

pub fn tag(args: TagArgs) -> Result<()> {
    let sock = match args.agent_sock {
        Some(path) => path,
        None => xmsg::agent::default_agent_sock_path()?,
    };
    let frame = match args.action {
        TagAction::Add { name } => json!({
            "action": "tag",
            "schema_version": xmsg::surface::MCP_SCHEMA_VERSION,
            "add": name,
        }),
        TagAction::Remove { name } => json!({
            "action": "tag",
            "schema_version": xmsg::surface::MCP_SCHEMA_VERSION,
            "remove": name,
        }),
    };
    let resp = xmsg::mcp::call_agent_sock(&sock, &frame)
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    if args.json {
        print_json(&resp, true)
    } else {
        let addr = resp["address"].as_str().unwrap_or("");
        let tags: Vec<&str> = resp["tags"]
            .as_array()
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if tags.is_empty() {
            println!("{addr}: (no tags)");
        } else {
            println!("{addr}: {}", tags.join(", "));
        }
        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct ApprovalArgs {
    #[command(subcommand)]
    action: ApprovalAction,
}

#[derive(clap::Subcommand, Debug)]
pub enum ApprovalAction {
    /// Read a pending executor approval request as a verified role holder
    Review {
        #[command(flatten)]
        options: Options,
        #[arg(long)]
        session: String,
        #[arg(long)]
        generation: u64,
        #[arg(long)]
        approval_id: String,
        #[arg(long)]
        detail: bool,
    },
    /// Decide a pending executor approval by approval id, digest, and option
    Decide {
        #[command(flatten)]
        options: Options,
        #[arg(long)]
        session: String,
        #[arg(long)]
        generation: u64,
        #[arg(long)]
        turn: String,
        #[arg(long)]
        approval_id: String,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        option: String,
        #[arg(long, default_value = "allow_once")]
        decision: String,
    },
    /// Name a successor session for an approval role you currently hold
    Handover {
        #[command(flatten)]
        options: Options,
        #[arg(long)]
        role: String,
        #[arg(long)]
        successor: String,
    },
    /// Withdraw a pending role handover you initiated
    Withdraw {
        #[command(flatten)]
        options: Options,
        #[arg(long)]
        role: String,
    },
    /// Accept a pending role handover naming your session
    Accept {
        #[command(flatten)]
        options: Options,
        #[arg(long)]
        role: String,
    },
}

pub fn approval(args: ApprovalArgs) -> Result<()> {
    match args.action {
        ApprovalAction::Review {
            options,
            session,
            generation,
            approval_id,
            detail,
        } => {
            let body = json!({
                "session_id": session,
                "generation": generation,
                "approval_id": approval_id,
                "review_detail": detail,
            });
            let value = request(
                &options,
                "POST",
                endpoint(&["v1", "executor", "approval", "review"]),
                Some(body),
                Duration::from_secs(5),
            )?;
            print_json(&value, true)
        }
        ApprovalAction::Decide {
            options,
            session,
            generation,
            turn,
            approval_id,
            digest,
            option,
            decision,
        } => {
            let body = json!({
                "session_id": session,
                "generation": generation,
                "turn_id": turn,
                "approval_id": approval_id,
                "operation_digest": digest,
                "option_id": option,
                "decision": decision,
            });
            let value = request(
                &options,
                "POST",
                endpoint(&["v1", "executor", "approval", "decide"]),
                Some(body),
                Duration::from_secs(5),
            )?;
            print_json(&value, true)
        }
        ApprovalAction::Handover {
            options,
            role,
            successor,
        } => {
            let body = json!({
                "role": role,
                "successor": successor,
            });
            let value = request(
                &options,
                "POST",
                endpoint(&["v1", "executor", "role", "handover"]),
                Some(body),
                Duration::from_secs(5),
            )?;
            print_json(&value, true)
        }
        ApprovalAction::Withdraw { options, role } => {
            let body = json!({ "role": role });
            let value = request(
                &options,
                "POST",
                endpoint(&["v1", "executor", "role", "withdraw"]),
                Some(body),
                Duration::from_secs(5),
            )?;
            print_json(&value, true)
        }
        ApprovalAction::Accept { options, role } => {
            let body = json!({ "role": role });
            let value = request(
                &options,
                "POST",
                endpoint(&["v1", "executor", "role", "accept"]),
                Some(body),
                Duration::from_secs(5),
            )?;
            print_json(&value, true)
        }
    }
}
