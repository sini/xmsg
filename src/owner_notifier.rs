mod config;
mod state;

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::time::Duration;

use jiff::{civil::Date, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xmsg::client::{ClientError, ClientOptions, Delivery, Origin, RegisteredService};

use config::Config;
use state::StateFile;

type Error = Box<dyn std::error::Error>;

const MAX_RECEIPTS: usize = 4096;
const DIGEST_SIZE: usize = 8;

#[derive(clap::Args, Debug)]
pub(crate) struct Args {
    /// Owner notifier TOML configuration
    #[arg(long)]
    config: PathBuf,
    #[arg(long, env = "XMSG_REGISTER_SOCK")]
    register_sock: Option<PathBuf>,
    #[arg(long, env = "XMSG_AGENT_SOCK")]
    agent_sock: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Forwarded,
    Deferred,
    Suppressed,
    Failed,
    DeliveryUnknown,
}

#[derive(Deserialize, Serialize)]
struct Receipt {
    at: i64,
    group: String,
    outcome: Option<Outcome>,
}

#[derive(Deserialize, Serialize)]
struct Notice {
    id: String,
    at: i64,
    sender: String,
    preview: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Flight {
    ids: Vec<String>,
    began: i64,
    next_attempt: i64,
    body: Option<String>,
    bridge_id: Option<String>,
    attempted: bool,
    expires: i64,
    has_preview: bool,
}

#[derive(Deserialize, Serialize)]
struct Post {
    at: i64,
    senders: Vec<String>,
}

#[derive(Default, Deserialize, Serialize)]
struct State {
    route: String,
    pending: VecDeque<Notice>,
    receipts: BTreeMap<String, Receipt>,
    flight: Option<Flight>,
    posts: VecDeque<Post>,
    bucket: Option<(i64, u64)>,
    daily: Option<(Date, u32)>,
}

fn digest(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value))
}

fn identity_part(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/~".contains(&byte))
}

fn sender(origin: &Origin) -> String {
    let key = origin
        .key()
        .filter(|key| identity_part(key))
        .unwrap_or("anonymous");
    let node = if config::valid_node(&origin.node) {
        &origin.node
    } else {
        "unknown"
    };
    format!("{key}@{node}")
}

impl State {
    fn prune(&mut self, config: &Config, now: Timestamp, horizon: u64) -> bool {
        let before = (self.pending.len(), self.receipts.len(), self.posts.len());
        let at = now.as_second();
        while self
            .pending
            .front()
            .is_some_and(|item| at.saturating_sub(item.at) >= config.limits.pending_age_secs as i64)
        {
            if let Some(item) = self.pending.pop_front() {
                if let Some(receipt) = self.receipts.get_mut(&item.id) {
                    receipt.outcome.get_or_insert(Outcome::Suppressed);
                }
                tracing::info!(reason = "expired", "owner notification suppressed");
            }
        }
        self.receipts.retain(|_, entry| {
            entry.outcome.is_none() || at.saturating_sub(entry.at) < horizon as i64
        });
        self.posts.retain(|post| at.saturating_sub(post.at) < 60);
        before != (self.pending.len(), self.receipts.len(), self.posts.len())
    }

    fn credits(&self, config: &Config, at: i64) -> u64 {
        let max = u64::from(config.limits.burst) * 60;
        self.bucket.map_or(max, |(previous, credits)| {
            let elapsed = at.saturating_sub(previous).max(0) as u64;
            credits
                .saturating_add(elapsed.saturating_mul(u64::from(config.limits.global_per_minute)))
                .min(max)
        })
    }

    fn can_post(&self, config: &Config, now: Timestamp) -> bool {
        let day = config.owner_date(now);
        !config.is_quiet(now)
            && self.credits(config, now.as_second()) >= 60
            && self.daily.is_none_or(|(date, count)| {
                day > date || (day == date && count < config.limits.daily)
            })
    }

    fn sender_ready(&self, config: &Config, at: i64, sender: &str) -> bool {
        self.posts
            .iter()
            .filter(|post| {
                at.saturating_sub(post.at) < 60 && post.senders.iter().any(|known| known == sender)
            })
            .count()
            < config.limits.sender_per_minute as usize
    }

    fn accept(
        &mut self,
        config: &Config,
        now: Timestamp,
        id: &str,
        sender: String,
        preview: Option<String>,
    ) -> Option<Outcome> {
        if let Some(known) = self.receipts.get(id) {
            return known.outcome;
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Some(Outcome::Suppressed);
        }
        let at = now.as_second();
        let group = digest(serde_json::to_vec(&(&sender, &preview)).expect("strings serialize"));
        let mut outcome = None;
        let immediate = self.flight.is_none()
            && self.pending.is_empty()
            && self.can_post(config, now)
            && self.sender_ready(config, at, &sender);
        let notice = Notice {
            id: id.to_owned(),
            at,
            sender,
            preview: if config.retain_previews {
                preview
            } else {
                None
            },
        };
        let existing_bytes = self.pending.iter().map(notice_bytes).sum::<usize>();
        if self.receipts.values().any(|entry| {
            entry.group == group
                && at.saturating_sub(entry.at) < config.limits.group_secs as i64
                && entry.outcome != Some(Outcome::Suppressed)
        }) || self.pending.len() >= config.limits.pending_count as usize
            || existing_bytes.saturating_add(notice_bytes(&notice))
                > config.limits.pending_bytes as usize
        {
            outcome = Some(Outcome::Suppressed);
        } else {
            if !immediate {
                outcome = Some(Outcome::Deferred);
            }
            self.pending.push_back(notice);
        }
        self.receipts
            .insert(id.to_owned(), Receipt { at, group, outcome });
        outcome
    }

    fn prepare(
        &mut self,
        config: &Config,
        now: Timestamp,
        immediate_preview: Option<(&str, &str)>,
    ) -> Option<String> {
        if self.flight.is_some() || !self.can_post(config, now) {
            return None;
        }
        let at = now.as_second();
        let mut selected = Vec::new();
        let mut keep = VecDeque::new();
        let mut senders = Vec::new();
        while let Some(notice) = self.pending.pop_front() {
            if selected.len() < DIGEST_SIZE
                && !senders.contains(&notice.sender)
                && self.sender_ready(config, at, &notice.sender)
            {
                senders.push(notice.sender.clone());
                selected.push(notice);
            } else {
                keep.push_back(notice);
            }
        }
        self.pending = keep;
        let first = selected.first()?;
        let is_immediate = self
            .receipts
            .get(&first.id)
            .is_some_and(|r| r.outcome.is_none());
        let reference = digest(&first.id);
        let mut body = format!(
            "Automated xmsg notification [{}]. One-way alert; replies here are not forwarded.",
            &reference[..12]
        );
        for notice in &selected {
            body.push_str("\nFrom ");
            body.push_str(&config::matrix_text(&notice.sender));
            let preview = immediate_preview
                .filter(|(id, _)| *id == notice.id)
                .map(|(_, preview)| preview)
                .or(notice.preview.as_deref());
            if let Some(preview) = preview.filter(|line| !line.is_empty()) {
                body.push_str(" — ");
                body.push_str(preview);
            }
        }
        let mut expires = selected
            .iter()
            .map(|notice| {
                notice
                    .at
                    .saturating_add(config.limits.pending_age_secs as i64)
            })
            .min()
            .expect("selected digest is nonempty")
            .min(at.saturating_add(config.limits.bridge_ttl_secs as i64));
        if let Some(quiet_at) = config.next_quiet_start(now) {
            expires = expires.min(quiet_at.as_second());
        }
        let envelope = serde_json::json!({
            "open_thread": {
                "room": config.room,
                "text": body,
                "deadline": expires,
            }
        })
        .to_string();
        let credits = self.credits(config, at) - 60;
        self.bucket = Some((
            self.bucket.map_or(at, |(previous, _)| previous.max(at)),
            credits,
        ));
        self.posts.push_back(Post { at, senders });
        let day = config.owner_date(now);
        let count = self
            .daily
            .filter(|(date, _)| *date == day)
            .map_or(0, |(_, count)| count);
        self.daily = Some((day, count + 1));
        let has_preview =
            immediate_preview.is_some() || selected.iter().any(|notice| notice.preview.is_some());
        self.flight = Some(Flight {
            ids: selected.into_iter().map(|notice| notice.id).collect(),
            began: at,
            next_attempt: at,
            body: if is_immediate && !config.retain_previews {
                None
            } else {
                Some(envelope.clone())
            },
            bridge_id: None,
            attempted: false,
            expires,
            has_preview,
        });
        Some(envelope)
    }

    fn finish(&mut self, outcome: Outcome) -> Vec<String> {
        let Some(flight) = self.flight.take() else {
            return Vec::new();
        };
        flight
            .ids
            .into_iter()
            .filter(|id| {
                self.receipts.get_mut(id).is_some_and(|receipt| {
                    if receipt.outcome.is_some() {
                        false
                    } else {
                        receipt.outcome = Some(outcome);
                        true
                    }
                })
            })
            .collect()
    }
}

fn notice_bytes(notice: &Notice) -> usize {
    serde_json::to_vec(notice)
        .expect("notice fields serialize")
        .len()
}

fn bridge_outcome(config: &Config, flight: &Flight, delivery: &Delivery) -> Option<Outcome> {
    if delivery.origin().service.is_none()
        || delivery.origin().machine_ref().as_deref() != Some(config.bridge.as_str())
        || flight.bridge_id.as_deref() != delivery.in_reply_to()
    {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(delivery.text()).ok()?;
    if value
        .get("error")
        .and_then(serde_json::Value::as_str)
        .is_some()
    {
        return Some(Outcome::Failed);
    }
    let root = value.get("root")?.as_str()?;
    if !root.starts_with('$') || root.len() > 512 || root.chars().any(char::is_whitespace) {
        return None;
    }
    let expected = format!("https://matrix.to/#/{}/{root}", config.room);
    (value.get("permalink")?.as_str()? == expected).then_some(Outcome::Forwarded)
}

async fn receipt(
    service: &mut RegisteredService,
    id: &str,
    outcome: Outcome,
) -> Result<(), ClientError> {
    let text = serde_json::json!({"status":outcome}).to_string();
    let key = format!("owner-notify-reply:{}", digest(id));
    match service.reply(id, &text, Some(&key)).await {
        Ok(_) => {}
        Err(error) if !crate::service_exec::retryable(&error) => {
            tracing::info!(
                reason = "receipt_refused",
                "owner notification receipt unavailable"
            );
        }
        Err(error) => return Err(error),
    }
    service.ack(id).await
}

struct Notifier {
    config: Config,
    file: StateFile,
    state: State,
    body: Option<String>,
}

impl Notifier {
    fn finish(&mut self, outcome: Outcome) -> std::io::Result<Vec<String>> {
        let ids = self.state.finish(outcome);
        self.body = None;
        self.file.save(&self.state)?;
        tracing::info!(?outcome, "owner notification settled");
        Ok(ids)
    }

    async fn flush(
        &mut self,
        service: &mut RegisteredService,
        outcome: Outcome,
    ) -> Result<(), Error> {
        for id in self.finish(outcome)? {
            receipt(service, &id, outcome).await?;
        }
        Ok(())
    }

    async fn tick(&mut self, service: &mut RegisteredService, now: Timestamp) -> Result<(), Error> {
        let at = now.as_second();
        let horizon = service
            .reply_ttl_secs()
            .unwrap_or(604_800)
            .max(service.idempotency_ttl_secs().unwrap_or(604_800))
            .min(i64::MAX as u64);
        if self.state.prune(
            &self.config,
            now,
            horizon.max(self.config.limits.group_secs),
        ) {
            self.file.save(&self.state)?;
        }
        if let Some(body) = self.state.prepare(&self.config, now, None) {
            self.body = Some(body);
            self.file.save(&self.state)?;
        }
        let Some(flight) = self.state.flight.as_mut() else {
            return Ok(());
        };
        let retry_window = self
            .config
            .limits
            .retry_window_secs
            .min(service.idempotency_ttl_secs().unwrap_or(604_800));
        if at < flight.began
            || at >= flight.expires
            || at.saturating_sub(flight.began) >= retry_window as i64
        {
            let outcome = if flight.attempted {
                Outcome::DeliveryUnknown
            } else {
                Outcome::Suppressed
            };
            return self.flush(service, outcome).await;
        }
        if flight.bridge_id.is_some() {
            return Ok(());
        }
        let Some(body) = self.body.as_deref().or(flight.body.as_deref()) else {
            let outcome = if flight.attempted {
                Outcome::DeliveryUnknown
            } else {
                Outcome::Suppressed
            };
            return self.flush(service, outcome).await;
        };
        if at < flight.next_attempt || self.config.is_quiet(now) {
            return Ok(());
        }
        let body = body.to_owned();
        let expires_at = flight.expires;
        let key = format!("owner-notify-send:{}", digest(&flight.ids[0]));
        flight.next_attempt = at.saturating_add(10);
        let prior_attempt = flight.attempted;
        flight.attempted = true;
        self.file.save(&self.state)?;
        match service
            .send_service_until(&self.config.bridge, &body, Some(&key), expires_at)
            .await
        {
            Ok(sent) if sent.address == self.config.bridge => {
                if let Some(flight) = &mut self.state.flight {
                    flight.bridge_id = Some(sent.message_id);
                }
                self.file.save(&self.state)?;
            }
            Ok(_) => self.flush(service, Outcome::DeliveryUnknown).await?,
            Err(error) if !prior_attempt && !crate::service_exec::retryable(&error) => {
                self.flush(service, Outcome::Failed).await?;
            }
            Err(_) => {}
        }
        Ok(())
    }

    async fn delivery(
        &mut self,
        service: &mut RegisteredService,
        delivery: Delivery,
    ) -> Result<(), Error> {
        let id = delivery.message_id();
        if delivery.in_reply_to().is_some() {
            if let Some(outcome) = self
                .state
                .flight
                .as_ref()
                .and_then(|flight| bridge_outcome(&self.config, flight, &delivery))
            {
                self.flush(service, outcome).await?;
            }
            service.ack(id).await?;
            return Ok(());
        }
        if !identity_part(id) {
            service.ack(id).await?;
            return Ok(());
        }
        let now = Timestamp::now();
        let preview = self.config.preview(delivery.text());
        let outcome = self.state.accept(
            &self.config,
            now,
            id,
            sender(delivery.origin()),
            preview.clone(),
        );
        if outcome.is_none() {
            if let Some(body) =
                self.state
                    .prepare(&self.config, now, preview.as_deref().map(|text| (id, text)))
            {
                self.body = Some(body);
            }
        }
        self.file.save(&self.state)?;
        if let Some(outcome) = outcome {
            receipt(service, id, outcome).await?;
        }
        Ok(())
    }
}

pub(crate) async fn run(args: Args) -> Result<(), Error> {
    let Some(config) = Config::load(&args.config)? else {
        return Ok(());
    };
    let register_socket = match args.register_sock {
        Some(socket) => socket,
        None => xmsg::agent::default_register_sock_path()?,
    };
    let agent_socket = match args.agent_sock {
        Some(socket) => socket,
        None => register_socket
            .parent()
            .ok_or("register socket has no parent")?
            .join("agent.sock"),
    };
    let options = ClientOptions {
        register_socket,
        agent_socket,
        max_frame_bytes: 16 * 1024 * 1024,
        operation_timeout: Duration::from_secs(config.limits.send_timeout_secs),
        service: config.service.clone(),
        expected_node: Some(config.node.clone()),
        daemon_uid: xmsg::client::current_uid(),
    };
    let file = StateFile::open(&config.state_dir)?;
    let mut state: State = file.load()?;
    let route = digest(serde_json::to_vec(&(
        &config.node,
        &config.service,
        &config.bridge,
        &config.room,
    ))?);
    if !state.route.is_empty() && state.route != route {
        return Err("owner notifier state belongs to a different configured route".into());
    }
    state.route = route;
    if !config.retain_previews || matches!(config.preview, config::Preview::None) {
        for notice in &mut state.pending {
            notice.preview = None;
        }
        if let Some(flight) = &mut state.flight {
            if flight.has_preview {
                flight.body = None;
            }
        }
    }
    file.save(&state)?;
    let mut notifier = Notifier {
        config,
        file,
        state,
        body: None,
    };
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut shutdown = Box::pin(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    });
    let mut backoff = crate::service_exec::registration_backoff();
    let Some(mut service) =
        crate::service_exec::reconnect(&options, &mut backoff, false, &mut shutdown).await?
    else {
        return Ok(());
    };
    loop {
        let exchange = async {
            notifier.tick(&mut service, Timestamp::now()).await?;
            if let Some(delivery) = service.poll(1).await? {
                notifier.delivery(&mut service, delivery).await?;
            }
            Ok::<(), Error>(())
        };
        let result = tokio::select! {
            _ = &mut shutdown => return Ok(()),
            result = exchange => result,
        };
        match result {
            Ok(()) => backoff.reset(),
            Err(error) => {
                if !error
                    .downcast_ref::<ClientError>()
                    .is_some_and(crate::service_exec::retryable)
                {
                    return Err(error);
                }
                tracing::info!("owner notifier reconnecting");
                drop(service);
                let Some(registered) =
                    crate::service_exec::reconnect(&options, &mut backoff, true, &mut shutdown)
                        .await?
                else {
                    return Ok(());
                };
                service = registered;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    fn config_path(dir: &Path, extra: &str) -> PathBuf {
        let path = dir.join("notifier.toml");
        std::fs::write(
            &path,
            format!(
                r#"enabled=true
bridge="matrix-xmsg@bridge.node"
node="owner.node"
room="!private:example.org"
state_dir={:?}
timezone="UTC"
{extra}
"#,
                dir.join("notifier")
            ),
        )
        .unwrap();
        path
    }

    #[test]
    fn quiet_deferral_groups_bounds_and_prunes_without_persisting_preview() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::load(&config_path(
            dir.path(),
            "[limits]\npending_count=1\npending_age_secs=60",
        ))
        .unwrap()
        .unwrap();
        let mut state = State::default();
        let now: Timestamp = "2026-01-01T23:00:00Z".parse().unwrap();
        let origin = "worker@peer.node".to_owned();
        let msg = Some("SHAREABLE_CANARY".to_owned());
        assert_eq!(
            state.accept(&config, now, "first", origin.clone(), msg.clone()),
            Some(Outcome::Deferred)
        );
        assert_eq!(
            state.accept(&config, now, "first", origin.clone(), None),
            Some(Outcome::Deferred)
        );
        assert_eq!(
            state.accept(&config, now, "duplicate", origin, msg),
            Some(Outcome::Suppressed)
        );
        assert_eq!(
            state.accept(&config, now, "overflow", "other@peer.node".into(), None),
            Some(Outcome::Suppressed)
        );
        assert_eq!(state.pending.len(), 1);
        assert!(state.prepare(&config, now, None).is_none());
        assert!(!serde_json::to_string(&state)
            .unwrap()
            .contains("SHAREABLE_CANARY"));
        assert!(state.prune(
            &config,
            Timestamp::from_second(now.as_second() + 60).unwrap(),
            604_800
        ));
        assert!(state.pending.is_empty());
    }

    #[test]
    fn rates_apply_per_sender_globally_and_by_owner_date() {
        let dir = tempfile::tempdir().unwrap();
        let path = config_path(dir.path(), "quiet_enabled=false\n[limits]\ndaily=4");
        let config = Config::load(&path).unwrap().unwrap();
        let now: Timestamp = "2026-01-01T12:00:00Z".parse().unwrap();
        let mut state = State::default();
        for (id, sender) in [("a", "a"), ("b", "b"), ("c", "c")] {
            assert_eq!(state.accept(&config, now, id, sender.into(), None), None);
            assert!(state.prepare(&config, now, None).is_some());
            assert_eq!(state.finish(Outcome::Forwarded), [id]);
        }
        assert!(!state.can_post(&config, now));
        let replenished = Timestamp::from_second(now.as_second() + 20).unwrap();
        assert!(state.can_post(&config, replenished));
        assert!(!state.sender_ready(&config, replenished.as_second(), "a"));
        assert!(state.sender_ready(&config, replenished.as_second(), "d"));
        assert_eq!(
            state.accept(&config, replenished, "d", "d".into(), None),
            None
        );
        assert!(state.prepare(&config, replenished, None).is_some());
        assert!(!state.can_post(
            &config,
            Timestamp::from_second(now.as_second() + 3_600).unwrap()
        ));
        assert!(state.can_post(
            &config,
            Timestamp::from_second(now.as_second() + 86_400).unwrap()
        ));
    }

    async fn read(stream: &mut BufReader<UnixStream>) -> Value {
        let mut line = String::new();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        serde_json::from_str(&line).unwrap()
    }

    async fn write(stream: &mut BufReader<UnixStream>, value: Value) {
        stream
            .get_mut()
            .write_all(format!("{value}\n").as_bytes())
            .await
            .unwrap();
    }

    fn delivery_frame(id: &str, text: &str, origin: Origin, reply: Option<&str>) -> Value {
        json!({
            "action":"deliver", "messageId":id, "fromName":"UNATTESTED_CANARY",
            "text":text, "envelope":"ENVELOPE_CANARY", "origin":origin, "inReplyTo":reply,
            "attachments":[{
                "name":"ATTACHMENT_CANARY", "size":1, "media_type":"text/plain", "sha256":"synthetic"
            }]
        })
    }

    // These socket-driven fixtures also wait for durable state writes on disk.
    const FIXTURE_PHASE_TIMEOUT: Duration = Duration::from_secs(120);

    #[tokio::test]
    async fn filtered_bridge_delivery_and_correlated_receipts_are_one_way() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = config_path(dir.path(), "quiet_enabled=false");
        let register = dir.path().join("register.sock");
        let agent = dir.path().join("agent.sock");
        let register_listener = UnixListener::bind(&register).unwrap();
        let agent_listener = UnixListener::bind(&agent).unwrap();
        for socket in [&register, &agent] {
            std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let registered = tokio::spawn(async move {
            let mut socket = BufReader::new(register_listener.accept().await.unwrap().0);
            assert_eq!(read(&mut socket).await["name"], "owner");
            write(
                &mut socket,
                json!({"status":"ok", "address":"owner@owner.node", "node":"owner.node"}),
            )
            .await;
            let origin = Origin::service("requester", "remote.node");
            let bridge = Origin::service("matrix-xmsg", "bridge.node");
            let offered = [
                delivery_frame(
                    "alert",
                    "Please review this\u{2028}BODY_CANARY",
                    origin,
                    None,
                ),
                delivery_frame(
                    "wrong-node",
                    r#"{"root":"$root","permalink":"https://matrix.to/#/!private:example.org/$root"}"#,
                    Origin::service("matrix-xmsg", "other.node"),
                    Some("bridge-request"),
                ),
                delivery_frame(
                    "wrong-room",
                    r#"{"root":"$root","permalink":"https://matrix.to/#/!other:example.org/$root"}"#,
                    bridge.clone(),
                    Some("bridge-request"),
                ),
                delivery_frame(
                    "matrix-ok",
                    r#"{"root":"$root","permalink":"https://matrix.to/#/!private:example.org/$root"}"#,
                    bridge.clone(),
                    Some("bridge-request"),
                ),
                delivery_frame(
                    "phone-reply",
                    "REPLY_CANARY",
                    bridge,
                    Some("bridge-request"),
                ),
            ];
            let mut acks = Vec::new();
            for (frame, count) in offered.into_iter().zip([0, 1, 1, 2, 1]) {
                assert_eq!(read(&mut socket).await["action"], "poll");
                write(&mut socket, frame).await;
                for _ in 0..count {
                    let ack = read(&mut socket).await;
                    assert_eq!(ack["action"], "ack");
                    acks.push(ack["messageId"].clone());
                    write(&mut socket, json!({"status":"ok"})).await;
                }
            }
            assert_eq!(
                acks,
                [
                    json!("wrong-node"),
                    json!("wrong-room"),
                    json!("alert"),
                    json!("matrix-ok"),
                    json!("phone-reply")
                ]
            );
        });
        let notifier = run(Args {
            config,
            register_sock: Some(register),
            agent_sock: Some(agent),
        });
        let fixture = async {
            let agent = async {
                let mut socket = BufReader::new(agent_listener.accept().await.unwrap().0);
                let send = read(&mut socket).await;
                assert_eq!(send["action"], "send_service");
                assert_eq!(send["to"], "matrix-xmsg@bridge.node");
                let expiry = send["expires_at"].as_i64().unwrap();
                assert!(expiry > Timestamp::now().as_second());
                assert!(expiry <= Timestamp::now().as_second() + 180);
                let text: Value = serde_json::from_str(send["text"].as_str().unwrap()).unwrap();
                assert_eq!(text["open_thread"]["room"], "!private:example.org");
                let body = text["open_thread"]["text"].as_str().unwrap();
                assert!(body.contains("requester＠remote.node"));
                assert!(body.contains("Please review this"));
                assert!(body.contains("One-way alert"));
                assert!(!body.contains("CANARY"));
                write(
                    &mut socket,
                    json!({"status":"ok", "address":"matrix-xmsg@bridge.node",
                    "message_id":"bridge-request","outcome":"queued"}),
                )
                .await;
                let mut socket = BufReader::new(agent_listener.accept().await.unwrap().0);
                let reply = read(&mut socket).await;
                assert_eq!(reply["action"], "reply");
                assert_eq!(
                    serde_json::from_str::<Value>(reply["text"].as_str().unwrap()).unwrap(),
                    json!({"status":"forwarded"})
                );
                let ack = json!({"seq":1, "messageId":"reply","createdAt":1,
                    "replierSessionId":"owner","text":"{\"status\":\"forwarded\"}"});
                write(&mut socket, json!({"status":"ok", "reply":ack})).await;
            };
            agent.await;
            registered.await.unwrap()
        };
        tokio::time::timeout(FIXTURE_PHASE_TIMEOUT, async {
            tokio::select! {
                result = notifier => panic!("notifier exited early: {result:?}"),
                _ = fixture => {}
            }
        })
        .await
        .expect("notifier did not complete the socket exchanges");
    }

    #[tokio::test]
    async fn restart_after_unconfirmed_bridge_submission_reports_unknown() {
        // No sibling test can fork and retain the lock across the simulated restart.
        const CHILD: &str = "XMSG_NOTIFIER_RESTART_SUBPROCESS";
        if std::env::var_os(CHILD).as_deref() != Some(std::ffi::OsStr::new("1")) {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "owner_notifier::tests::restart_after_unconfirmed_bridge_submission_reports_unknown"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("running 1 test"),
                "isolated notifier restart failed:\n{}\n{}",
                stdout,
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = config_path(dir.path(), "quiet_enabled=false");
        let register = dir.path().join("register.sock");
        let agent = dir.path().join("agent.sock");
        let register_listener = UnixListener::bind(&register).unwrap();
        let agent_listener = UnixListener::bind(&agent).unwrap();
        for socket in [&register, &agent] {
            std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let args = || Args {
            config: config.clone(),
            register_sock: Some(register.clone()),
            agent_sock: Some(agent.clone()),
        };
        let registration =
            json!({"status":"ok", "address":"owner@owner.node", "node":"owner.node"});
        let first = async {
            let mut socket = BufReader::new(register_listener.accept().await.unwrap().0);
            assert_eq!(read(&mut socket).await["name"], "owner");
            write(&mut socket, registration.clone()).await;
            assert_eq!(read(&mut socket).await["action"], "poll");
            write(
                &mut socket,
                delivery_frame(
                    "alert",
                    "Please review this",
                    Origin::service("requester", "remote.node"),
                    None,
                ),
            )
            .await;
            let mut agent_socket = BufReader::new(agent_listener.accept().await.unwrap().0);
            assert_eq!(read(&mut agent_socket).await["action"], "send_service");
        };
        tokio::time::timeout(
            FIXTURE_PHASE_TIMEOUT,
            async {
                tokio::select! {
                    biased;
                    _ = first => {},
                    result = run(args()) => panic!("notifier exited before the interrupted send: {result:?}"),
                }
            }
        ).await.expect("notifier did not submit to the bridge before the restart");
        let second = async {
            let mut socket = BufReader::new(register_listener.accept().await.unwrap().0);
            assert_eq!(read(&mut socket).await["name"], "owner");
            write(&mut socket, registration).await;
            let mut agent_socket = BufReader::new(agent_listener.accept().await.unwrap().0);
            let reply = read(&mut agent_socket).await;
            assert_eq!(
                reply["action"], "reply",
                "unconfirmed alert must not be posted again"
            );
            assert_eq!(
                serde_json::from_str::<Value>(reply["text"].as_str().unwrap()).unwrap(),
                json!({"status":"delivery_unknown"})
            );
            write(
                &mut agent_socket,
                json!({"status":"ok", "reply":{
                    "seq":1, "messageId":"reply", "createdAt":1,
                    "replierSessionId":"owner","text":"fixture"
                }}),
            )
            .await;
            let ack = read(&mut socket).await;
            assert_eq!(ack["action"], "ack");
            assert_eq!(ack["messageId"], "alert");
            write(&mut socket, json!({"status":"ok"})).await;
        };
        tokio::time::timeout(FIXTURE_PHASE_TIMEOUT, async {
            tokio::select! {
                biased;
                _ = second => {},
                result = run(args()) => panic!("notifier exited before settling the receipt: {result:?}"),
            }
        }).await.expect("restarted notifier did not send and acknowledge the unknown receipt");
    }

    #[tokio::test]
    async fn disabled_notifier_returns_before_socket_or_state_access() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("notifier.toml");
        std::fs::write(&config, "enabled = false\n").unwrap();
        run(Args {
            config,
            register_sock: Some(dir.path().join("nonexistent.sock")),
            agent_sock: None,
        })
        .await
        .unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn notifier_clips_bridge_deadline_to_next_quiet_period_and_retention() {
        let dir = tempfile::tempdir().unwrap();
        let raw = format!(
            "enabled = true\nbridge = 'matrix-xmsg@bridge.node'\nroom = '!private:example.org'\nnode = 'alice.owner'\nstate_dir = '{}'\ntimezone = 'America/Los_Angeles'\nquiet_enabled = true\nquiet_start = '22:00'\nquiet_end = '08:00'\n[limits]\nbridge_ttl_secs = 180\npending_age_secs = 86400\n",
            dir.path().display()
        );
        let config = Config::parse(&raw).unwrap().unwrap();
        let tz = config.timezone.clone();
        // 100 seconds before 22:00 local time.
        let now = "2026-12-05T21:58:20"
            .parse::<jiff::civil::DateTime>()
            .unwrap()
            .to_zoned(tz.clone())
            .unwrap()
            .timestamp();
        let quiet_at = "2026-12-05T22:00:00"
            .parse::<jiff::civil::DateTime>()
            .unwrap()
            .to_zoned(tz)
            .unwrap()
            .timestamp();

        let mut state = State::default();
        let _ = state.accept(
            &config,
            now,
            "m-quiet",
            "agent".into(),
            Some("Urgent check".into()),
        );
        let envelope: Value = serde_json::from_str(
            &state
                .prepare(&config, now, Some(("m-quiet", "Urgent check")))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            envelope["open_thread"]["deadline"].as_i64(),
            Some(quiet_at.as_second()),
            "deadline must clip to next quiet start"
        );

        // Retention bound closer than bridge_ttl_secs and quiet_start.
        let mut state2 = State::default();
        let earlier = Timestamp::from_second(now.as_second() - 86400 + 40).unwrap();
        let _ = state2.accept(
            &config,
            earlier,
            "m-ret",
            "agent".into(),
            Some("Old retained".into()),
        );
        let envelope2: Value =
            serde_json::from_str(&state2.prepare(&config, now, None).unwrap()).unwrap();
        assert_eq!(
            envelope2["open_thread"]["deadline"].as_i64(),
            Some(now.as_second() + 40),
            "deadline must clip to pending retention deadline"
        );
    }
}
