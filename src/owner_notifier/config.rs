use jiff::{
    civil::{Date, Time},
    tz::TimeZone,
    Timestamp,
};
use serde::Deserialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const MAX_CONFIG_BYTES: u64 = 16 * 1024;
const MAX_LINE_BYTES: usize = 512;
const MAX_PREVIEW_CHARS: usize = 160;
const WITHHELD: &str = "[preview withheld]";

#[derive(Clone, Copy, Default, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
enum Channel {
    #[default]
    Matrix,
}

#[derive(Clone, Copy, Default, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub(super) enum Preview {
    #[default]
    FirstLine,
    None,
}

#[derive(Deserialize, Debug)]
#[serde(default, deny_unknown_fields)]
struct RawConfig {
    enabled: bool,
    channel: Channel,
    bridge: String,
    room: String,
    node: String,
    service: String,
    state_dir: PathBuf,
    timezone: String,
    quiet_enabled: bool,
    quiet_start: String,
    quiet_end: String,
    preview: Preview,
    retain_previews: bool,
    limits: Limits,
}

impl Default for RawConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            channel: Channel::Matrix,
            bridge: String::new(),
            room: String::new(),
            node: String::new(),
            service: "owner".into(),
            state_dir: PathBuf::new(),
            timezone: String::new(),
            quiet_enabled: true,
            quiet_start: "22:00".into(),
            quiet_end: "08:00".into(),
            preview: Preview::FirstLine,
            retain_previews: false,
            limits: Limits::default(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Limits {
    pub global_per_minute: u32,
    pub burst: u32,
    pub sender_per_minute: u32,
    pub daily: u32,
    pub group_secs: u64,
    pub pending_count: u32,
    pub pending_bytes: u32,
    pub pending_age_secs: u64,
    pub send_timeout_secs: u64,
    pub retry_window_secs: u64,
    pub bridge_ttl_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            global_per_minute: 3,
            burst: 3,
            sender_per_minute: 1,
            daily: 60,
            group_secs: 300,
            pending_count: 256,
            pending_bytes: 262_144,
            pending_age_secs: 86_400,
            send_timeout_secs: 10,
            retry_window_secs: 300,
            bridge_ttl_secs: 180,
        }
    }
}

impl Limits {
    fn validate(&self) -> Result<(), &'static str> {
        if !(1..=60).contains(&self.global_per_minute)
            || !(1..=60).contains(&self.burst)
            || !(1..=60).contains(&self.sender_per_minute)
            || !(1..=10_000).contains(&self.daily)
            || self.group_secs > 86_400
            || !(1..=256).contains(&self.pending_count)
            || !(1..=262_144).contains(&self.pending_bytes)
            || !(1..=86_400).contains(&self.pending_age_secs)
            || !(1..=10).contains(&self.send_timeout_secs)
            || !(self.send_timeout_secs..=300).contains(&self.retry_window_secs)
            || !(self.send_timeout_secs..=900).contains(&self.bridge_ttl_secs)
        {
            return Err("owner notifier limits are outside the supported ranges");
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct QuietHours {
    start: Time,
    end: Time,
}

#[derive(Debug)]
pub(super) struct Config {
    pub bridge: String,
    pub room: String,
    pub node: String,
    pub service: String,
    pub state_dir: PathBuf,
    pub timezone: TimeZone,
    pub quiet: Option<QuietHours>,
    pub preview: Preview,
    pub retain_previews: bool,
    pub limits: Limits,
}

pub(super) fn valid_node(node: &str) -> bool {
    !node.is_empty()
        && node.len() <= 253
        && node
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_room(room: &str) -> bool {
    // Modern opaque room IDs may omit the server part.
    room.len() <= 255
        && room.strip_prefix('!').is_some_and(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+/=_-.:[]".contains(&byte))
        })
}

fn parse_hour(value: &str) -> Result<Time, &'static str> {
    let format_error = "owner notifier quiet times must use HH:MM";
    if value.len() != 5 {
        return Err(format_error);
    }
    value.parse().map_err(|_| format_error)
}

impl Config {
    pub fn load(path: &Path) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        let mut input = String::new();
        std::fs::File::open(path)?
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut input)?;
        if input.len() as u64 > MAX_CONFIG_BYTES {
            return Err("owner notifier config exceeds the file size limit".into());
        }
        Self::parse(&input).map_err(Into::into)
    }

    pub(super) fn parse(input: &str) -> Result<Option<Self>, &'static str> {
        let raw: RawConfig = toml::from_str(input).map_err(|_| "invalid owner notifier config")?;
        if !raw.enabled {
            return Ok(None);
        }
        let Channel::Matrix = raw.channel;
        let (bridge_service, bridge_node) = raw
            .bridge
            .split_once('@')
            .ok_or("owner notifier bridge must be service@node")?;
        if !valid_node(bridge_node) || xmsg::client::validate_service_name(bridge_service).is_err()
        {
            return Err("owner notifier bridge must be service@node");
        }
        if !valid_room(&raw.room) {
            return Err("owner notifier requires an explicit Matrix room ID");
        }
        if !valid_node(&raw.node) || xmsg::client::validate_service_name(&raw.service).is_err() {
            return Err("owner notifier requires a valid service and expected node");
        }
        if raw.service == bridge_service && raw.node == bridge_node {
            return Err("owner notifier cannot be its own Matrix bridge");
        }
        if !raw.state_dir.is_absolute() {
            return Err("owner notifier state_dir must be an absolute path");
        }
        let timezone = TimeZone::get(&raw.timezone)
            .map_err(|_| "owner notifier timezone must be an IANA name")?;
        let quiet = if raw.quiet_enabled {
            let start = parse_hour(&raw.quiet_start)?;
            let end = parse_hour(&raw.quiet_end)?;
            if start == end {
                return Err("owner notifier quiet_start and quiet_end must differ");
            }
            Some(QuietHours { start, end })
        } else {
            None
        };
        raw.limits.validate()?;
        Ok(Some(Self {
            bridge: raw.bridge,
            room: raw.room,
            node: raw.node,
            service: raw.service,
            state_dir: raw.state_dir,
            timezone,
            quiet,
            preview: raw.preview,
            retain_previews: raw.retain_previews,
            limits: raw.limits,
        }))
    }

    pub fn owner_date(&self, now: Timestamp) -> Date {
        now.to_zoned(self.timezone.clone()).date()
    }

    pub fn is_quiet(&self, now: Timestamp) -> bool {
        let Some(quiet) = &self.quiet else {
            return false;
        };
        let time = now.to_zoned(self.timezone.clone()).time();
        if quiet.start < quiet.end {
            (quiet.start..quiet.end).contains(&time)
        } else {
            time >= quiet.start || time < quiet.end
        }
    }

    pub fn next_quiet_start(&self, now: Timestamp) -> Option<Timestamp> {
        let quiet = self.quiet.as_ref()?;
        if self.is_quiet(now) {
            return Some(now);
        }
        let zdt = now.to_zoned(self.timezone.clone());
        let today = zdt
            .date()
            .at(
                quiet.start.hour(),
                quiet.start.minute(),
                quiet.start.second(),
                quiet.start.subsec_nanosecond(),
            )
            .to_zoned(self.timezone.clone())
            .ok()?;
        if today.timestamp() > now {
            return Some(today.timestamp());
        }
        zdt.date()
            .tomorrow()
            .ok()?
            .at(
                quiet.start.hour(),
                quiet.start.minute(),
                quiet.start.second(),
                quiet.start.subsec_nanosecond(),
            )
            .to_zoned(self.timezone.clone())
            .ok()
            .map(|next| next.timestamp())
    }

    pub fn preview(&self, text: &str) -> Option<String> {
        match self.preview {
            Preview::FirstLine => Some(first_line_preview(text)),
            Preview::None => None,
        }
    }
}

fn removed_control(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
        )
}

fn safe_markup_char(ch: char) -> char {
    match ch {
        '@' | '#' | '<' | '>' | '&' | '[' | ']' | '(' | ')' | '*' | '_' | '~' | '`' | '\\'
        | '|' => char::from_u32(u32::from(ch) + 0xfee0).expect("ASCII has fullwidth forms"),
        _ => ch,
    }
}

pub(super) fn matrix_text(text: &str) -> String {
    text.chars()
        .filter(|&ch| !removed_control(ch))
        .map(safe_markup_char)
        .collect()
}

fn first_line_preview(text: &str) -> String {
    let line = text
        .split([
            '\r', '\n', '\u{000b}', '\u{000c}', '\u{0085}', '\u{2028}', '\u{2029}',
        ])
        .next()
        .unwrap_or_default();
    if line.len() > MAX_LINE_BYTES {
        return WITHHELD.into();
    }
    let clean: String = line.chars().filter(|&ch| !removed_control(ch)).collect();
    if SENSITIVE_LINE.is_match(&clean) {
        return WITHHELD.into();
    }
    let mut result = String::new();
    for ch in clean.chars().take(MAX_PREVIEW_CHARS).map(safe_markup_char) {
        if result.len() + ch.len_utf8() > MAX_LINE_BYTES {
            break;
        }
        result.push(ch);
    }
    result
}

static SENSITIVE_LINE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r#"(?i)(?:\b(?:[a-z0-9]+[_-])*(?:password|passwd|passphrase|secret|token|access[_ -]?(?:key|token)|api[_ -]?key|authorization|credentials?)(?:[_-][a-z0-9]+)*\b["']?\s*[:=]"#,
        r"|\b(?:bearer\s+|private[-_ ]key\b|(?:gh[pousr]|xox[baprs])[_-])",
        r"|[A-Za-z0-9_+/-]{24,}",
        r"|\b(?:[a-z][a-z0-9+.-]*://|mailto:|matrix:|data:|file:)",
        r"|\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b",
        r#"|(?:^|[\s(\[<{'"=:,])/(?:\S|$)|\\\\|\b[a-z]:[/\\])"#
    ))
    .expect("valid owner notifier preview pattern")
});

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED: &str = r#"
enabled = true
bridge = "matrix-xmsg@bridge.node"
room = "!private:example.org"
node = "owner.node"
state_dir = "/var/lib/owner-notifier"
timezone = "America/Los_Angeles"
"#;

    #[test]
    fn config_disabled_and_defaults_are_explicit() {
        assert!(Config::parse("").unwrap().is_none());
        assert!(Config::parse("enabled = true").is_err());
        let config = Config::parse(REQUIRED).unwrap().unwrap();
        assert_eq!(config.service, "owner");
        assert_eq!(config.preview("Task blocked"), Some("Task blocked".into()));
        assert!(!config.retain_previews);
        assert_eq!(config.limits.global_per_minute, 3);
        assert_eq!(config.limits.burst, 3);
        assert_eq!(config.limits.sender_per_minute, 1);
        assert_eq!(config.limits.daily, 60);
        assert_eq!(config.limits.pending_age_secs, 86_400);
        assert_eq!(config.limits.bridge_ttl_secs, 180);
    }

    #[test]
    fn config_refuses_unsafe_or_ambiguous_values() {
        for (original, replacement) in [
            ("matrix-xmsg@bridge.node", "matrix-xmsg"),
            ("matrix-xmsg@bridge.node", "owner@owner.node"),
            ("!private:example.org", "#public:example.org"),
            ("/var/lib/owner-notifier", "relative"),
            ("America/Los_Angeles", "nowhere"),
        ] {
            assert!(Config::parse(&REQUIRED.replace(original, replacement)).is_err());
        }
        for extra in [
            "urgent = true",
            "channel = 'http'",
            "quiet_start = '25:00'",
            "quiet_end = '22:00'",
            "[limits]\npending_count = 257",
            "[limits]\nretry_window_secs = 2",
            "[limits]\nbridge_ttl_secs = 901",
        ] {
            assert!(
                Config::parse(&format!("{REQUIRED}\n{extra}")).is_err(),
                "{extra}"
            );
        }
    }

    #[test]
    fn local_quiet_hours_follow_dst_and_are_end_exclusive() {
        let config = Config::parse(REQUIRED).unwrap().unwrap();
        let utc = |time: &str| time.parse::<Timestamp>().unwrap();
        for instant in [
            "2026-03-08T06:00:00Z",
            "2026-03-08T14:59:59Z",
            "2026-11-01T08:30:00Z",
            "2026-11-01T09:30:00Z",
        ] {
            assert!(config.is_quiet(utc(instant)), "{instant}");
        }
        for instant in ["2026-03-08T05:59:59Z", "2026-03-08T15:00:00Z"] {
            assert!(!config.is_quiet(utc(instant)), "{instant}");
        }
        assert_eq!(
            config.owner_date(utc("2026-03-08T06:00:00Z")).to_string(),
            "2026-03-07"
        );
        let disabled = Config::parse(&format!("{REQUIRED}\nquiet_enabled = false"))
            .unwrap()
            .unwrap();
        assert!(!disabled.is_quiet(utc("2026-03-08T06:00:00Z")));
    }

    #[test]
    fn preview_only_uses_first_physical_line_and_can_be_disabled() {
        for separator in ["\r\n", "\n", "\r", "\u{0085}", "\u{2028}", "\u{2029}"] {
            assert_eq!(first_line_preview(&format!("A{separator}secret")), "A");
            assert_eq!(first_line_preview(&format!("{separator}secret")), "");
        }
        let config = Config::parse(&format!("{REQUIRED}\npreview = 'none'"))
            .unwrap()
            .unwrap();
        assert_eq!(config.preview("shareable first line"), None);
    }

    #[test]
    fn preview_suppresses_the_whole_line_and_bounds_safe_text() {
        for input in [
            "Approval blocked: token=secret",
            "OPENAI_API_KEY=fixture",
            "AWS_SECRET_ACCESS_KEY=fixture",
            "GITHUB_TOKEN=fixture",
            "DB_PASSWORD=fixture",
            r#"Approval blocked: "API_KEY": "secret""#,
            "Approval blocked: bEaReR example",
            "Approval blocked: https:\u{200b}//example.org/private",
            "Approval blocked: https://user:pw@example.org/?secret=1",
            "Approval blocked: /home/example/private",
            r"Approval blocked: C:\Users\example",
            r"Approval blocked: \\host\share",
            "Approval blocked: AB0123456789XY0123456789XYZ",
            &" ".repeat(MAX_LINE_BYTES + 1),
        ] {
            assert_eq!(first_line_preview(input), WITHHELD, "{input:?}");
        }
        assert_eq!(
            first_line_preview("See \u{202e}@room and <tag> **now**"),
            "See ＠room and ＜tag＞ ＊＊now＊＊"
        );
        assert_eq!(
            first_line_preview("build status=blocked"),
            "build status=blocked"
        );
        let preview = first_line_preview(&"短".repeat(170));
        assert_eq!(preview.chars().count(), MAX_PREVIEW_CHARS);
        assert!(preview.len() <= MAX_LINE_BYTES);
    }
}
