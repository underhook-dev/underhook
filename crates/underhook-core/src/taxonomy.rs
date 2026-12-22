use serde::{Deserialize, Serialize};
use std::borrow::Cow;

mod registry;
pub use registry::BOT_TAXONOMY;

/// Legacy two-bucket classification for known bots and crawlers, retained for
/// backwards compatibility while consumers migrate to `TrafficCategory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalBucket {
    VerifiedAgent,
    AiCrawler,
}

impl CanonicalBucket {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedAgent => "verified_agent",
            Self::AiCrawler => "ai_crawler",
        }
    }
}

/// Six mutually exclusive traffic categories used across classification,
/// analytics, and bot directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficCategory {
    Human,
    SearchCrawler,
    AiAssistant,
    AiTraining,
    UtilityBot,
    EvasiveBot,
}

impl TrafficCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::SearchCrawler => "search_crawler",
            Self::AiAssistant => "ai_assistant",
            Self::AiTraining => "ai_training",
            Self::UtilityBot => "utility_bot",
            Self::EvasiveBot => "evasive_bot",
        }
    }

    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Human => "Human",
            Self::SearchCrawler => "Search Crawler",
            Self::AiAssistant => "AI Assistant",
            Self::AiTraining => "AI Training",
            Self::UtilityBot => "Utility Bot",
            Self::EvasiveBot => "Evasive Bot",
        }
    }

    /// Lossily map a canonical category string or legacy bucket name into a
    /// `TrafficCategory`. Legacy buckets map as:
    /// - `verified_agent` / `verified_bot` -> `SearchCrawler`
    /// - `ai_crawler` -> `AiTraining`
    /// - `stealth_scraper` / `automated_abuse` -> `EvasiveBot`
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "human" => Self::Human,
            "search_crawler" | "verified_agent" | "verified_bot" | "search_engine"
            | "search_engines" => Self::SearchCrawler,
            "ai_assistant" | "ai_assistants" | "ai_search" => Self::AiAssistant,
            "ai_training" | "ai_crawler" | "ai_crawlers" => Self::AiTraining,
            "utility_bot" | "utility" | "seo" | "link_previews" | "monitors_webhooks"
            | "monitor" | "monitors" | "http_clients" => Self::UtilityBot,
            "evasive_bot" | "stealth_scraper" | "automated_abuse" | "scraper" | "scrapers" => {
                Self::EvasiveBot
            }
            _ => Self::Human,
        }
    }
}

/// Single canonical definition for a known bot or crawler across `underhook-core`,
/// SDKs, edge workers, harvesters, and bot directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BotDefinition {
    pub canonical_name: &'static str,
    pub family: &'static str,
    pub operator: &'static str,
    pub bucket: CanonicalBucket,
    pub traffic_category: TrafficCategory,
    pub directory_category: &'static str,
    pub is_primary_search: bool,
    pub is_search_crawler: bool,
    pub verifiable_by_ip: bool,
    pub ua_tokens: &'static [&'static str],
    /// Canonical bot names whose loaded CIDR ranges can verify/refute this bot.
    pub cidr_aliases: &'static [&'static str],
}

impl BotDefinition {
    /// True for user-triggered AI assistants (`ChatGPT-User`, `Claude-User`, etc.)
    /// and social/messaging link preview fetchers (`Slackbot`, `Discordbot`, etc.).
    pub const fn is_assistant_or_link_preview(&self) -> bool {
        matches!(
            self.directory_category.as_bytes(),
            b"ai_assistants" | b"link_previews"
        )
    }
}

/// True when an edge-verified bot category string identifies an AI assistant, AI search crawler, or link previewer.
pub fn is_assistant_or_link_preview_category(category: &str) -> bool {
    matches!(
        category.trim().to_ascii_lowercase().as_str(),
        "ai assistant"
            | "ai_assistant"
            | "ai_assistants"
            | "ai search"
            | "ai_search"
            | "ai search crawler"
            | "ai_search_crawler"
            | "page preview"
            | "page_preview"
            | "link_previews"
    )
}

pub fn all_bots() -> &'static [BotDefinition] {
    BOT_TAXONOMY
}

#[cfg(not(kani))]
mod ac_matcher {
    use std::collections::VecDeque;
    use std::sync::OnceLock;

    use super::{BOT_TAXONOMY, BotDefinition};

    const MAX_ASCII: usize = 128;

    struct AcNode {
        next: [u16; MAX_ASCII],
        /// Longest `(token_len, bot_idx)` among standard (non-iTMS, non-WebView-guarded) tokens.
        best_normal: Option<(u16, u16)>,
        /// Longest `(token_len, bot_idx)` among WebView-guarded tokens (`WhatsApp`, `Mastodon`).
        best_guarded: Option<(u16, u16)>,
    }

    impl AcNode {
        fn new() -> Self {
            Self {
                next: [0; MAX_ASCII],
                best_normal: None,
                best_guarded: None,
            }
        }
    }

    struct UaAutomaton {
        nodes: Vec<AcNode>,
        itms_idx: Option<usize>,
    }

    #[inline]
    fn pick_longer(a: Option<(u16, u16)>, b: Option<(u16, u16)>) -> Option<(u16, u16)> {
        match (a, b) {
            (Some((la, ia)), Some((lb, ib))) => {
                if lb > la || (lb == la && ib < ia) {
                    Some((lb, ib))
                } else {
                    Some((la, ia))
                }
            }
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        }
    }

    impl UaAutomaton {
        fn build() -> Self {
            let mut nodes = vec![AcNode::new()];
            let mut itms_idx = None;

            for (bot_idx, def) in BOT_TAXONOMY.iter().enumerate() {
                if def.canonical_name == "iTMS" {
                    itms_idx = Some(bot_idx);
                    continue;
                }
                let guarded = matches!(def.canonical_name, "WhatsApp" | "Mastodon");
                for &token in def.ua_tokens {
                    if token.is_empty() {
                        continue;
                    }
                    let mut state = 0usize;
                    for &raw_b in token.as_bytes() {
                        let b = raw_b.to_ascii_lowercase() as usize;
                        if b >= MAX_ASCII {
                            state = 0;
                            break;
                        }
                        if nodes[state].next[b] == 0 {
                            let next_id = nodes.len() as u16;
                            nodes.push(AcNode::new());
                            nodes[state].next[b] = next_id;
                        }
                        state = nodes[state].next[b] as usize;
                    }
                    if state != 0 {
                        let cand = Some((token.len() as u16, bot_idx as u16));
                        if guarded {
                            nodes[state].best_guarded =
                                pick_longer(nodes[state].best_guarded, cand);
                        } else {
                            nodes[state].best_normal = pick_longer(nodes[state].best_normal, cand);
                        }
                    }
                }
            }

            let mut fail = vec![0usize; nodes.len()];
            let mut queue = VecDeque::new();
            for c in 0..MAX_ASCII {
                let nxt = nodes[0].next[c] as usize;
                if nxt != 0 {
                    queue.push_back(nxt);
                }
            }
            while let Some(u) = queue.pop_front() {
                let f = fail[u];
                nodes[u].best_normal = pick_longer(nodes[u].best_normal, nodes[f].best_normal);
                nodes[u].best_guarded = pick_longer(nodes[u].best_guarded, nodes[f].best_guarded);
                for c in 0..MAX_ASCII {
                    let v = nodes[u].next[c] as usize;
                    if v != 0 {
                        fail[v] = nodes[f].next[c] as usize;
                        queue.push_back(v);
                    } else {
                        nodes[u].next[c] = nodes[f].next[c];
                    }
                }
            }

            Self { nodes, itms_idx }
        }

        fn find_best(
            &self,
            ua: &str,
            is_real_browser: bool,
            declares_compatible: bool,
        ) -> Option<&'static BotDefinition> {
            let allow_guarded = !is_real_browser || declares_compatible;
            let mut best: Option<(u16, u16)> = None;

            if let Some(itms_i) = self.itms_idx {
                let trimmed = ua.trim().as_bytes();
                if (trimmed.len() == 4 && trimmed.eq_ignore_ascii_case(b"itms"))
                    || (trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case(b"itms/"))
                {
                    best = Some((4, itms_i as u16));
                }
            }

            let mut state = 0usize;
            for &raw_b in ua.as_bytes() {
                let b = raw_b.to_ascii_lowercase() as usize;
                state = if b < MAX_ASCII {
                    self.nodes[state].next[b] as usize
                } else {
                    0
                };
                let node = &self.nodes[state];
                if let Some(hit) = node.best_normal {
                    best = pick_longer(best, Some(hit));
                }
                if allow_guarded && let Some(hit) = node.best_guarded {
                    best = pick_longer(best, Some(hit));
                }
            }

            best.map(|(_, idx)| &BOT_TAXONOMY[idx as usize])
        }
    }

    static UA_AUTOMATON: OnceLock<UaAutomaton> = OnceLock::new();

    pub fn match_bot(
        ua: &str,
        is_real_browser: bool,
        declares_compatible: bool,
    ) -> Option<&'static BotDefinition> {
        UA_AUTOMATON.get_or_init(UaAutomaton::build).find_best(
            ua,
            is_real_browser,
            declares_compatible,
        )
    }
}

/// Match a User-Agent string against the canonical taxonomy using longest-token-first
/// case-insensitive substring matching so `Applebot-Extended` always beats `Applebot`,
/// `Googlebot-Image` beats `Googlebot`, and `Meta-ExternalFetcher` beats `Meta-ExternalAgent`.
pub fn match_bot_from_ua(ua: &str) -> Option<&'static BotDefinition> {
    if ua.is_empty() {
        return None;
    }
    let is_real_browser = crate::facts::has_real_browser_signature(ua);
    let declares_compatible = crate::facts::contains_ascii_ignore_case(ua, b"compatible;");
    #[cfg(not(kani))]
    {
        ac_matcher::match_bot(ua, is_real_browser, declares_compatible)
    }
    #[cfg(kani)]
    {
        let trimmed = ua.trim().as_bytes();
        let mut best: Option<(usize, &'static BotDefinition)> = None;
        for def in BOT_TAXONOMY {
            if def.canonical_name == "iTMS" {
                if (trimmed.len() == 4 && trimmed.eq_ignore_ascii_case(b"itms"))
                    || (trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case(b"itms/"))
                {
                    if best.is_none_or(|(best_len, _)| 4 > best_len) {
                        best = Some((4, def));
                    }
                }
                continue;
            }
            if matches!(def.canonical_name, "WhatsApp" | "Mastodon")
                && is_real_browser
                && !declares_compatible
            {
                continue;
            }
            for token in def.ua_tokens {
                if crate::facts::contains_ascii_ignore_case_str(ua, token) {
                    let len = token.len();
                    if best.is_none_or(|(best_len, _)| len > best_len) {
                        best = Some((len, def));
                    }
                }
            }
        }
        best.map(|(_, def)| def)
    }
}

/// Look up a bot definition by canonical name, lowercase family slug, or UA token.
pub fn lookup_bot_by_name(name: &str) -> Option<&'static BotDefinition> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    BOT_TAXONOMY.iter().find(|def| {
        def.canonical_name.eq_ignore_ascii_case(trimmed)
            || def.family.eq_ignore_ascii_case(trimmed)
            || def
                .ua_tokens
                .iter()
                .any(|tok| tok.eq_ignore_ascii_case(trimmed))
    })
}

/// True when `s` is a valid canonical bot-family key (`1..=64` ASCII `[a-z0-9._ -]`).
pub fn is_valid_bot_family_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b' '))
}

/// Strict canonical bot-family normalization shared by SDK evaluation and API validation.
///
/// Maps known taxonomy names, families, UA tokens, and compact hyphen/underscore/space
/// aliases onto their canonical family slug, while preserving unknown/invalid characters
/// verbatim so API validation (`is_valid_bot_family_key`) can reject malformed input.
pub fn canonicalize_bot_family(raw: &str) -> String {
    let key = raw.trim().to_ascii_lowercase();
    if key.is_empty() {
        return key;
    }
    if let Some(def) = lookup_bot_by_name(&key) {
        return def.family.to_string();
    }
    let compact: String = key
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .collect();
    match compact.as_str() {
        "headlessbrowser" | "headlesschrome" => return "headless-chrome".to_string(),
        "scrapy" => return "scrapy".to_string(),
        _ => {}
    }
    if !compact.is_empty() {
        for def in BOT_TAXONOMY {
            let fam_compact: String = def
                .family
                .chars()
                .filter(|c| !matches!(c, '-' | '_' | ' '))
                .collect();
            let name_compact: String = def
                .canonical_name
                .to_ascii_lowercase()
                .chars()
                .filter(|c| !matches!(c, '-' | '_' | ' '))
                .collect();
            if fam_compact.eq_ignore_ascii_case(&compact)
                || name_compact.eq_ignore_ascii_case(&compact)
            {
                return def.family.to_string();
            }
        }
    }
    key
}

/// Lossy slug sanitizer for observed/uncatalogued telemetry bot names (collapsing symbols
/// like `/`, `+`, `(`, `:` into `-` and capping length at 64 ASCII bytes).
pub fn sanitize_bot_family_slug(raw: &str) -> String {
    let canonical = canonicalize_bot_family(raw);
    if canonical.is_empty() || is_valid_bot_family_key(&canonical) {
        return canonical;
    }
    let mut slug = String::with_capacity(canonical.len().min(64));
    let mut prev_sep = false;
    for ch in canonical.chars() {
        if slug.len() >= 64 {
            break;
        }
        if matches!(ch, 'a'..='z' | '0'..='9' | '.' | '_' | '-' | ' ') {
            slug.push(ch);
            prev_sep = ch == '-';
        } else if !prev_sep && !slug.is_empty() {
            slug.push('-');
            prev_sep = true;
        }
    }
    slug.trim_matches(['-', ' ']).to_string()
}

/// Resolve the canonical bot definition from both `ua` and an optional `bot_name`.
/// When both match bots operated by the same operator (for example, an operator-wide IP feed
/// labeled `Applebot`, `GoogleOther`, or `Claude-SearchBot` while the User-Agent declares
/// `Applebot-Extended`, `Googlebot`, or `ClaudeBot`), the User-Agent's specific bot wins.
pub fn resolve_bot(ua: &str, bot_name: Option<&str>) -> Option<&'static BotDefinition> {
    let ua_match = match_bot_from_ua(ua);
    let name_match = bot_name.and_then(|n| lookup_bot_by_name(n).or_else(|| match_bot_from_ua(n)));

    match (ua_match, name_match) {
        (Some(u), Some(n)) => {
            if u.operator == n.operator {
                Some(u)
            } else {
                Some(n)
            }
        }
        (Some(u), None) => Some(u),
        (None, Some(n)) => Some(n),
        (None, None) => None,
    }
}

/// Map Cloudflare's `verifiedBotCategory` string into one of Underhook's
/// six mutually exclusive `TrafficCategory` values.
pub fn classify_cf_verified_category(cf_cat: &str) -> TrafficCategory {
    match cf_cat.trim().to_ascii_lowercase().as_str() {
        "search engine crawler" | "search_engine" | "search_crawler" | "search_engine_crawler" => {
            TrafficCategory::SearchCrawler
        }
        "ai assistant" | "ai search" | "ai search crawler" | "ai_assistant" | "ai_search"
        | "ai_search_crawler" => TrafficCategory::AiAssistant,
        "ai crawler" | "ai training" | "ai_crawler" | "ai_training" => TrafficCategory::AiTraining,
        "search engine optimization"
        | "page preview"
        | "monitoring & analytics"
        | "webhooks"
        | "feed fetcher"
        | "security"
        | "advertising & marketing"
        | "aggregator"
        | "archiver"
        | "academic research"
        | "accessibility"
        | "other" => TrafficCategory::UtilityBot,
        _ => TrafficCategory::UtilityBot,
    }
}

const MAX_UA_IDENTITY_LEN: usize = 48;

const GENERIC_UA_TOKENS: &[&str] = &[
    "mozilla",
    "applewebkit",
    "webkit",
    "khtml",
    "chrome",
    "crios",
    "safari",
    "firefox",
    "fxios",
    "gecko",
    "edg",
    "edga",
    "edgios",
    "opr",
    "opera",
    "version",
    "mobile",
    "presto",
    "trident",
    "msie",
    "samsungbrowser",
    "build",
    "linux",
    "windows",
    "macintosh",
    "android",
    "iphone",
    "ipad",
    "ipod",
    "compatible",
    "like",
    "x11",
    "win64",
    "wow64",
    "x64",
    "x86_64",
    "amd64",
    "arm64",
    "aarch64",
    "cros",
    "ubuntu",
    "fedora",
    "debian",
    "intel",
    "cpu",
    "mac",
    "os",
    "nt",
    "u",
    "wv",
    "tablet",
    "phone",
    "desktop",
];

/// Words that name automation when they appear in a token. Kept to words no browser or in-app
/// shell uses: `watch` (AirWatch Browser, Apple Watch), `check` (`csh-store-checkout`), `rss`
/// (Android build `S1RSS32`), `ping` (`Shopping`) and `health` appear in real browsers'
/// User-Agents. `bot` is matched as a word in
/// [`contains_bot_keyword`].
const COMMENT_BOT_KEYWORDS: &[&str] = &[
    "crawl",
    "spider",
    "scrap",
    "scan",
    "fetch",
    "index",
    "monitor",
    "probe",
    "preview",
    "archiv",
    "validator",
    "checker",
    "audit",
    "agent",
    "proxy",
    "uptime",
    "synthetic",
    "headless",
];

fn is_generic_ua_token(tok: &str) -> bool {
    GENERIC_UA_TOKENS
        .iter()
        .any(|g| tok.eq_ignore_ascii_case(g))
}

fn is_locale_tag(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.len() == 2 {
        return bytes.iter().all(u8::is_ascii_alphabetic);
    }
    if bytes.len() == 5 && (bytes[2] == b'-' || bytes[2] == b'_') {
        return bytes[0].is_ascii_alphabetic()
            && bytes[1].is_ascii_alphabetic()
            && bytes[3].is_ascii_alphabetic()
            && bytes[4].is_ascii_alphabetic();
    }
    false
}

fn is_generic_comment_segment(seg: &str) -> bool {
    let trimmed = seg.trim();
    if trimmed.is_empty() || is_locale_tag(trimmed) {
        return true;
    }
    if is_generic_ua_token(trimmed) {
        return true;
    }
    // Check first whitespace/comma-separated word (e.g. "Windows NT 10.0",
    // "Intel Mac OS X 10_15_7", "KHTML, like Gecko", "Android 14", "CPU iPhone OS ...").
    let first_word = trimmed
        .split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ':')
        .next()
        .unwrap_or("");
    if first_word.eq_ignore_ascii_case("rv") || is_generic_ua_token(first_word) {
        return true;
    }
    // Skip segments whose words are all generic tokens or numeric version numbers.
    trimmed
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .all(|w| {
            w.is_empty()
                || is_generic_ua_token(w)
                || w.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// Names of people's devices and apps that contain a bot word: the phone maker CUBOT
/// (`Android 6.0; CUBOT MAX`), CamScanner, Skyscanner, AdobeScan, DocScan, GeniusScan, and iRobot.
const NOT_BOT_NAMES: &[&str] = &[
    "cubot",
    "camscanner",
    "skyscanner",
    "adobescan",
    "docscan",
    "geniusscan",
    "irobot",
];

fn has_bot_word_ascii(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 3 {
        return false;
    }
    let mut i = 0;
    while i + 3 <= b.len() {
        if b[i..i + 3].eq_ignore_ascii_case(b"bot") {
            let next_ok = if i + 3 >= b.len() {
                true
            } else {
                let nb = b[i + 3];
                !(nb.is_ascii_alphabetic() && !nb.eq_ignore_ascii_case(&b's'))
            };
            if next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[cfg(not(kani))]
mod bot_kw_ac {
    use std::collections::VecDeque;
    use std::sync::OnceLock;

    use super::{COMMENT_BOT_KEYWORDS, NOT_BOT_NAMES};

    const MAX_ASCII: usize = 128;
    const FLAG_NOT_BOT: u8 = 1 << 0;
    const FLAG_COMMENT_KW: u8 = 1 << 1;

    struct Node {
        next: [u16; MAX_ASCII],
        flags: u8,
    }

    impl Node {
        fn new() -> Self {
            Self {
                next: [0; MAX_ASCII],
                flags: 0,
            }
        }
    }

    struct KwAc {
        nodes: Vec<Node>,
    }

    impl KwAc {
        fn build() -> Self {
            let mut nodes = vec![Node::new()];
            let mut insert = |pat: &str, flag: u8| {
                let mut state = 0usize;
                for &raw in pat.as_bytes() {
                    let c = raw.to_ascii_lowercase() as usize;
                    if c >= MAX_ASCII {
                        return;
                    }
                    if nodes[state].next[c] == 0 {
                        let id = nodes.len() as u16;
                        nodes.push(Node::new());
                        nodes[state].next[c] = id;
                    }
                    state = nodes[state].next[c] as usize;
                }
                if state != 0 {
                    nodes[state].flags |= flag;
                }
            };
            for &name in NOT_BOT_NAMES {
                insert(name, FLAG_NOT_BOT);
            }
            for &kw in COMMENT_BOT_KEYWORDS {
                insert(kw, FLAG_COMMENT_KW);
            }
            let mut fail = vec![0usize; nodes.len()];
            let mut q = VecDeque::new();
            for c in 0..MAX_ASCII {
                let nxt = nodes[0].next[c] as usize;
                if nxt != 0 {
                    q.push_back(nxt);
                }
            }
            while let Some(u) = q.pop_front() {
                let f = fail[u];
                nodes[u].flags |= nodes[f].flags;
                for c in 0..MAX_ASCII {
                    let v = nodes[u].next[c] as usize;
                    if v != 0 {
                        fail[v] = nodes[f].next[c] as usize;
                        q.push_back(v);
                    } else {
                        nodes[u].next[c] = nodes[f].next[c];
                    }
                }
            }
            Self { nodes }
        }

        fn scan(&self, s: &str) -> u8 {
            let mut state = 0usize;
            let mut out = 0u8;
            for &raw in s.as_bytes() {
                let b = raw.to_ascii_lowercase() as usize;
                state = if b < MAX_ASCII {
                    self.nodes[state].next[b] as usize
                } else {
                    0
                };
                out |= self.nodes[state].flags;
            }
            out
        }
    }

    static AC: OnceLock<KwAc> = OnceLock::new();

    #[inline]
    pub fn scan(s: &str) -> (bool, bool) {
        let f = AC.get_or_init(KwAc::build).scan(s);
        ((f & FLAG_NOT_BOT) != 0, (f & FLAG_COMMENT_KW) != 0)
    }
}

fn contains_bot_keyword(seg: &str) -> bool {
    #[cfg(not(kani))]
    {
        let (has_exception, has_kw) = bot_kw_ac::scan(seg);
        if !has_exception {
            return has_kw || has_bot_word_ascii(seg);
        }
    }
    #[cfg(kani)]
    {
        let has_exception = NOT_BOT_NAMES
            .iter()
            .any(|name| crate::facts::contains_ascii_ignore_case(seg, name.as_bytes()));
        if !has_exception {
            return has_bot_word_ascii(seg)
                || COMMENT_BOT_KEYWORDS
                    .iter()
                    .any(|kw| crate::facts::contains_ascii_ignore_case(seg, kw.as_bytes()));
        }
    }
    let mut lower = seg.to_ascii_lowercase();
    for name in NOT_BOT_NAMES {
        if lower.contains(name) {
            lower = lower.replace(name, " ");
        }
    }
    let bot_word = lower.match_indices("bot").any(|(at, _)| {
        let next = lower[at + 3..].chars().next();
        !next.is_some_and(|c| c.is_ascii_alphabetic() && c != 's')
    });
    bot_word || COMMENT_BOT_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn sanitize_identity_token(raw: &str, allow_spaces: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Reject URLs, emails, leading punctuation, or illegal characters instead of
    // mutating XSS/injection payloads into garbage tokens.
    if trimmed.starts_with('+')
        || trimmed.starts_with('.')
        || trimmed.starts_with('-')
        || trimmed.contains("://")
        || trimmed.contains('@')
    {
        return None;
    }
    // Fast zero-alloc rejection for known generic browser/OS tokens and locale tags.
    if is_generic_ua_token(trimmed) || is_locale_tag(trimmed) {
        return None;
    }

    let mut out = String::with_capacity(trimmed.len().min(MAX_UA_IDENTITY_LEN));
    let mut prev_space = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            if out.len() < MAX_UA_IDENTITY_LEN {
                out.push(ch);
            }
            prev_space = false;
        } else if allow_spaces && ch == ' ' {
            if !prev_space && out.len() < MAX_UA_IDENTITY_LEN {
                out.push(' ');
            }
            prev_space = true;
        } else {
            return None;
        }
    }

    let cleaned = out.trim_end_matches([' ', '.', '-']);
    let alpha_count = cleaned.bytes().filter(u8::is_ascii_alphabetic).count();
    if cleaned.len() < 2 || alpha_count < 2 {
        return None;
    }
    if is_generic_ua_token(cleaned) || is_locale_tag(cleaned) {
        return None;
    }
    Some(cleaned.to_string())
}

fn parse_product_token(raw: &str, allow_spaces_in_name: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('+')
        || trimmed.contains("://")
        || trimmed.contains('@')
    {
        return None;
    }
    if let Some((prod, ver)) = trimmed.split_once('/') {
        let ver = ver.trim();
        // Reject malformed slash sequences or URL-like paths (`http://...`, `foo/`).
        if ver.is_empty()
            || ver.starts_with('/')
            || ver.bytes().any(|b| {
                b < 0x20
                    || b == 0x7f
                    || matches!(b, b'<' | b'>' | b'"' | b'\'' | b';' | b'{' | b'}' | b'`')
            })
        {
            return None;
        }
        // Ignore Android `Build/<id>` device model tags inside comments.
        if prod
            .split_ascii_whitespace()
            .last()
            .is_some_and(|w| w.eq_ignore_ascii_case("build"))
        {
            return None;
        }
        sanitize_identity_token(prod, allow_spaces_in_name)
    } else {
        None
    }
}

/// Rendering-engine markers every real browser User-Agent has carried since the mid-2000s.
const BROWSER_ENGINE_MARKERS: &[&str] = &[
    "applewebkit",
    "khtml",
    "gecko",
    "trident/",
    "presto/",
    "goanna/",
    "servo/",
    "treco/",
];

fn has_browser_engine(ua: &str) -> bool {
    BROWSER_ENGINE_MARKERS
        .iter()
        .any(|m| crate::facts::contains_ascii_ignore_case(ua, m.as_bytes()))
}

/// Browsers that name themselves inside `(compatible; ...)`, the convention Internet Explorer
/// started (`compatible; MSIE 10.0`, `compatible; Konqueror/3.2`, `compatible; IBrowse 3.0`).
const COMPATIBLE_BROWSER_NAMES: &[&str] = &["msie", "konqueror", "ibrowse"];

/// Whether a `(...)` comment declares the client a bot. The first comment of a User-Agent with a
/// rendering engine is the browser's own platform comment, whose products are devices, shells
/// and old browsers (`Silk/1.0`, `IEMobile/11.0`, `Nokia200/11.64`, `compatible; Konqueror/3.2`),
/// and later comments can hold in-app metadata (`Instagram 406.0 Android (...; IABMV/1)`), so
/// those declare only through `compatible` in a later comment
/// (`Safari/537.36 (compatible; meta-webindexer/1.1)`) or a contact. Without a rendering engine,
/// `compatible` declares in any comment (`Mozilla/5.0 (compatible; SiteAudit/1.0)`), while a
/// bare platform comment stays a device (`Mozilla/5.0 (Nintendo 3DS; U; ; en)`).
fn comment_declares_bot(index: usize, comment: &str, has_engine: bool) -> bool {
    let mut is_compatible = false;
    for seg in comment.split(';').map(str::trim) {
        let first_word = seg.split([' ', '/']).next().unwrap_or("");
        if COMPATIBLE_BROWSER_NAMES
            .iter()
            .any(|b| first_word.eq_ignore_ascii_case(b))
        {
            return contact_host(comment).is_some();
        }
        is_compatible |= seg.eq_ignore_ascii_case("compatible");
    }
    (is_compatible && (index > 0 || !has_engine)) || contact_host(comment).is_some()
}

fn extract_from_comments(comments: &[Cow<'_, str>], has_engine: bool) -> Option<String> {
    let mut stack_declared = [false; 8];
    let heap_declared: Vec<bool>;
    let declared_slice: &[bool] = if comments.len() <= stack_declared.len() {
        for (i, c) in comments.iter().enumerate() {
            stack_declared[i] = comment_declares_bot(i, c, has_engine);
        }
        &stack_declared[..comments.len()]
    } else {
        heap_declared = comments
            .iter()
            .enumerate()
            .map(|(i, c)| comment_declares_bot(i, c, has_engine))
            .collect();
        &heap_declared
    };

    // Pass 1: Explicit `Product/Version` (e.g. `compatible; AcmeBot/2.0`,
    // `CustomAgent/0.1; +https://...`).
    for (comment, &declared) in comments.iter().zip(declared_slice) {
        for seg in comment.split(';') {
            let trimmed = seg.trim();
            if is_generic_comment_segment(trimmed) || !(declared || contains_bot_keyword(trimmed)) {
                continue;
            }
            if let Some(id) = parse_product_token(trimmed, true) {
                return Some(id);
            }
        }
    }

    // Pass 2: Bare identifiers (`compatible; lightspeed`, `internal-health-probe`), never
    // device model names like `Pixel 8`.
    for (comment, &declared) in comments.iter().zip(declared_slice) {
        for seg in comment.split(';') {
            let trimmed = seg.trim();
            if trimmed.contains('/') || is_generic_comment_segment(trimmed) {
                continue;
            }
            if (declared || contains_bot_keyword(trimmed))
                && let Some(id) = sanitize_identity_token(trimmed, true)
            {
                return Some(id);
            }
        }
    }

    None
}

/// A User-Agent split along RFC 9110 `product *( RWS ( product / comment ) )`: products before
/// the first comment, top-level comment text (nested `( ... )` dropped, so
/// `(compatible; meta-webindexer/1.1 (+https://...))` reads `compatible; meta-webindexer/1.1`),
/// and products after it. `;` between top-level products separates them like whitespace, as in
/// `(KHTML, like Gecko); compatible; AzureAI-SearchBot/1.0;`.
struct UaParts<'a> {
    leading: Vec<&'a str>,
    comments: Vec<Cow<'a, str>>,
    trailing: Vec<&'a str>,
}

fn push_token<'a>(parts: &mut UaParts<'a>, tok: &'a str, seen_comment: bool) {
    if seen_comment {
        parts.trailing.push(tok);
    } else {
        parts.leading.push(tok);
    }
}

fn split_ua(ua: &str) -> UaParts<'_> {
    let mut parts = UaParts {
        leading: Vec::new(),
        comments: Vec::new(),
        trailing: Vec::new(),
    };
    let mut depth: usize = 0;
    let mut comment_start: usize = 0;
    let mut nested_comment: Option<String> = None;
    let mut token_start: Option<usize> = None;
    let mut seen_comment = false;
    for (idx, ch) in ua.char_indices() {
        match ch {
            '(' => {
                if depth == 0 {
                    if let Some(start) = token_start.take() {
                        push_token(&mut parts, &ua[start..idx], seen_comment);
                    }
                    comment_start = idx + 1;
                    nested_comment = None;
                } else if depth == 1 && nested_comment.is_none() {
                    nested_comment = Some(ua[comment_start..idx].to_string());
                }
                depth += 1;
            }
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    let cow = match nested_comment.take() {
                        Some(owned) => Cow::Owned(owned),
                        None => Cow::Borrowed(&ua[comment_start..idx]),
                    };
                    parts.comments.push(cow);
                    seen_comment = true;
                }
            }
            ' ' | '\t' | ';' if depth == 0 => {
                if let Some(start) = token_start.take() {
                    push_token(&mut parts, &ua[start..idx], seen_comment);
                }
            }
            // A stray `)` outside a comment stays part of its token so malformed or XSS
            // payloads fail sanitization cleanly.
            _ if depth == 0 => {
                token_start.get_or_insert(idx);
            }
            _ if depth == 1 => {
                if let Some(ref mut owned) = nested_comment {
                    owned.push(ch);
                }
            }
            _ => {}
        }
    }
    if depth == 0
        && let Some(start) = token_start
    {
        push_token(&mut parts, &ua[start..], seen_comment);
    }
    parts
}

/// Top-level domains accepted for a bare domain or e-mail in a User-Agent. A URL needs none.
const CONTACT_TLDS: &[&str] = &[
    "com", "net", "org", "io", "co", "ai", "app", "dev", "info", "biz", "fr", "de", "ru", "uk",
    "nl", "eu", "jp", "cn", "me", "us", "xyz", "site", "tech", "cloud",
];

/// A host-shaped run of letters, digits, `.` and `-`. When `any_tld` is false (bare non-URL
/// text), the first label must start with an ASCII letter (`brokenlinkcheck.com`, never the
/// version `1.7412.EU`) and the TLD must appear in `CONTACT_TLDS`. When `any_tld` is true
/// (explicit URL hosts), RFC 1123 digit-leading domains (`80legs.com`, `360.cn`) and valid
/// punycode TLDs (`xn--p1ai`) are admitted while IPv4/IPv6 literals and hyphen-edged labels are
/// rejected.
fn as_host(run: &str, any_tld: bool) -> Option<&str> {
    let run = if any_tld {
        run.trim_end_matches('.')
    } else {
        run.trim_matches(['.', '-'])
    };
    let run = run
        .get(..4)
        .filter(|p| p.eq_ignore_ascii_case("www."))
        .map_or(run, |_| &run[4..]);
    let mut labels = run.split('.');
    let first = labels.next()?;
    let tld = labels.next_back()?;
    let first_ok = if any_tld {
        first.starts_with(|c: char| c.is_ascii_alphanumeric())
    } else {
        first.starts_with(|c: char| c.is_ascii_alphabetic())
    };
    let tld_ok = if any_tld {
        (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
            || (tld.len() >= 6
                && tld.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("xn--"))
                && tld.as_bytes()[4].is_ascii_alphanumeric()
                && tld.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
                && tld.as_bytes()[4..]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-'))
    } else {
        CONTACT_TLDS.iter().any(|t| tld.eq_ignore_ascii_case(t))
    };
    (first_ok
        && tld_ok
        && run
            .split('.')
            .all(|l| !l.is_empty() && (!any_tld || (!l.starts_with('-') && !l.ends_with('-')))))
    .then_some(run)
}

/// Consumer in-app WebView tokens that look like bare domains when appended to a real browser UA.
const CONSUMER_WEBVIEW_DOMAIN_TOKENS: &[&str] = &["mail.ru", "web.de", "bsky.app"];

fn is_all_caps_two_letter_tld(host: &str) -> bool {
    let Some((_, tld)) = host.rsplit_once('.') else {
        return false;
    };
    tld.len() == 2 && tld.bytes().all(|b| b.is_ascii_uppercase())
}

/// The host a User-Agent gives as its operator's contact: a URL (`(+https://whatis.contentkingapp.com)`),
/// an e-mail (`collection@infegy.com`) or a bare domain (`PrintFriendly.com`,
/// `brokenlinkcheck.com/1.2`). Browsers never carry one; the Ecosia browser's
/// `android@158.0.0.0` is a version, not an e-mail, Android Build IDs like `Build/TP1A.220624.EU`
/// are firmware tags, and consumer WebViews (`Mail.Ru`, `Web.de`, `Bsky.app`) are human apps.
fn find_ascii_ignore_case(haystack: &str, needle_lower: &[u8]) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle_lower.len();
    if n == 0 || n > h.len() {
        return None;
    }
    let first = needle_lower[0];
    let limit = h.len() - n;
    let mut i = 0;
    while i <= limit {
        if h[i].to_ascii_lowercase() == first {
            let mut ok = true;
            let mut j = 1;
            while j < n {
                if h[i + j].to_ascii_lowercase() != needle_lower[j] {
                    ok = false;
                    break;
                }
                j += 1;
            }
            if ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn contact_host(ua: &str) -> Option<String> {
    if !ua.contains('.') {
        return None;
    }
    let is_host_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-');
    let url_start = [
        b"http://".as_slice(),
        b"https://".as_slice(),
        b"www.".as_slice(),
    ]
    .iter()
    .filter_map(|marker| {
        find_ascii_ignore_case(ua, marker).map(|at| {
            if *marker == b"www." {
                at
            } else {
                at + marker.len()
            }
        })
    })
    .min();
    if let Some(start) = url_start {
        let end = ua[start..]
            .find(|c: char| !is_host_char(c))
            .map_or(ua.len(), |e| start + e);
        if let Some(host) = as_host(&ua[start..end], true) {
            return sanitize_identity_token(host, false);
        }
    }
    let has_browser_engine = crate::facts::contains_ascii_ignore_case(ua, b"applewebkit/")
        || crate::facts::contains_ascii_ignore_case(ua, b"gecko/");
    let bytes = ua.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && !is_host_char(bytes[i] as char) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && is_host_char(bytes[i] as char) {
            i += 1;
        }
        if start == i {
            continue;
        }
        let run = &ua[start..i];
        // Skip Android firmware Build IDs (`Build/TP1A.220624.EU`, `Build/SKQ1.211006.CN`).
        let preceded_by_build = start >= 6 && ua[..start].ends_with("Build/");
        if preceded_by_build || is_all_caps_two_letter_tld(run) {
            continue;
        }
        let Some(host) = as_host(run, false) else {
            continue;
        };
        if has_browser_engine
            && !ua[..start].ends_with('@')
            && CONSUMER_WEBVIEW_DOMAIN_TOKENS
                .iter()
                .any(|tok| host.eq_ignore_ascii_case(tok))
        {
            continue;
        }
        if let Some(clean) = sanitize_identity_token(host, false) {
            return Some(clean);
        }
    }
    None
}

/// The name an uncatalogued User-Agent declares for itself, or `None` when it declares none.
///
/// This is the one decision on whether a browser-looking User-Agent names itself a bot:
/// `classify_traffic_metadata` counts a `browser_unverified` request as a person only when
/// this returns `None`. Real browsers append open-ended vendor and in-app tokens
/// (`YaBrowser/26.10`, `GSA/449.2`, `Instagram 312.0`, `MicroMessenger/8.0`), so a token after
/// the browser's own comments counts only when the User-Agent declares it:
///
/// - a leading non-generic product (`Alertmanager/0.34.2`, `Mozilla/5.0 FastmailUA/1.0`,
///   `my-health-probe (outside)`);
/// - a product or `compatible;` entry inside a comment
///   (`Mozilla/5.0 (compatible; CustomCrawl/1.2; +https://...)`);
/// - a trailing token with a bot word (`... Safari/537.36 CustomScraper/1.0`, `...; 360Spider`),
///   after a bare `compatible` (`(KHTML, like Gecko); compatible; AzureAI-SearchBot/1.0;`), or
///   in a User-Agent without a rendering engine (`... WindowsPowerShell/5.1`);
/// - a contact URL, e-mail or domain, named by its host.
///
/// Empty, malformed, control-character and XSS strings return `None`. Checked against the
/// crawler-user-agents and isbot crawler and browser corpora.
/// If the entire User-Agent is a bare `http://` or `https://` URL, return its normalized host.
pub fn bare_url_ua_host(ua: &str) -> Option<String> {
    let trimmed = ua.trim();
    let lower = trimmed.to_ascii_lowercase();
    let rest = if lower.starts_with("https://") {
        &trimmed[8..]
    } else if lower.starts_with("http://") {
        &trimmed[7..]
    } else {
        return None;
    };
    let host_end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-')))
        .unwrap_or(rest.len());
    as_host(&rest[..host_end], true).map(|h| h.to_ascii_lowercase())
}

/// True when a User-Agent is a bare `http://` or `https://` URL containing exploit or
/// vulnerability-scanner probe paths (e.g. `http://victim.example/wp-admin/install.php?step=1`).
/// Prevents exploit probes from being named after the target site or mislabelled as benign utility bots.
pub fn is_bare_url_probe_ua(ua: &str) -> bool {
    let trimmed = ua.trim();
    let tb = trimmed.as_bytes();
    if !(tb.len() >= 7 && tb[..7].eq_ignore_ascii_case(b"http://")
        || tb.len() >= 8 && tb[..8].eq_ignore_ascii_case(b"https://"))
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    const PROBE_MARKERS: &[&str] = &[
        "/wp-admin",
        "/wp-login",
        "/wp-content",
        "/wp-includes",
        "install.php",
        "xmlrpc.php",
        ".php",
        "/.env",
        "/.git",
        "/cgi-bin",
        "/phpmyadmin",
        "/pma/",
        "cmd=",
        "eval(",
        "base64_decode",
        "<?php",
        "union select",
        "jndi:",
    ];
    PROBE_MARKERS.iter().any(|m| lower.contains(m))
}

pub fn extract_ua_identity(ua: &str) -> Option<String> {
    let trimmed = ua.trim();
    if trimmed.is_empty() {
        return None;
    }
    extract_ua_identity_with_forged(
        trimmed,
        crate::facts::detect_forged_browser_ua_typo(trimmed).is_some(),
    )
}

pub(crate) fn extract_ua_identity_with_forged(ua: &str, has_forged_typo: bool) -> Option<String> {
    let trimmed = ua.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Reject illegal HTTP control bytes (CR, LF, NUL, ESC, DEL, etc.) outright.
    if trimmed
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return None;
    }
    // Never extract the target site's domain from bare exploit-probe URLs stuffed into User-Agent.
    if is_bare_url_probe_ua(trimmed) {
        return None;
    }
    // Never extract forged browser typos (e.g. `Mozlila/5.0 ...`) as benign bot identities.
    if has_forged_typo {
        return None;
    }
    let parts = split_ua(trimmed);
    let product_or_bare = |tok: &str| {
        parse_product_token(tok, false).or_else(|| {
            (!tok.contains('/'))
                .then(|| sanitize_identity_token(tok, false))
                .flatten()
        })
    };

    // 1. Leading non-generic `Product/Version` before any comment, then a bare product.
    for tok in &parts.leading {
        if let Some(id) = parse_product_token(tok, false) {
            return Some(id);
        }
    }
    for tok in &parts.leading {
        if !tok.contains('/')
            && let Some(id) = sanitize_identity_token(tok, false)
        {
            return Some(id);
        }
    }

    // 2. Bot identities inside `(...)` comments.
    let has_engine = has_browser_engine(trimmed);
    if let Some(id) = extract_from_comments(&parts.comments, has_engine) {
        return Some(id);
    }

    // 3. Trailing tokens only when declared: a bot word in the token, a bare `compatible` before
    //    it, or no rendering engine at all (`Mozilla/5.0 (Windows NT 10.0; ...)
    //    WindowsPowerShell/5.1`). A `*Browser` product is a browser (`UCBrowser/11.8`).
    let mut declared = !has_engine;
    for tok in &parts.trailing {
        if tok.eq_ignore_ascii_case("compatible") {
            declared = true;
            continue;
        }
        if crate::facts::contains_ascii_ignore_case(tok, b"browser") {
            continue;
        }
        if (declared || contains_bot_keyword(tok))
            && let Some(id) = product_or_bare(tok)
        {
            return Some(id);
        }
    }

    // 4. A contact URL, e-mail or domain names the operator's host.
    contact_host(trimmed)
}

#[cfg(test)]
mod tests;
