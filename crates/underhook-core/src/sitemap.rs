//! First-class sitemap and directory-enumerator protection primitive.
//!
//! Protects machine-readable sitemap endpoints against unverified scrapers, anonymous
//! browsers, and spoofed crawler headers while keeping verified search engines (and
//! optionally verified AI search / assistant fetchers) open with zero false positives.

use serde::{Deserialize, Serialize};

use crate::admission::AdmissionPool;
use crate::classify::{
    BotVerification, ClassificationResult, ClientKind, EvidenceItem, EvidenceKind,
};
use crate::engine_types::{Decision, build_decision};
use crate::presets::{Conclusion, Mode};
use crate::signals::SignalId;
use crate::taxonomy::{TrafficCategory, lookup_bot_by_name};

pub const DEFAULT_SITEMAP_STATUS: u16 = 403;
pub const MAX_SITEMAP_PATTERNS: usize = 64;
pub const MAX_SITEMAP_PATTERN_LEN: usize = 256;
pub const MAX_SITEMAP_WILDCARDS_PER_PATTERN: usize = 8;
pub const MAX_PERCENT_DECODE_PASSES: usize = 8;

pub const DEFAULT_SITEMAP_PATHS: &[&str] = &[
    "/sitemap.xml",
    "/sitemap.xml.gz",
    "/sitemap_*.xml",
    "/sitemap_*.xml.gz",
    "/sitemap-*.xml",
    "/sitemap-*.xml.gz",
    "/sitemap/*",
];

/// Access policy for protected sitemap paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SitemapProtectionMode {
    #[default]
    Off,
    SearchEnginesOnly,
    SearchAndAiSearch,
}

impl SitemapProtectionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::SearchEnginesOnly => "search_engines_only",
            Self::SearchAndAiSearch => "search_and_ai_search",
        }
    }
}

const fn default_sitemap_status() -> u16 {
    DEFAULT_SITEMAP_STATUS
}

/// Declarative sitemap-protection configuration shared across core, gateway, and all SDKs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SitemapProtectionConfig {
    #[serde(default)]
    pub mode: SitemapProtectionMode,
    /// Path glob patterns matched case-insensitively against canonicalized pathnames.
    /// Supports exact paths and up to 8 `*` wildcards (e.g. `"/sitemap-*.xml"`, `"/sitemap/*"`).
    /// When empty (or containing no valid patterns), defaults to `DEFAULT_SITEMAP_PATHS`.
    #[serde(default)]
    pub paths: Vec<String>,
    /// HTTP status code returned on blocked sitemap requests: `403` (default) or `404` (stealth hiding).
    /// Any value other than `404` clamps to `403`.
    #[serde(default = "default_sitemap_status")]
    pub status: u16,
    /// Whether authenticated principals (`input.authenticated == true`) may read protected sitemaps.
    /// Defaults to `false` so free-tier signed-in accounts cannot enumerate the full site catalog.
    #[serde(default)]
    pub allow_authenticated: bool,
}

impl Default for SitemapProtectionConfig {
    fn default() -> Self {
        Self {
            mode: SitemapProtectionMode::Off,
            paths: Vec::new(),
            status: DEFAULT_SITEMAP_STATUS,
            allow_authenticated: false,
        }
    }
}

impl SitemapProtectionConfig {
    pub const fn is_enabled(&self) -> bool {
        !matches!(self.mode, SitemapProtectionMode::Off)
    }

    pub const fn effective_status_for(status: u16) -> u16 {
        if status == 404 { 404 } else { 403 }
    }

    pub const fn effective_status(&self) -> u16 {
        Self::effective_status_for(self.status)
    }

    /// Return deduplicated, validated canonical patterns (falling back to `DEFAULT_SITEMAP_PATHS`
    /// when `self.paths` is empty or contains no valid patterns).
    pub fn effective_patterns(&self) -> Vec<String> {
        let mut out = Vec::new();
        for raw in &self.paths {
            if out.len() >= MAX_SITEMAP_PATTERNS {
                break;
            }
            if let Some(norm) = normalize_sitemap_pattern(raw)
                && !out.contains(&norm)
            {
                out.push(norm);
            }
        }
        if out.is_empty() {
            DEFAULT_SITEMAP_PATHS
                .iter()
                .map(|p| (*p).to_string())
                .collect()
        } else {
            out
        }
    }
}

/// Site-wide lockout and wildcard-count guard for normalized sitemap pattern bytes.
///
/// Rejects empty patterns, patterns not starting with `/`, wildcard-only lockout patterns
/// (`"/"`, `"/*"`, `"/**"`, `"/*/*"`, etc.), and patterns exceeding
/// [`MAX_SITEMAP_WILDCARDS_PER_PATTERN`] (`8`).
pub(crate) fn is_safe_sitemap_pattern_bytes(norm: &[u8]) -> bool {
    if norm.is_empty() || norm[0] != b'/' {
        return false;
    }
    let mut has_literal = false;
    let mut wildcard_count = 0usize;
    let mut i = 0;
    while i < norm.len() {
        let b = norm[i];
        if b == b'*' {
            wildcard_count += 1;
            if wildcard_count > MAX_SITEMAP_WILDCARDS_PER_PATTERN {
                return false;
            }
        } else if b != b'/' {
            has_literal = true;
        }
        i += 1;
    }
    has_literal
}

/// Strictly validate and canonicalize one sitemap path glob pattern.
///
/// Returns `None` on empty, overlong (`> 256` bytes), control-character, query/fragment,
/// non-root, site-wide lockout, or `> 8`-wildcard patterns (never silently truncating).
pub fn normalize_sitemap_pattern(raw: &str) -> Option<String> {
    if raw.contains('\u{2028}') || raw.contains('\u{2029}') {
        return None;
    }
    for &b in raw.as_bytes() {
        if b < 0x20 && b != b'\t' || b == 0x7f {
            return None;
        }
    }
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed.len() > MAX_SITEMAP_PATTERN_LEN {
        return None;
    }
    for &b in trimmed.as_bytes() {
        if b < 0x20 || b == 0x7f || b == b'?' || b == b'#' {
            return None;
        }
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut prev_slash = false;
    let mut prev_star = false;
    for ch in trimmed.chars() {
        let c = if ch == '\\' {
            '/'
        } else {
            ch.to_ascii_lowercase()
        };
        if c == '/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
            prev_star = false;
            out.push('/');
        } else if c == '*' {
            if prev_star {
                continue;
            }
            prev_star = true;
            prev_slash = false;
            out.push('*');
        } else {
            prev_slash = false;
            prev_star = false;
            out.push(c);
        }
    }

    if !out.starts_with('/') {
        return None;
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    if !is_safe_sitemap_pattern_bytes(out.as_bytes()) {
        return None;
    }
    Some(out)
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Zero-allocation slice core for byte-level lenient percent-decoding.
/// Caller must provide `out.len() >= input.len()`. Returns written byte length (`<= input.len()`).
pub(crate) fn percent_decode_lenient_into(input: &[u8], out: &mut [u8]) -> usize {
    let mut out_len = 0usize;
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(input[i + 1]), hex_nibble(input[i + 2]))
        {
            out[out_len] = (hi << 4) | lo;
            out_len += 1;
            i += 3;
            continue;
        }
        out[out_len] = input[i];
        out_len += 1;
        i += 1;
    }
    out_len
}

/// Byte-level lenient percent-decoding that preserves multibyte UTF-8 sequences and never
/// panics on malformed `%` escapes, trailing `%`, or non-UTF-8 bytes.
pub(crate) fn percent_decode_lenient_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; input.len()];
    let out_len = percent_decode_lenient_into(input, &mut out);
    out.truncate(out_len);
    out
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn strip_query_and_fragment_bytes(input: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'?' || input[i] == b'#' {
            return &input[..i];
        }
        i += 1;
    }
    input
}

fn is_valid_rfc3986_scheme(scheme: &[u8]) -> bool {
    let Some(&first) = scheme.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    scheme
        .iter()
        .skip(1)
        .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
}

/// Strip `?query`/`#fragment` FIRST, trim ASCII whitespace, and strip any RFC 9112 / WHATWG
/// `scheme://authority` prefix (terminating authority at `/` or `\`).
pub(crate) fn strip_scheme_authority_and_query_bytes(raw: &[u8]) -> &[u8] {
    let without_qf = trim_ascii_ws(strip_query_and_fragment_bytes(raw));
    if without_qf.is_empty() {
        return without_qf;
    }
    if let Some(pos) = without_qf.windows(3).position(|w| w == b"://")
        && is_valid_rfc3986_scheme(&without_qf[..pos])
    {
        let after_scheme = &without_qf[pos + 3..];
        if let Some(sep_idx) = after_scheme.iter().position(|&b| b == b'/' || b == b'\\') {
            return trim_ascii_ws(&after_scheme[sep_idx..]);
        }
        return b"/";
    }
    without_qf
}

#[inline]
fn strip_matrix_param(seg: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < seg.len() {
        if seg[i] == b';' {
            return &seg[..i];
        }
        i += 1;
    }
    seg
}

/// Zero-allocation slice core for pathname canonicalization, verified directly by Kani.
///
/// Caller must provide `out.len() >= input.len() + 1` and `seg_starts.len() >= input.len().div_ceil(2)`.
/// Guarantees written prefix `out[..out_len]` is non-empty, starts with `b'/'`, has
/// `out_len <= input.len() + 1`, and contains zero `b'\\'`, `b'\0'`, `b'A'..=b'Z'`, `b';'`,
/// `//`, or `.`/`..` segments.
pub(crate) fn normalize_sitemap_bytes_into(
    input: &[u8],
    out: &mut [u8],
    seg_starts: &mut [usize],
) -> (usize, bool) {
    let before_qf = strip_query_and_fragment_bytes(input);
    let mut out_len = 0usize;
    let mut seg_count = 0usize;

    let mut seg_out_start = 0usize;
    let mut seg_len = 0usize;
    let mut in_matrix = false;
    let mut last_non_nul: Option<u8> = None;

    let flush_segment = |out: &[u8],
                         out_len: &mut usize,
                         seg_starts: &mut [usize],
                         seg_count: &mut usize,
                         seg_out_start: usize,
                         seg_len: usize|
     -> bool {
        if seg_len == 0 {
            return true;
        }
        if seg_len == 1 && out[seg_out_start + 1] == b'.' {
            *out_len = seg_out_start;
            return true;
        }
        if seg_len == 2 && out[seg_out_start + 1] == b'.' && out[seg_out_start + 2] == b'.' {
            *out_len = seg_out_start;
            if *seg_count > 0 {
                *seg_count -= 1;
                *out_len = seg_starts[*seg_count];
            }
            return true;
        }
        seg_starts[*seg_count] = seg_out_start;
        *seg_count += 1;
        false
    };

    let mut i = 0usize;
    while i < before_qf.len() {
        let raw_b = before_qf[i];
        i += 1;
        if raw_b == 0 {
            continue;
        }
        let b = if raw_b == b'\\' { b'/' } else { raw_b };
        last_non_nul = Some(b);
        if b == b'/' {
            let _ = flush_segment(
                out,
                &mut out_len,
                seg_starts,
                &mut seg_count,
                seg_out_start,
                seg_len,
            );
            seg_len = 0;
            in_matrix = false;
        } else if b == b';' {
            in_matrix = true;
        } else if !in_matrix {
            if seg_len == 0 {
                seg_out_start = out_len;
                out[out_len] = b'/';
                out_len += 1;
            }
            out[out_len] = b.to_ascii_lowercase();
            out_len += 1;
            seg_len += 1;
        }
    }
    let last_seg_is_dir_marker = flush_segment(
        out,
        &mut out_len,
        seg_starts,
        &mut seg_count,
        seg_out_start,
        seg_len,
    );

    if out_len == 0 {
        out[0] = b'/';
        return (1, false);
    }

    let is_dir_form = last_non_nul == Some(b'/') || last_seg_is_dir_marker;
    (out_len, is_dir_form)
}

/// Canonicalize a single decoded/raw pathname byte slice into `(canonical_bytes, is_dir_form)`.
pub(crate) fn normalize_sitemap_bytes(input: &[u8]) -> (Vec<u8>, bool) {
    let before_qf = strip_query_and_fragment_bytes(input);
    let mut out = vec![0u8; before_qf.len() + 1];
    let mut seg_starts = vec![0usize; before_qf.len().div_ceil(2)];
    let (out_len, is_dir_form) = normalize_sitemap_bytes_into(before_qf, &mut out, &mut seg_starts);
    out.truncate(out_len);
    (out, is_dir_form)
}

#[inline]
fn is_encoded_dot(seg: &[u8]) -> bool {
    seg == b"." || seg.eq_ignore_ascii_case(b"%2e")
}

#[inline]
fn is_encoded_dotdot(seg: &[u8]) -> bool {
    seg == b".."
        || seg.eq_ignore_ascii_case(b".%2e")
        || seg.eq_ignore_ascii_case(b"%2e.")
        || seg.eq_ignore_ascii_case(b"%2e%2e")
}

/// Resolve WHATWG / RFC 3986 dot-segments (`.` / `%2e` / `..` / `.%2e` / `%2e.` / `%2e%2e`)
/// while splitting on literal `/` and `\` and keeping `%2f`/`%5c` undecoded.
///
/// Strips RFC 3986 matrix parameters (`;...`) on every segment before checking emptiness or
/// dot-segments so `/a%2fb/;v=1/%2e%2e/sitemap.xml` resolves cleanly to `/sitemap.xml`.
pub(crate) fn resolve_whatwg_dot_segments_preserving_pct(input: &[u8]) -> Vec<u8> {
    let before_qf = strip_query_and_fragment_bytes(input);
    let ends_with_sep = matches!(before_qf.last(), Some(b'/' | b'\\'));
    let mut stack: Vec<&[u8]> = Vec::new();
    let mut last_seg: &[u8] = b"";

    for raw_seg in before_qf.split(|&b| b == b'/' || b == b'\\') {
        let seg = strip_matrix_param(raw_seg);
        last_seg = seg;
        if is_encoded_dotdot(seg) {
            let _ = stack.pop();
        } else if !seg.is_empty() && !is_encoded_dot(seg) {
            stack.push(seg);
        }
    }

    if stack.is_empty() {
        return vec![b'/'];
    }

    let preserve_trailing_slash = ends_with_sep
        || last_seg.is_empty()
        || is_encoded_dot(last_seg)
        || is_encoded_dotdot(last_seg);

    let mut out = Vec::with_capacity(before_qf.len() + 2);
    for seg in stack {
        out.push(b'/');
        out.extend_from_slice(seg);
    }
    if preserve_trailing_slash {
        out.push(b'/');
    }
    out
}

/// Iterative, zero-recursion, zero-allocation Krauss/Cox wildcard glob matcher over
/// already-lowercased canonical byte slices.
///
/// Checks wildcard `b'*'` STRICTLY BEFORE literal byte equality so literal `'*'` bytes in
/// request paths (e.g. `GET /sitemap-*1.xml`) always enter wildcard backtracking cleanly.
pub fn glob_match_bytes(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < pattern.len() && pattern[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn match_normalized_against_patterns(
    canonical: &[u8],
    is_dir_form: bool,
    patterns: &[String],
) -> bool {
    if patterns
        .iter()
        .any(|p| glob_match_bytes(p.as_bytes(), canonical))
    {
        return true;
    }
    if is_dir_form {
        let mut dir_form = Vec::with_capacity(canonical.len() + 1);
        dir_form.extend_from_slice(canonical);
        dir_form.push(b'/');
        if patterns
            .iter()
            .any(|p| glob_match_bytes(p.as_bytes(), &dir_form))
        {
            return true;
        }
    }
    false
}

fn test_bytes_with_nul_variants(cand: &[u8], patterns: &[String]) -> bool {
    let (canonical, is_dir) = normalize_sitemap_bytes(cand);
    if match_normalized_against_patterns(&canonical, is_dir, patterns) {
        return true;
    }
    if let Some(nul_pos) = cand.iter().position(|&b| b == 0) {
        let (trunc_canonical, trunc_dir) = normalize_sitemap_bytes(&cand[..nul_pos]);
        if match_normalized_against_patterns(&trunc_canonical, trunc_dir, patterns) {
            return true;
        }
    }
    false
}

/// Restrictive dual-trajectory matcher checking BOTH decode-first and interleaved WHATWG
/// resolve-then-decode trajectories up to [`MAX_PERCENT_DECODE_PASSES`] passes.
pub fn matches_sitemap_path_patterns(raw_path: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let initial = strip_scheme_authority_and_query_bytes(raw_path.as_bytes());
    if initial.is_empty() {
        return false;
    }

    // Trajectory 1: decode-first (0..=MAX_PERCENT_DECODE_PASSES).
    let mut cur = initial.to_vec();
    for pass in 0..=MAX_PERCENT_DECODE_PASSES {
        if test_bytes_with_nul_variants(&cur, patterns) {
            return true;
        }
        if pass == MAX_PERCENT_DECODE_PASSES || !cur.contains(&b'%') {
            break;
        }
        let next = percent_decode_lenient_bytes(&cur);
        if next == cur {
            break;
        }
        cur = next;
    }

    // Trajectory 2: interleaved WHATWG resolve-then-decode (0..=MAX_PERCENT_DECODE_PASSES).
    let mut w = initial.to_vec();
    for pass in 0..=MAX_PERCENT_DECODE_PASSES {
        if test_bytes_with_nul_variants(&w, patterns) {
            return true;
        }
        let resolved = resolve_whatwg_dot_segments_preserving_pct(&w);
        if resolved != w && test_bytes_with_nul_variants(&resolved, patterns) {
            return true;
        }
        if pass == MAX_PERCENT_DECODE_PASSES || !resolved.contains(&b'%') {
            break;
        }
        let next = percent_decode_lenient_bytes(&resolved);
        if next == resolved {
            break;
        }
        w = next;
    }

    false
}

/// True when `raw_path` matches any effective sitemap pattern configured in `cfg`.
pub fn matches_sitemap_path(raw_path: &str, cfg: &SitemapProtectionConfig) -> bool {
    if !cfg.is_enabled() {
        return false;
    }
    let patterns = cfg.effective_patterns();
    matches_sitemap_path_patterns(raw_path, &patterns)
}

/// Exact verification provenance evaluated by [`is_authorized_sitemap_reader_core`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SitemapAuthProvenance {
    Unverified,
    OfficialCidr,
    EdgeCategorySearch,
    EdgeCategoryAiSearchOrAssistant,
    EdgeCategoryOtherOrLegacyBoolean,
    WebBotAuth,
}

/// Pure, Kani-verified authorization predicate for protected sitemap reads.
#[allow(clippy::too_many_arguments)]
pub const fn is_authorized_sitemap_reader_core(
    mode: SitemapProtectionMode,
    provenance: SitemapAuthProvenance,
    client_kind: ClientKind,
    traffic_category: TrafficCategory,
    bot_verification: BotVerification,
    is_excluded_bot: bool,
    wba_known_search: bool,
    wba_known_ai_search: bool,
    allow_authenticated: bool,
    authenticated: bool,
) -> bool {
    if matches!(mode, SitemapProtectionMode::Off) {
        return true;
    }
    if allow_authenticated && authenticated {
        return true;
    }

    // Global fail-closed guards (checked before any mode or provenance branch).
    if is_excluded_bot {
        return false;
    }
    if !matches!(
        bot_verification,
        BotVerification::VerifiedOfficialIp | BotVerification::VerifiedWba
    ) {
        return false;
    }
    if !matches!(
        client_kind,
        ClientKind::VerifiedSearchPrimary
            | ClientKind::VerifiedSearch
            | ClientKind::VerifiedCrawler
            | ClientKind::VerifiedAgent
    ) {
        return false;
    }
    if !matches!(
        traffic_category,
        TrafficCategory::SearchCrawler | TrafficCategory::AiAssistant
    ) {
        return false;
    }

    let is_verified_search = matches!(
        client_kind,
        ClientKind::VerifiedSearchPrimary | ClientKind::VerifiedSearch
    ) && matches!(traffic_category, TrafficCategory::SearchCrawler);
    let is_ai_assistant = matches!(traffic_category, TrafficCategory::AiAssistant);

    match provenance {
        SitemapAuthProvenance::Unverified
        | SitemapAuthProvenance::EdgeCategoryOtherOrLegacyBoolean => false,
        SitemapAuthProvenance::OfficialCidr | SitemapAuthProvenance::EdgeCategorySearch => {
            if !matches!(bot_verification, BotVerification::VerifiedOfficialIp) {
                return false;
            }
            match mode {
                SitemapProtectionMode::Off => true,
                SitemapProtectionMode::SearchEnginesOnly => is_verified_search,
                SitemapProtectionMode::SearchAndAiSearch => is_verified_search || is_ai_assistant,
            }
        }
        SitemapAuthProvenance::EdgeCategoryAiSearchOrAssistant => {
            if !matches!(bot_verification, BotVerification::VerifiedOfficialIp) {
                return false;
            }
            match mode {
                SitemapProtectionMode::Off => true,
                SitemapProtectionMode::SearchEnginesOnly => false,
                SitemapProtectionMode::SearchAndAiSearch => is_ai_assistant,
            }
        }
        SitemapAuthProvenance::WebBotAuth => {
            if !matches!(bot_verification, BotVerification::VerifiedWba)
                || !matches!(client_kind, ClientKind::VerifiedAgent)
            {
                return false;
            }
            match mode {
                SitemapProtectionMode::Off => true,
                SitemapProtectionMode::SearchEnginesOnly => {
                    wba_known_search && matches!(traffic_category, TrafficCategory::SearchCrawler)
                }
                SitemapProtectionMode::SearchAndAiSearch => {
                    (wba_known_search && matches!(traffic_category, TrafficCategory::SearchCrawler))
                        || (wba_known_ai_search && is_ai_assistant)
                }
            }
        }
    }
}

/// Extract strict verification provenance from a `ClassificationResult`.
pub fn extract_sitemap_provenance(class: &ClassificationResult) -> SitemapAuthProvenance {
    if class.bot_verification == BotVerification::VerifiedWba
        || class.signals.contains(&SignalId::VerifiedWebBotAuth)
    {
        return SitemapAuthProvenance::WebBotAuth;
    }
    if class.signals.contains(&SignalId::VerifiedCidrBot) {
        return SitemapAuthProvenance::OfficialCidr;
    }
    if class.signals.contains(&SignalId::VerifiedEdgeBot) {
        return match class
            .bot_category
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some(
                "search engine crawler"
                | "search_engine"
                | "search_crawler"
                | "search_engine_crawler",
            ) => SitemapAuthProvenance::EdgeCategorySearch,
            Some(
                "ai search" | "ai_search" | "ai search crawler" | "ai_search_crawler"
                | "ai assistant" | "ai_assistant",
            ) => SitemapAuthProvenance::EdgeCategoryAiSearchOrAssistant,
            _ => SitemapAuthProvenance::EdgeCategoryOtherOrLegacyBoolean,
        };
    }
    SitemapAuthProvenance::Unverified
}

/// True when the classified caller is authorized to read a protected sitemap under `cfg`.
pub fn is_authorized_sitemap_reader(
    cfg: &SitemapProtectionConfig,
    class: &ClassificationResult,
    authenticated: bool,
) -> bool {
    let provenance = extract_sitemap_provenance(class);
    let matched_def = class.bot_name.as_deref().and_then(lookup_bot_by_name);
    let is_excluded_bot = matched_def.is_some_and(|d| d.family == "firecrawlagent");
    let wba_known_search = matched_def.is_some_and(|d| d.is_primary_search || d.is_search_crawler);
    let wba_known_ai_search = matched_def.is_some_and(|d| {
        d.traffic_category == TrafficCategory::AiAssistant && d.family != "firecrawlagent"
    });
    is_authorized_sitemap_reader_core(
        cfg.mode,
        provenance,
        class.client_kind,
        class.traffic_category,
        class.bot_verification,
        is_excluded_bot,
        wba_known_search,
        wba_known_ai_search,
        cfg.allow_authenticated,
        authenticated,
    )
}

/// Evaluate Step 0 Sitemap Protection Gate (runs before Step 1A/1B locks, `authenticated_exempt`,
/// and remote policies). Returns `Some(Decision)` if denied, or `None` if allowed to proceed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_sitemap_gate(
    cfg: &SitemapProtectionConfig,
    raw_path: &str,
    effective_mode: Mode,
    authenticated: bool,
    class: &ClassificationResult,
    net_bucket: Option<String>,
    pool: AdmissionPool,
    reasons: &mut Vec<String>,
    evidence: &mut Vec<EvidenceItem>,
) -> Option<Decision> {
    if !cfg.is_enabled() || !matches_sitemap_path(raw_path, cfg) {
        return None;
    }
    if is_authorized_sitemap_reader(cfg, class, authenticated) {
        return None;
    }

    let sig = SignalId::PolicySitemapProtection;
    let weight = sig.default_weight();
    let expected = match cfg.mode {
        SitemapProtectionMode::SearchAndAiSearch => "verified search engine or AI search crawler",
        _ => "verified search engine crawler",
    };
    if !reasons.iter().any(|r| r == sig.code()) {
        reasons.push(sig.code().to_string());
    }
    evidence.push(EvidenceItem {
        code: sig.code().to_string(),
        category: sig.category().to_string(),
        delta: i16::from(weight),
        observed: "unverified sitemap request".to_string(),
        expected: expected.to_string(),
        kind: EvidenceKind::Risk,
    });

    let status_override = (cfg.effective_status() == 404).then_some(404);
    let mut decision = build_decision(
        effective_mode,
        Conclusion::Deny,
        class.risk_score.max(weight),
        class.confidence,
        class.confidence_band,
        class.bot_verification,
        class.client_kind,
        class.traffic_category,
        class.bot_name.clone(),
        class.bot_category.clone(),
        class.asn,
        net_bucket,
        Vec::new(),
        Some(pool),
        false,
        0,
        None,
        std::mem::take(reasons),
        class.privacy_signals.clone(),
        std::mem::take(evidence),
    );
    decision.status_override = status_override;
    Some(decision)
}
