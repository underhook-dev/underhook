use crate::config::{RouteConfig, RouteRuleSet, RouteTierRule};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatchResult {
    pub tier: Option<String>,
    pub exempt: bool,
    pub malformed: bool,
    pub decoded_path: Option<String>,
    pub canonical_path: Option<String>,
    pub raw_pathname: String,
}

pub fn strip_query_and_fragment(raw: &str) -> &str {
    let mut end = raw.len();
    if let Some(q) = raw.find('?')
        && q < end
    {
        end = q;
    }
    if let Some(h) = raw.find('#')
        && h < end
    {
        end = h;
    }
    raw[..end].trim()
}

pub fn has_parent_traversal_segment(path: &str) -> bool {
    if path.contains('\\') || path.contains('\0') {
        return true;
    }
    path.split('/').any(|seg| seg == "..")
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_strict_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            let decoded_byte = (hi << 4) | lo;
            if decoded_byte == 0 {
                return None;
            }
            out.push(decoded_byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn decode_valid_percent_pairs_lenient(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push(((hi << 4) | lo) as char);
            i += 3;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Strictly decode a URL pathname with parent-directory traversal (`..`), NUL (`%00`),
/// backslash, and double-encoding protection. Returns `None` on malformed or traversal inputs.
pub fn safe_decode_pathname(raw_path: &str) -> Option<String> {
    let pathname = strip_query_and_fragment(raw_path);
    if !pathname.starts_with('/') || has_parent_traversal_segment(pathname) {
        return None;
    }
    let decoded = percent_decode_strict_utf8(pathname)?;
    if has_parent_traversal_segment(&decoded) {
        return None;
    }
    if decoded.contains('%')
        && has_parent_traversal_segment(&decode_valid_percent_pairs_lenient(&decoded))
    {
        return None;
    }
    Some(decoded)
}

/// Collapse duplicate slashes (`//`) and remove `.` segments while preserving trailing slash
/// on non-root paths.
pub fn canonicalize_pathname(pathname: &str) -> String {
    let trailing_slash = pathname.len() > 1 && pathname.ends_with('/');
    let mut clean: Vec<&str> = Vec::new();
    for seg in pathname.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        clean.push(seg);
    }
    if clean.is_empty() {
        return "/".to_string();
    }
    let mut out = String::with_capacity(pathname.len());
    for seg in clean {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash {
        out.push('/');
    }
    out
}

/// Boundary-safe pathname prefix match.
pub fn matches_route_prefix(pathname: &str, prefix: &str) -> bool {
    let trimmed = prefix.trim();
    if !trimmed.starts_with('/') {
        return false;
    }
    if trimmed == "/" {
        return pathname.starts_with('/');
    }
    if trimmed.ends_with('/') {
        return pathname.starts_with(trimmed);
    }
    pathname == trimmed || pathname.starts_with(&format!("{trimmed}/"))
}

fn rule_set_matches(rules: &RouteRuleSet, pathname: &str) -> bool {
    if rules.exact.iter().any(|p| p.trim() == pathname) {
        return true;
    }
    if rules
        .prefixes
        .iter()
        .any(|p| matches_route_prefix(pathname, p))
    {
        return true;
    }
    rules.suffixes.iter().any(|s| {
        let s = s.trim();
        !s.is_empty() && pathname.ends_with(s)
    })
}

fn tier_rule_matches(rule: &RouteTierRule, pathname: &str, method_upper: &str) -> bool {
    if !rule.methods.is_empty()
        && !rule
            .methods
            .iter()
            .any(|m| m.trim().eq_ignore_ascii_case(method_upper))
    {
        return false;
    }
    if rule.exact.iter().any(|p| p.trim() == pathname) {
        return true;
    }
    if rule
        .prefixes
        .iter()
        .any(|p| matches_route_prefix(pathname, p))
    {
        return true;
    }
    rule.suffixes.iter().any(|s| {
        let s = s.trim();
        !s.is_empty() && pathname.ends_with(s)
    })
}

pub fn match_route(cfg: &RouteConfig, raw_path_and_query: &str, method: &str) -> RouteMatchResult {
    let raw_pathname = strip_query_and_fragment(raw_path_and_query).to_string();
    let method_upper = method.trim().to_ascii_uppercase();
    let Some(decoded) = safe_decode_pathname(&raw_pathname) else {
        return RouteMatchResult {
            tier: Some(cfg.malformed_tier.clone()),
            exempt: false,
            malformed: true,
            decoded_path: None,
            canonical_path: None,
            raw_pathname,
        };
    };
    let canonical = canonicalize_pathname(&decoded);
    let raw_canonical = canonicalize_pathname(&raw_pathname);

    if cfg
        .exempt_methods
        .iter()
        .any(|m| m.trim().eq_ignore_ascii_case(&method_upper))
    {
        return RouteMatchResult {
            tier: None,
            exempt: true,
            malformed: false,
            decoded_path: Some(decoded),
            canonical_path: Some(canonical),
            raw_pathname,
        };
    }

    // Exemptions require BOTH raw and decoded canonical forms to match cleanly.
    let static_exempt = !cfg.static_extensions.is_empty()
        && cfg.static_extensions.iter().any(|ext| {
            let ext = ext.trim().to_ascii_lowercase();
            !ext.is_empty()
                && raw_canonical.to_ascii_lowercase().ends_with(&ext)
                && canonical.to_ascii_lowercase().ends_with(&ext)
        });
    let rule_exempt = rule_set_matches(&cfg.exempt, &raw_pathname)
        && rule_set_matches(&cfg.exempt, &decoded)
        && rule_set_matches(&cfg.exempt, &canonical);
    if static_exempt || rule_exempt {
        return RouteMatchResult {
            tier: None,
            exempt: true,
            malformed: false,
            decoded_path: Some(decoded),
            canonical_path: Some(canonical),
            raw_pathname,
        };
    }

    // Tier rules match when EITHER raw, decoded, or canonical pathname matches so encoded URLs
    // cannot downgrade out of stricter tiers.
    for rule in &cfg.tier_rules {
        if tier_rule_matches(rule, &raw_pathname, &method_upper)
            || tier_rule_matches(rule, &decoded, &method_upper)
            || tier_rule_matches(rule, &canonical, &method_upper)
        {
            return RouteMatchResult {
                tier: Some(rule.tier.clone()),
                exempt: false,
                malformed: false,
                decoded_path: Some(decoded),
                canonical_path: Some(canonical),
                raw_pathname,
            };
        }
    }

    RouteMatchResult {
        tier: Some(cfg.default_tier.clone()),
        exempt: false,
        malformed: false,
        decoded_path: Some(decoded),
        canonical_path: Some(canonical),
        raw_pathname,
    }
}
