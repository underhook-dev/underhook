//! Zero-allocation ASCII case-insensitive substring helpers and compiled Aho-Corasick
//! User-Agent scanner for explicit headless and scraper-framework tokens.

use std::collections::HashMap;

/// Zero-allocation ASCII case-insensitive substring check where `needle_lower` is already lowercase.
#[inline]
pub fn contains_ascii_ignore_case(haystack: &str, needle_lower: &[u8]) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.len();
    if n == 0 {
        return true;
    }
    if n > h.len() {
        return false;
    }
    let first = needle_lower[0];
    let limit = h.len() - n;
    let mut i = 0;
    while i <= limit {
        if h[i].eq_ignore_ascii_case(&first) && h[i..i + n].eq_ignore_ascii_case(needle_lower) {
            return true;
        }
        i += 1;
    }
    false
}

/// Zero-allocation ASCII case-insensitive substring check for arbitrary-case needles.
#[inline]
pub fn contains_ascii_ignore_case_str(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let nb = needle.as_bytes();
    let n = nb.len();
    if n == 0 {
        return true;
    }
    if n > h.len() {
        return false;
    }
    let first = nb[0];
    let limit = h.len() - n;
    let mut i = 0;
    while i <= limit {
        if h[i].eq_ignore_ascii_case(&first) && h[i..i + n].eq_ignore_ascii_case(nb) {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg(not(kani))]
mod fast_ua_scan {
    use std::collections::VecDeque;
    use std::sync::OnceLock;

    const MAX_ASCII: usize = 128;

    pub const FLAG_HEADLESS: u8 = 1 << 0;
    pub const FLAG_SCRAPER: u8 = 1 << 1;
    pub const FLAG_FIRECRAWL_EXEMPT: u8 = 1 << 2;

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

    struct FlagAc {
        nodes: Vec<Node>,
    }

    impl FlagAc {
        fn build() -> Self {
            const PATTERNS: &[(&[u8], u8)] = &[
                (b"headlesschrome", FLAG_HEADLESS),
                (b"headlessbrowser", FLAG_HEADLESS),
                (b"phantomjs", FLAG_HEADLESS | FLAG_SCRAPER),
                (b"slimerjs", FLAG_HEADLESS),
                (b"puppeteer", FLAG_HEADLESS | FLAG_SCRAPER),
                (b"playwright", FLAG_HEADLESS | FLAG_SCRAPER),
                (b"selenium", FLAG_HEADLESS | FLAG_SCRAPER),
                (b"webdriver", FLAG_HEADLESS | FLAG_SCRAPER),
                (b"headless", FLAG_SCRAPER),
                (b"scrapy", FLAG_SCRAPER),
                (b"colly", FLAG_SCRAPER),
                (b"mechanize", FLAG_SCRAPER),
                (b"zgrab", FLAG_SCRAPER),
                (b"masscan", FLAG_SCRAPER),
                (b"sqlmap", FLAG_SCRAPER),
                (b"nikto", FLAG_SCRAPER),
                (b"nuclei", FLAG_SCRAPER),
                (b"firecrawl", FLAG_SCRAPER),
                (b"crawl4ai", FLAG_SCRAPER),
                (b"apify", FLAG_SCRAPER),
                (b"crawlee", FLAG_SCRAPER),
                (b"cloudscraper", FLAG_SCRAPER),
                (b"httrack", FLAG_SCRAPER),
                (b"gobuster", FLAG_SCRAPER),
                (b"ffuf", FLAG_SCRAPER),
                (b"wpscan", FLAG_SCRAPER),
                (b"splash version/", FLAG_SCRAPER),
                (b"firecrawlagent", FLAG_FIRECRAWL_EXEMPT),
                (b"firecrawl-search", FLAG_FIRECRAWL_EXEMPT),
            ];
            let mut nodes = vec![Node::new()];
            for &(pat, flag) in PATTERNS {
                let mut state = 0usize;
                for &b in pat {
                    let c = b as usize;
                    if nodes[state].next[c] == 0 {
                        let id = nodes.len() as u16;
                        nodes.push(Node::new());
                        nodes[state].next[c] = id;
                    }
                    state = nodes[state].next[c] as usize;
                }
                nodes[state].flags |= flag;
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

        fn scan(&self, ua: &str) -> u8 {
            let mut state = 0usize;
            let mut out = 0u8;
            for &raw_b in ua.as_bytes() {
                let b = raw_b.to_ascii_lowercase() as usize;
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

    static AC: OnceLock<FlagAc> = OnceLock::new();

    #[inline]
    pub fn scan_flags(ua: &str) -> u8 {
        AC.get_or_init(FlagAc::build).scan(ua)
    }
}

pub fn has_explicit_headless_marker(ua: &str) -> bool {
    #[cfg(not(kani))]
    {
        (fast_ua_scan::scan_flags(ua) & fast_ua_scan::FLAG_HEADLESS) != 0
    }
    #[cfg(kani)]
    {
        const MARKERS: &[&[u8]] = &[
            b"headlesschrome",
            b"headlessbrowser",
            b"phantomjs",
            b"slimerjs",
            b"puppeteer",
            b"playwright",
            b"selenium",
            b"webdriver",
        ];
        MARKERS.iter().any(|m| contains_ascii_ignore_case(ua, m))
    }
}

/// Returns the offending Client Hints header name when Chromium headless brand tokens
/// (`HeadlessChrome`) leak in `Sec-CH-UA` or `Sec-CH-UA-Full-Version-List` despite a
/// spoofed `User-Agent` override.
pub fn has_explicit_headless_client_hints(
    headers: &HashMap<String, String>,
) -> Option<&'static str> {
    for hdr_name in ["sec-ch-ua", "sec-ch-ua-full-version-list"] {
        if let Some(val) = headers.get(hdr_name)
            && contains_ascii_ignore_case(val, b"headlesschrome")
        {
            return Some(hdr_name);
        }
    }
    None
}

pub fn is_scraper_framework(ua: &str) -> bool {
    #[cfg(not(kani))]
    {
        let flags = fast_ua_scan::scan_flags(ua);
        if (flags & fast_ua_scan::FLAG_FIRECRAWL_EXEMPT) != 0 {
            return false;
        }
        (flags & fast_ua_scan::FLAG_SCRAPER) != 0
    }
    #[cfg(kani)]
    {
        if contains_ascii_ignore_case(ua, b"firecrawlagent")
            || contains_ascii_ignore_case(ua, b"firecrawl-search")
        {
            return false;
        }
        const NEEDLES: &[&[u8]] = &[
            b"scrapy",
            b"colly",
            b"mechanize",
            b"phantomjs",
            b"playwright",
            b"puppeteer",
            b"selenium",
            b"headless",
            b"webdriver",
            b"zgrab",
            b"masscan",
            b"sqlmap",
            b"nikto",
            b"nuclei",
            b"firecrawl",
            b"crawl4ai",
            b"apify",
            b"crawlee",
            b"cloudscraper",
            b"httrack",
            b"gobuster",
            b"ffuf",
            b"wpscan",
            b"splash version/",
        ];
        NEEDLES
            .iter()
            .any(|needle| contains_ascii_ignore_case(ua, needle))
    }
}
