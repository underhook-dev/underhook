use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[inline]
pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Normalize a raw IP string (stripping whitespace, IPv6 brackets, optional port,
/// and unwrapping IPv4-mapped IPv6 `::ffff:a.b.c.d` addresses).
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']')?;
        s = &rest[..close];
    } else if let Some((host, port)) = s.split_once(':')
        && host.contains('.')
        && !port.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        // IPv4 with port, e.g. 203.0.113.5:54321 (excludes expanded IPv4-mapped IPv6
        // such as 0:0:0:0:0:ffff:203.0.113.5 which contains multiple colons).
        s = host;
    }
    let ip: IpAddr = s.parse().ok()?;
    Some(normalize_ip(ip))
}

/// True when an IP is a non-public internal proxy/loopback/CGNAT hop (excluding RFC 5737
/// documentation prefixes used in tests as public visitor IPs).
#[inline]
pub(crate) fn is_internal_proxy_hop(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// Extract the visitor IP with explicit proxy-trust semantics:
/// - Honors `CF-Connecting-IP` only when `trust_cf_header` is true.
/// - Walks `X-Forwarded-For` right-to-left skipping `trusted_proxies` CIDRs so attackers
///   cannot spoof leftmost entries ahead of a reverse-proxy chain.
/// - When `trusted_proxies` is empty, walks `X-Forwarded-For` right-to-left skipping private,
///   loopback, link-local, and CGNAT proxy hops (falling back to the rightmost valid IP if all
///   hops are internal), defeating leftmost attacker spoofing even without explicit proxy CIDRs.
pub fn extract_client_ip_with_proxies<'a, F>(
    get_header: F,
    trusted_proxies: &[CidrPrefix],
    trust_cf_header: bool,
) -> Option<IpAddr>
where
    F: Fn(&str) -> Option<&'a str>,
{
    if trust_cf_header
        && let Some(cf_ip) = get_header("cf-connecting-ip")
        && let Some(ip) = parse_ip(cf_ip)
    {
        return Some(ip);
    }
    if let Some(xff) = get_header("x-forwarded-for") {
        let ips: Vec<IpAddr> = xff.split(',').filter_map(parse_ip).collect();
        if !ips.is_empty() {
            if trusted_proxies.is_empty() {
                for ip in ips.iter().rev() {
                    if !is_internal_proxy_hop(*ip) {
                        return Some(*ip);
                    }
                }
                return ips.last().copied();
            }
            for ip in ips.iter().rev() {
                if !trusted_proxies.iter().any(|cidr| cidr.contains(*ip)) {
                    return Some(*ip);
                }
            }
            return Some(ips[0]);
        }
    }
    None
}

/// Extract the visitor IP from trusted edge headers (`CF-Connecting-IP` or `X-Forwarded-For`).
/// Callers behind non-Cloudflare reverse proxies should prefer [`extract_client_ip_with_proxies`].
pub fn extract_client_ip<'a, F>(get_header: F) -> Option<IpAddr>
where
    F: Fn(&str) -> Option<&'a str>,
{
    extract_client_ip_with_proxies(get_header, &[], true)
}

/// Collapse an IP into its rate-limit network block: IPv4 `/24` or IPv6 `/48`.
pub fn network_bucket(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let [a, b, c, _] = v4.octets();
                return format!("{a}.{b}.{c}.0/24");
            }
            let seg = v6.segments();
            format!("{:04x}:{:04x}:{:04x}::/48", seg[0], seg[1], seg[2])
        }
    }
}

/// Resolve a raw client IP string or pre-normalized `/24`/`/48` CIDR into a canonical network
/// bucket string (`/24` for IPv4, `/48` for IPv6, with `::ffff:` IPv4-mapped `/120` unwrapped).
pub fn resolve_network_bucket(raw: Option<&str>) -> Option<String> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty())?;
    if let Some(ip) = parse_ip(trimmed) {
        return Some(network_bucket(ip));
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let cleaned_ip = ip_part.trim();
        let unbracketed = cleaned_ip
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(cleaned_ip);
        let raw_ip = unbracketed.parse::<IpAddr>().ok()?;
        let prefix = prefix_part.trim();
        match raw_ip {
            IpAddr::V4(v4) if prefix == "24" => return Some(network_bucket(IpAddr::V4(v4))),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if prefix == "120" {
                        return Some(network_bucket(IpAddr::V4(v4)));
                    }
                } else if prefix == "48" {
                    return Some(network_bucket(IpAddr::V6(v6)));
                }
            }
            _ => {}
        }
    }
    None
}

/// Canonicalize a network bucket, CIDR prefix, or raw IP literal so equivalent textual forms
/// (such as `2001:db8:f::/48`, `2001:0DB8:000F::/48`, `2001:db8:f::1`, or `::ffff:203.0.113.9`)
/// always produce the exact same canonical string for HMAC binding and state correlation.
pub fn canonicalize_network_bucket(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(ip) = parse_ip(trimmed) {
        return network_bucket(ip);
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/')
        && let Ok(prefix_len) = prefix_part.trim().parse::<u32>()
    {
        // Parse raw `IpAddr` BEFORE unwrapping IPv4-mapped IPv6 (`::ffff:203.0.113.5/120`) so
        // `/96..=/128` IPv6 prefixes map cleanly to IPv4 `/0..=/32` and invalid `/24` is rejected.
        let cleaned_ip = ip_part.trim();
        let unbracketed = cleaned_ip
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(cleaned_ip);
        let raw_ip = unbracketed.parse::<IpAddr>().ok().map(|addr| match addr {
            IpAddr::V6(v6) => (IpAddr::V6(v6), v6.to_ipv4_mapped()),
            IpAddr::V4(v4) => (IpAddr::V4(v4), None),
        });
        match raw_ip {
            Some((IpAddr::V4(v4), _)) if prefix_len <= 32 => {
                if prefix_len == 24 {
                    return network_bucket(IpAddr::V4(v4));
                }
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix_len)
                };
                let net = Ipv4Addr::from(u32::from(v4) & mask);
                return format!("{net}/{prefix_len}");
            }
            Some((IpAddr::V6(_), Some(v4))) if (96..=128).contains(&prefix_len) => {
                let v4_prefix = prefix_len - 96;
                if v4_prefix == 24 {
                    return network_bucket(IpAddr::V4(v4));
                }
                let mask = if v4_prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - v4_prefix)
                };
                let net = Ipv4Addr::from(u32::from(v4) & mask);
                return format!("{net}/{v4_prefix}");
            }
            Some((IpAddr::V6(v6), None)) if prefix_len <= 128 => {
                if prefix_len == 48 {
                    return network_bucket(IpAddr::V6(v6));
                }
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix_len)
                };
                let net = Ipv6Addr::from(u128::from(v6) & mask);
                return format!("{net}/{prefix_len}");
            }
            _ => {}
        }
    }
    trimmed.to_ascii_lowercase()
}

/// Parsed IPv4 or IPv6 CIDR prefix for fast bitwise containment checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CidrPrefix {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrPrefix {
    pub(crate) fn from_v4(v4: Ipv4Addr, prefix_len: u32) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            !0u32 << (32 - prefix_len)
        };
        Some(Self::V4 {
            network: u32::from(v4) & mask,
            mask,
        })
    }

    pub(crate) fn from_v6(v6: Ipv6Addr, prefix_len: u32) -> Option<Self> {
        if prefix_len > 128 {
            return None;
        }
        if let Some(v4) = v6.to_ipv4_mapped() {
            let v4_prefix = prefix_len.checked_sub(96)?;
            return Self::from_v4(v4, v4_prefix);
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            !0u128 << (128 - prefix_len)
        };
        Some(Self::V6 {
            network: u128::from(v6) & mask,
            mask,
        })
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let (addr_str, prefix_str) = raw.trim().split_once('/')?;
        let prefix_len: u32 = prefix_str.parse().ok()?;
        let trimmed_addr = addr_str.trim();
        let raw_ip = trimmed_addr.parse::<IpAddr>().ok()?;
        match raw_ip {
            IpAddr::V4(v4) => Self::from_v4(v4, prefix_len),
            IpAddr::V6(v6) => Self::from_v6(v6, prefix_len),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, normalize_ip(ip)) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == *network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == *network,
            _ => false,
        }
    }
}

trait IpInt: Copy + Ord {
    fn checked_next(self) -> Option<Self>;
    fn checked_prev(self) -> Option<Self>;
    fn width(self, end: Self) -> Self;
}

impl IpInt for u32 {
    #[inline]
    fn checked_next(self) -> Option<Self> {
        self.checked_add(1)
    }

    #[inline]
    fn checked_prev(self) -> Option<Self> {
        self.checked_sub(1)
    }

    #[inline]
    fn width(self, end: Self) -> Self {
        end - self
    }
}

impl IpInt for u128 {
    #[inline]
    fn checked_next(self) -> Option<Self> {
        self.checked_add(1)
    }

    #[inline]
    fn checked_prev(self) -> Option<Self> {
        self.checked_sub(1)
    }

    #[inline]
    fn width(self, end: Self) -> Self {
        end - self
    }
}

#[derive(Debug, Clone, Copy)]
struct RawInterval<T, V> {
    start: T,
    end: T,
    width: T,
    order: usize,
    value: V,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct ActiveInterval<T, V> {
    end: T,
    width: T,
    order: usize,
    value: V,
}

impl<T: Ord, V: Eq> Ord for ActiveInterval<T, V> {
    fn cmp(&self, other: &Self) -> Ordering {
        // Max-heap: narrowest interval (most-specific prefix) has highest priority;
        // tie-break deterministically on earliest insertion order.
        other
            .width
            .cmp(&self.width)
            .then_with(|| other.order.cmp(&self.order))
            .then_with(|| self.end.cmp(&other.end))
    }
}

impl<T: Ord, V: Eq> PartialOrd for ActiveInterval<T, V> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn push_coalesced<T: IpInt, V: Copy + Eq>(out: &mut Vec<(T, T, V)>, start: T, end: T, value: V) {
    if let Some(last) = out.last_mut()
        && last.2 == value
        && last.1.checked_next() == Some(start)
    {
        last.1 = end;
        return;
    }
    out.push((start, end, value));
}

/// Normalize arbitrary overlapping or nested inclusive ranges into sorted, disjoint
/// intervals in O(N log N). When ranges overlap, the most-specific (narrowest) range
/// wins, with deterministic tie-breaking on insertion order. Overflow-safe at `0` and `MAX`.
fn normalize_intervals<T: IpInt, V: Copy + Eq>(raw: &[(T, T, V)]) -> Vec<(T, T, V)> {
    let mut items: Vec<RawInterval<T, V>> = raw
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(order, (start, end, value))| {
            if start <= end {
                Some(RawInterval {
                    start,
                    end,
                    width: start.width(end),
                    order,
                    value,
                })
            } else {
                None
            }
        })
        .collect();

    if items.is_empty() {
        return Vec::new();
    }

    items.sort_unstable_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.width.cmp(&b.width))
            .then_with(|| a.order.cmp(&b.order))
    });

    let mut out: Vec<(T, T, V)> = Vec::with_capacity(items.len());
    let mut active: BinaryHeap<ActiveInterval<T, V>> = BinaryHeap::new();
    let mut idx = 0usize;
    let mut pos: Option<T> = None;
    let mut exhausted = false;

    while idx < items.len() && !exhausted {
        let next_start = items[idx].start;

        if let Some(mut cur) = pos {
            while cur < next_start {
                while let Some(top) = active.peek() {
                    if top.end < cur {
                        active.pop();
                    } else {
                        break;
                    }
                }
                let Some(top) = active.peek().copied() else {
                    break;
                };
                // `cur < next_start` guarantees `next_start > 0`.
                let limit = next_start
                    .checked_prev()
                    .expect("next_start > cur guarantees checked_prev");
                let seg_end = if top.end < limit { top.end } else { limit };
                push_coalesced(&mut out, cur, seg_end, top.value);
                if top.end <= seg_end {
                    active.pop();
                }
                match seg_end.checked_next() {
                    Some(n) => cur = n,
                    None => {
                        exhausted = true;
                        break;
                    }
                }
            }
            if exhausted {
                break;
            }
        }

        pos = Some(next_start);
        while idx < items.len() && items[idx].start == next_start {
            let item = items[idx];
            active.push(ActiveInterval {
                end: item.end,
                width: item.width,
                order: item.order,
                value: item.value,
            });
            idx += 1;
        }
    }

    if !exhausted && let Some(mut cur) = pos {
        loop {
            while let Some(top) = active.peek() {
                if top.end < cur {
                    active.pop();
                } else {
                    break;
                }
            }
            let Some(top) = active.pop() else {
                break;
            };
            push_coalesced(&mut out, cur, top.end, top.value);
            match top.end.checked_next() {
                Some(n) => cur = n,
                None => break,
            }
        }
    }

    out
}

#[inline]
fn lookup_sorted_intervals<T: Copy + Ord, V: Copy>(table: &[(T, T, V)], target: T) -> Option<V> {
    let idx = table.partition_point(|r| r.0 <= target);
    if idx == 0 {
        return None;
    }
    let (_, end, val) = table[idx - 1];
    if target <= end { Some(val) } else { None }
}

fn lookup_unsorted_most_specific<T: IpInt, V: Copy>(table: &[(T, T, V)], target: T) -> Option<V> {
    let mut best: Option<(T, usize, V)> = None;
    for (order, &(start, end, val)) in table.iter().enumerate() {
        if start <= target && target <= end {
            let width = start.width(end);
            let is_better = match best {
                None => true,
                Some((best_w, best_order, _)) => {
                    width < best_w || (width == best_w && order < best_order)
                }
            };
            if is_better {
                best = Some((width, order, val));
            }
        }
    }
    best.map(|(_, _, v)| v)
}

/// Hard upper bound on parsed prefixes loaded into [`CidrSet`] so untrusted or oversized
/// feeds stay strictly bounded in WASM linear memory (~800 KiB worst case for IPv4).
pub const MAX_CIDR_SET_ENTRIES: usize = 100_000;

/// Sort and coalesce overlapping or adjacent inclusive ranges in-place.
pub fn coalesce_ranges_v4(ranges: &mut Vec<(u32, u32)>) {
    coalesce_ranges(ranges);
}

/// Sort and coalesce overlapping or adjacent inclusive IPv6 ranges in-place.
pub fn coalesce_ranges_v6(ranges: &mut Vec<(u128, u128)>) {
    coalesce_ranges(ranges);
}

fn coalesce_ranges<T: IpInt>(ranges: &mut Vec<(T, T)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut write = 0usize;
    for read in 1..ranges.len() {
        let (s, e) = ranges[read];
        let last_end = ranges[write].1;
        if s <= last_end || last_end.checked_next() == Some(s) {
            if e > last_end {
                ranges[write].1 = e;
            }
        } else {
            write += 1;
            ranges[write] = (s, e);
        }
    }
    ranges.truncate(write + 1);
}

/// Compute the exact set difference `include \ exclude` over sorted, coalesced inclusive
/// IPv4 ranges. Overflow-safe at `0` and `u32::MAX`.
pub fn subtract_ranges_v4(include: &[(u32, u32)], exclude: &[(u32, u32)]) -> Vec<(u32, u32)> {
    subtract_ranges(include, exclude)
}

/// Compute the exact set difference `include \ exclude` over sorted, coalesced inclusive
/// IPv6 ranges. Overflow-safe at `0` and `u128::MAX`.
pub fn subtract_ranges_v6(include: &[(u128, u128)], exclude: &[(u128, u128)]) -> Vec<(u128, u128)> {
    subtract_ranges(include, exclude)
}

fn subtract_ranges<T: IpInt>(include: &[(T, T)], exclude: &[(T, T)]) -> Vec<(T, T)> {
    if include.is_empty() || exclude.is_empty() {
        return include.to_vec();
    }
    let mut out = Vec::with_capacity(include.len());
    let mut e_idx = 0usize;
    for &(mut cur_start, cur_end) in include {
        if cur_start > cur_end {
            continue;
        }
        while e_idx < exclude.len() && exclude[e_idx].1 < cur_start {
            e_idx += 1;
        }
        let mut j = e_idx;
        let mut remaining = true;
        while j < exclude.len() && exclude[j].0 <= cur_end {
            let (ex_start, ex_end) = exclude[j];
            if ex_start > cur_start {
                let left_end = ex_start
                    .checked_prev()
                    .expect("ex_start > cur_start guarantees checked_prev");
                out.push((cur_start, left_end));
            }
            if ex_end >= cur_end {
                remaining = false;
                break;
            }
            cur_start = ex_end
                .checked_next()
                .expect("ex_end < cur_end guarantees checked_next");
            j += 1;
        }
        if remaining && cur_start <= cur_end {
            out.push((cur_start, cur_end));
        }
    }
    out
}

/// Decompose an inclusive IPv4 range `[start, end]` into the minimal sequence of
/// canonical CIDR prefixes (`(network, prefix_len)`). Overflow-safe at `0` and `u32::MAX`.
pub fn range_to_cidr_parts_v4(mut start: u32, end: u32, out: &mut Vec<(u32, u8)>) {
    if start > end {
        return;
    }
    loop {
        let max_align_bits = if start == 0 {
            32
        } else {
            start.trailing_zeros()
        };
        let rem = end - start;
        let max_span_bits = if rem == u32::MAX {
            32
        } else {
            31 - (rem + 1).leading_zeros()
        };
        let host_bits = max_align_bits.min(max_span_bits);
        let prefix_len = (32 - host_bits) as u8;
        out.push((start, prefix_len));
        if host_bits == 32 {
            break;
        }
        let block_last = start | ((1u32 << host_bits) - 1);
        if block_last >= end {
            break;
        }
        start = block_last + 1;
    }
}

/// Decompose an inclusive IPv6 range `[start, end]` into the minimal sequence of
/// canonical CIDR prefixes (`(network, prefix_len)`). Overflow-safe at `0` and `u128::MAX`.
pub fn range_to_cidr_parts_v6(mut start: u128, end: u128, out: &mut Vec<(u128, u8)>) {
    if start > end {
        return;
    }
    loop {
        let max_align_bits = if start == 0 {
            128
        } else {
            start.trailing_zeros()
        };
        let rem = end - start;
        let max_span_bits = if rem == u128::MAX {
            128
        } else {
            127 - (rem + 1).leading_zeros()
        };
        let host_bits = max_align_bits.min(max_span_bits);
        let prefix_len = (128 - host_bits) as u8;
        out.push((start, prefix_len));
        if host_bits == 128 {
            break;
        }
        let block_last = start | ((1u128 << host_bits) - 1);
        if block_last >= end {
            break;
        }
        start = block_last + 1;
    }
}

/// Compact, bounded, binary-searched IPv4/IPv6 CIDR membership set.
///
/// Coalesces overlapping and adjacent prefixes into sorted, disjoint `(start, end)` intervals
/// so membership checks run in O(log N) with minimal memory (8 bytes per IPv4 range, 32 bytes
/// per IPv6 range).
#[derive(Debug, Clone, Default)]
pub struct CidrSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    entry_count: usize,
    finalized: bool,
}

impl CidrSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_cidrs<S: AsRef<str>>(cidrs: &[S]) -> Self {
        let mut set = Self::new();
        for raw in cidrs {
            if set.entry_count >= MAX_CIDR_SET_ENTRIES {
                break;
            }
            set.insert(raw.as_ref());
        }
        set.finalize();
        set
    }

    pub fn insert(&mut self, cidr: &str) -> bool {
        if self.entry_count >= MAX_CIDR_SET_ENTRIES {
            return false;
        }
        let Some(prefix) = CidrPrefix::parse(cidr) else {
            return false;
        };
        match prefix {
            CidrPrefix::V4 { network, mask } => {
                let end = network | !mask;
                self.v4.push((network, end));
            }
            CidrPrefix::V6 { network, mask } => {
                let end = network | !mask;
                self.v6.push((network, end));
            }
        }
        self.entry_count += 1;
        self.finalized = false;
        true
    }

    pub fn finalize(&mut self) {
        coalesce_ranges(&mut self.v4);
        coalesce_ranges(&mut self.v6);
        self.v4.shrink_to_fit();
        self.v6.shrink_to_fit();
        self.finalized = true;
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let target = u32::from(v4);
                if self.finalized {
                    let idx = self.v4.partition_point(|r| r.0 <= target);
                    idx > 0 && target <= self.v4[idx - 1].1
                } else {
                    self.v4.iter().any(|&(s, e)| s <= target && target <= e)
                }
            }
            IpAddr::V6(v6) => {
                let target = u128::from(v6);
                if self.finalized {
                    let idx = self.v6.partition_point(|r| r.0 <= target);
                    idx > 0 && target <= self.v6[idx - 1].1
                } else {
                    self.v6.iter().any(|&(s, e)| s <= target && target <= e)
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entry_count
    }

    pub fn range_count(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entry_count == 0
    }
}

/// A labeled CIDR entry (for verified bots or operator IP ranges).
#[derive(Debug, Clone)]
pub struct BotCidrEntry {
    pub prefix: CidrPrefix,
    pub bot_name: String,
    pub bot_category: String,
}

/// Binary-searched IPv4/IPv6 CIDR index for verified bot IP ranges.
/// Normalizes overlapping prefixes during `finalize()` so `lookup` runs in O(log N)
/// with most-specific prefix precedence.
#[derive(Debug, Clone, Default)]
pub struct BotCidrIndex {
    raw_v4: Vec<(u32, u32, usize)>,
    raw_v6: Vec<(u128, u128, usize)>,
    v4: Vec<(u32, u32, usize)>,
    v6: Vec<(u128, u128, usize)>,
    labels: Vec<(String, String)>,
    label_intern: HashMap<(String, String), usize>,
    loaded_bots: HashSet<String>,
    entry_count: usize,
    finalized: bool,
}

impl BotCidrIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, cidr: &str, bot_name: String, bot_category: String) -> bool {
        let Some(prefix) = CidrPrefix::parse(cidr) else {
            return false;
        };
        self.loaded_bots.insert(bot_name.to_ascii_lowercase());
        let key = (bot_name, bot_category);
        let label_idx = if let Some(&idx) = self.label_intern.get(&key) {
            idx
        } else {
            let idx = self.labels.len();
            self.labels.push(key.clone());
            self.label_intern.insert(key, idx);
            idx
        };
        match prefix {
            CidrPrefix::V4 { network, mask } => {
                let end = network | !mask;
                self.raw_v4.push((network, end, label_idx));
            }
            CidrPrefix::V6 { network, mask } => {
                let end = network | !mask;
                self.raw_v6.push((network, end, label_idx));
            }
        }
        self.entry_count += 1;
        self.finalized = false;
        true
    }

    /// Sort and split overlapping IPv4/IPv6 ranges (most-specific wins) for O(log N) lookups.
    /// Safe to call repeatedly after incremental inserts: rebuilds from original raw prefixes so
    /// most-specific prefix precedence is always preserved.
    pub fn finalize(&mut self) {
        self.v4 = normalize_intervals(&self.raw_v4);
        self.v6 = normalize_intervals(&self.raw_v6);
        self.finalized = true;
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<(&str, &str)> {
        let label_idx = match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let target = u32::from(v4);
                if self.finalized {
                    lookup_sorted_intervals(&self.v4, target)
                } else {
                    lookup_unsorted_most_specific(&self.raw_v4, target)
                }
            }
            IpAddr::V6(v6) => {
                let target = u128::from(v6);
                if self.finalized {
                    lookup_sorted_intervals(&self.v6, target)
                } else {
                    lookup_unsorted_most_specific(&self.raw_v6, target)
                }
            }
        }?;
        let (name, cat) = &self.labels[label_idx];
        Some((name.as_str(), cat.as_str()))
    }

    /// Returns true when at least one official CIDR range is loaded for `bot_name`
    /// (case-insensitive).
    pub fn has_bot(&self, bot_name: &str) -> bool {
        self.loaded_bots.contains(&bot_name.to_ascii_lowercase())
    }

    pub fn len(&self) -> usize {
        self.entry_count
    }

    pub fn is_empty(&self) -> bool {
        self.entry_count == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AsnEntry {
    asn: u32,
    country: [u8; 2],
}

#[inline]
fn encode_country_code(raw: Option<&str>) -> [u8; 2] {
    let Some(s) = raw.map(str::trim) else {
        return [0, 0];
    };
    let bytes = s.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1].is_ascii_alphabetic() {
        [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()]
    } else {
        [0, 0]
    }
}

#[inline]
fn decode_country_code(code: [u8; 2]) -> Option<[u8; 2]> {
    (code[0] != 0 && code[1] != 0).then_some(code)
}

/// Binary-searched IPv4/IPv6 inclusive range table mapping IP -> (ASN, org name, optional ISO-2 country).
/// Compatible with `iptoasn.com` TSV data and signed Underhook Cloud ASN bundles.
/// Overlapping/nested CIDRs are split during `finalize()` so most-specific prefixes win
/// and O(log N) binary search is exact for all addresses.
#[derive(Debug, Clone, Default)]
pub struct AsnRangeTable {
    raw_v4: Vec<(u32, u32, AsnEntry)>,
    raw_v6: Vec<(u128, u128, AsnEntry)>,
    v4: Vec<(u32, u32, AsnEntry)>,
    v6: Vec<(u128, u128, AsnEntry)>,
    names: HashMap<u32, String>,
    finalized: bool,
}

/// Pair of coalesced IPv4 `(start, end)` and IPv6 `(start, end)` inclusive address ranges.
pub type IpRangePair = (Vec<(u32, u32)>, Vec<(u128, u128)>);

/// Lookup tuple returned by [`AsnRangeTable::lookup_with_country`]: `(asn, org_name, iso2_country)`.
pub type AsnCountryLookup<'a> = (u32, Option<&'a str>, Option<[u8; 2]>);

impl AsnRangeTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_cidr(&mut self, cidr: &str, asn: u32, org_name: Option<String>) -> bool {
        let Some(prefix) = CidrPrefix::parse(cidr) else {
            return false;
        };
        let entry = AsnEntry {
            asn,
            country: [0, 0],
        };
        match prefix {
            CidrPrefix::V4 { network, mask } => {
                let end = network | !mask;
                self.raw_v4.push((network, end, entry));
            }
            CidrPrefix::V6 { network, mask } => {
                let end = network | !mask;
                self.raw_v6.push((network, end, entry));
            }
        }
        if let Some(name) = org_name {
            self.names.entry(asn).or_insert(name);
        }
        self.finalized = false;
        true
    }

    pub fn insert_range(&mut self, start: IpAddr, end: IpAddr, asn: u32, org_name: Option<String>) {
        self.insert_range_with_country(start, end, asn, org_name, None);
    }

    pub fn insert_range_with_country(
        &mut self,
        start: IpAddr,
        end: IpAddr,
        asn: u32,
        org_name: Option<String>,
        country: Option<&str>,
    ) {
        let entry = AsnEntry {
            asn,
            country: encode_country_code(country),
        };
        match (normalize_ip(start), normalize_ip(end)) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                let (s_u, e_u) = (u32::from(s), u32::from(e));
                if s_u > e_u {
                    return;
                }
                self.raw_v4.push((s_u, e_u, entry));
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                let (s_u, e_u) = (u128::from(s), u128::from(e));
                if s_u > e_u {
                    return;
                }
                self.raw_v6.push((s_u, e_u, entry));
            }
            _ => return,
        }
        if let Some(name) = org_name {
            self.names.entry(asn).or_insert(name);
        }
        self.finalized = false;
    }

    pub fn finalize(&mut self) {
        self.v4 = normalize_intervals(&self.raw_v4);
        self.v6 = normalize_intervals(&self.raw_v6);
        self.finalized = true;
    }

    pub fn lookup_with_country(&self, ip: IpAddr) -> Option<AsnCountryLookup<'_>> {
        let entry = match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let target = u32::from(v4);
                if self.finalized {
                    lookup_sorted_intervals(&self.v4, target)?
                } else {
                    lookup_unsorted_most_specific(&self.raw_v4, target)?
                }
            }
            IpAddr::V6(v6) => {
                let target = u128::from(v6);
                if self.finalized {
                    lookup_sorted_intervals(&self.v6, target)?
                } else {
                    lookup_unsorted_most_specific(&self.raw_v6, target)?
                }
            }
        };
        Some((
            entry.asn,
            self.names.get(&entry.asn).map(String::as_str),
            decode_country_code(entry.country),
        ))
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<(u32, Option<&str>)> {
        self.lookup_with_country(ip).map(|(asn, org, _)| (asn, org))
    }

    /// Export sorted, coalesced IPv4 and IPv6 inclusive ranges belonging to any ASN in `target_asns`.
    pub fn ranges_for_asns(&self, target_asns: &HashSet<u32>) -> IpRangePair {
        if target_asns.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let src_v4 = if self.finalized {
            &self.v4
        } else {
            &self.raw_v4
        };
        let src_v6 = if self.finalized {
            &self.v6
        } else {
            &self.raw_v6
        };
        let mut v4: Vec<(u32, u32)> = src_v4
            .iter()
            .filter_map(|&(s, e, entry)| target_asns.contains(&entry.asn).then_some((s, e)))
            .collect();
        let mut v6: Vec<(u128, u128)> = src_v6
            .iter()
            .filter_map(|&(s, e, entry)| target_asns.contains(&entry.asn).then_some((s, e)))
            .collect();
        coalesce_ranges(&mut v4);
        coalesce_ranges(&mut v6);
        (v4, v6)
    }

    pub fn parse_v4_test(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    pub fn parse_v6_test(segs: [u16; 8]) -> IpAddr {
        IpAddr::V6(Ipv6Addr::from(segs))
    }
}

#[cfg(test)]
#[path = "ip_tests.rs"]
mod tests;
