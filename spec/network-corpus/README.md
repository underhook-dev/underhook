# Network, ASN, and Privacy Relay Classification Corpus

This directory holds pinned, clean-room IPv4 and IPv6 network fixtures used by `underhook-core` integration tests (`crates/underhook-core/tests/corpora_ratchet.rs`) to enforce four invariants without depending on third-party edge headers:

1. **0% false positives on human privacy relays:** Apple iCloud Private Relay (Akamai AS36183, Cloudflare AS13335, Fastly AS54113), Cloudflare WARP (AS13335), and Google Chrome Prefetch Proxy (AS15169) never classify as `hosting_scraper`, `proxy_seller`, or `spoofed_browser`.
2. **100% Cloudflare-free crawler CIDR verification:** Official search and AI crawlers inside loaded operator CIDRs classify as `BotVerification::VerifiedOfficialIp` without `X-Underhook-Verified-Bot` or `CF-Ray` headers, even when an operator hosts crawlers on cloud infrastructure.
3. **100% imposter refutation outside official CIDRs:** Requests claiming an IP-verifiable crawler User-Agent from outside loaded official CIDRs classify as `BotVerification::SpoofedImposter` and `ClientKind::SpoofedBrowser`.
4. **100% datacenter and proxy-seller classification:** Unverified browser User-Agents originating from hosting/VPS ASNs classify as `ClientKind::HostingScraper`, proxy-seller ASNs classify as `ClientKind::ProxySeller`, and verified human browsers (`__uh_rt` / `browser_signal_verified`) on VPN or cloud egress remain `ClientKind::BrowserVerified`.

## Files

| File | Purpose |
| --- | --- |
| `corpus.json` | Pinned `IntelligenceData` (`bot_cidrs`, `asn_ranges`, `hosting_asns`, `proxy_seller_asns`, `human_relay_asns`) and labeled regression vectors (`human_relays`, `verified_crawlers`, `imposters`, `datacenter_unverified`, `proxy_sellers`, `verified_vpn_humans`, `residential_humans`). |

## Upstream Sources and Licenses

Pinned fixture snapshot date: `2026-12-17`. Representative prefixes are drawn from the following public operator feeds and open-source datasets:

- **Apple iCloud Private Relay:** `https://mask-api.icloud.com/egress-ip-ranges.csv` (Akamai AS36183, Cloudflare AS13335, Fastly AS54113; published operator geofeed).
- **Google Chrome Prefetch Proxy & Google LLC:** `https://www.gstatic.com/ipranges/goog.json` and Google Chrome Prefetch Proxy geofeed (AS15169).
- **Cloudflare WARP / Edge Ranges:** `https://www.cloudflare.com/ips-v4` and `https://www.cloudflare.com/ips-v6` (AS13335).
- **Official Crawler CIDR Feeds:**
  - Google (`common-crawlers.json`, `special-crawlers.json`, `user-triggered-agents.json`): `https://developers.google.com/static/crawling/ipranges/`
  - Microsoft Bingbot: `https://www.bing.com/toolbox/bingbot.json`
  - Apple Applebot: `https://search.developer.apple.com/applebot.json`
  - OpenAI (`searchbot.json`, `chatgpt-user.json`, `gptbot.json`): `https://openai.com/`
  - Anthropic (`ClaudeBot`, `Claude-SearchBot`, `Claude-User`): `https://claude.com/crawling/bots.json`
  - Perplexity (`PerplexityBot`, `Perplexity-User`): `https://www.perplexity.com/perplexitybot.json`, `https://www.perplexity.com/perplexity-user.json`
  - Amazon (`Amazonbot`): `https://developer.amazon.com/amazonbot/ip-addresses/`
  - DuckDuckGo (`DuckDuckBot`): `https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot/`
  - Meta (`Meta-ExternalAgent`, AS32934): Meta crawler network documentation
  - Common Crawl (`CCBot`): `https://index.commoncrawl.org/ccbot.json`
  - Ahrefs (`AhrefsBot`): `https://api.ahrefs.com/v3/public/crawler-ip-ranges`
  - Qwant (`Qwantbot`, AS203478): Qwant crawler documentation
- **Datacenter, Cloud, and Proxy-Seller Ranges:**
  - `X4BNet/lists_vpn` (MIT License): `https://github.com/X4BNet/lists_vpn` (`output/datacenter/ipv4.txt`)
  - Amazon Web Services (AS16509): `https://ip-ranges.amazonaws.com/ip-ranges.json`
  - Google Cloud Platform (AS396982): `https://www.gstatic.com/ipranges/cloud.json`
  - DigitalOcean (AS14061), Hetzner (AS24940), OVHcloud (AS16276), Vultr (AS20473), Linode/Akamai Connected Cloud (AS63949), Contabo (AS51167), Tencent Cloud (AS132203), Huawei Cloud (AS136907), Alibaba Cloud (AS45102)
  - Proxy-seller ASN sample: Oculus Proxies (AS398781)
