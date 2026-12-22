use super::*;
use std::collections::HashSet;

#[test]
fn traffic_category_serde_and_lossy_mapping() {
    let cases = [
        (TrafficCategory::Human, "human", "Human"),
        (
            TrafficCategory::SearchCrawler,
            "search_crawler",
            "Search Crawler",
        ),
        (TrafficCategory::AiAssistant, "ai_assistant", "AI Assistant"),
        (TrafficCategory::AiTraining, "ai_training", "AI Training"),
        (TrafficCategory::UtilityBot, "utility_bot", "Utility Bot"),
        (TrafficCategory::EvasiveBot, "evasive_bot", "Evasive Bot"),
    ];
    for (cat, snake, label) in cases {
        assert_eq!(cat.as_str(), snake);
        assert_eq!(cat.display_label(), label);
        let serialized = serde_json::to_string(&cat).expect("serialize");
        assert_eq!(serialized, format!("\"{snake}\""));
        let roundtrip: TrafficCategory = serde_json::from_str(&serialized).expect("roundtrip");
        assert_eq!(roundtrip, cat);
        assert_eq!(TrafficCategory::from_str_lossy(snake), cat);
    }

    // Legacy bucket migrations
    assert_eq!(
        TrafficCategory::from_str_lossy("verified_agent"),
        TrafficCategory::SearchCrawler
    );
    assert_eq!(
        TrafficCategory::from_str_lossy("verified_bot"),
        TrafficCategory::SearchCrawler
    );
    assert_eq!(
        TrafficCategory::from_str_lossy("ai_crawler"),
        TrafficCategory::AiTraining
    );
    assert_eq!(
        TrafficCategory::from_str_lossy("stealth_scraper"),
        TrafficCategory::EvasiveBot
    );
    assert_eq!(
        TrafficCategory::from_str_lossy("automated_abuse"),
        TrafficCategory::EvasiveBot
    );
    assert_eq!(
        TrafficCategory::from_str_lossy("  VERIFIED_BOT  "),
        TrafficCategory::SearchCrawler
    );
    assert_eq!(
        TrafficCategory::from_str_lossy("unknown_value"),
        TrafficCategory::Human
    );
}

#[test]
fn taxonomy_invariants_zero_duplicates_and_clean_metadata() {
    assert!(
        BOT_TAXONOMY.len() >= 75,
        "expected at least 75 canonical bots, got {}",
        BOT_TAXONOMY.len()
    );
    let mut families = HashSet::new();
    let mut canonical_names = HashSet::new();
    let mut tokens = HashSet::new();
    let valid_dir_cats: HashSet<&str> = [
        "search_engines",
        "ai_assistants",
        "ai_training",
        "seo",
        "link_previews",
        "monitors_webhooks",
        "http_clients",
    ]
    .into_iter()
    .collect();

    for def in BOT_TAXONOMY {
        assert!(
            !def.canonical_name.is_empty(),
            "empty canonical_name in taxonomy"
        );
        assert!(
            !def.operator.is_empty(),
            "empty operator for {}",
            def.family
        );
        assert!(
            !def.ua_tokens.is_empty(),
            "empty ua_tokens for {}",
            def.family
        );
        assert!(
            def.family
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "invalid family slug {}",
            def.family
        );
        assert!(
            families.insert(def.family),
            "duplicate family slug: {}",
            def.family
        );
        assert!(
            canonical_names.insert(def.canonical_name.to_ascii_lowercase()),
            "duplicate canonical_name: {}",
            def.canonical_name
        );
        assert!(
            valid_dir_cats.contains(def.directory_category),
            "invalid directory_category {} for {}",
            def.directory_category,
            def.canonical_name
        );
        for tok in def.ua_tokens {
            assert!(
                tokens.insert(tok.to_ascii_lowercase()),
                "duplicate ua_token `{tok}` on {}",
                def.canonical_name
            );
        }
        if !def.verifiable_by_ip {
            assert!(
                def.cidr_aliases.is_empty(),
                "non-IP-verifiable bot {} must not declare cidr_aliases",
                def.canonical_name
            );
        } else {
            assert!(
                !def.cidr_aliases.is_empty(),
                "IP-verifiable bot {} must declare at least one cidr_alias",
                def.canonical_name
            );
        }
        // Directory category and TrafficCategory must agree.
        match def.directory_category {
            "search_engines" => {
                assert_eq!(def.traffic_category, TrafficCategory::SearchCrawler)
            }
            "ai_assistants" => assert_eq!(def.traffic_category, TrafficCategory::AiAssistant),
            "ai_training" => assert_eq!(def.traffic_category, TrafficCategory::AiTraining),
            "seo" | "link_previews" | "monitors_webhooks" | "http_clients" => {
                assert_eq!(def.traffic_category, TrafficCategory::UtilityBot);
            }
            other => panic!("unexpected directory_category {other}"),
        }
    }
}

#[test]
fn longest_token_precedence_for_related_bot_variants() {
    let apple_ext = match_bot_from_ua(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot-Extended/0.1; +http://www.apple.com/go/applebot)",
    )
    .expect("Applebot-Extended");
    assert_eq!(apple_ext.canonical_name, "Applebot-Extended");
    assert_eq!(apple_ext.bucket, CanonicalBucket::AiCrawler);
    assert_eq!(apple_ext.traffic_category, TrafficCategory::AiTraining);
    assert!(apple_ext.verifiable_by_ip);

    let apple_search = match_bot_from_ua(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
    )
    .expect("Applebot");
    assert_eq!(apple_search.canonical_name, "Applebot");
    assert_eq!(apple_search.bucket, CanonicalBucket::VerifiedAgent);
    assert_eq!(
        apple_search.traffic_category,
        TrafficCategory::SearchCrawler
    );

    let claude_search = match_bot_from_ua("Claude-SearchBot/1.0").expect("Claude-SearchBot");
    assert_eq!(claude_search.canonical_name, "Claude-SearchBot");
    assert_eq!(claude_search.traffic_category, TrafficCategory::AiAssistant);

    let claude_user = match_bot_from_ua("Claude-User/1.0").expect("Claude-User");
    assert_eq!(claude_user.canonical_name, "Claude-User");
    assert_eq!(claude_user.traffic_category, TrafficCategory::AiAssistant);

    let claude_train = match_bot_from_ua("ClaudeBot/1.0").expect("ClaudeBot");
    assert_eq!(claude_train.canonical_name, "ClaudeBot");
    assert_eq!(claude_train.traffic_category, TrafficCategory::AiTraining);

    let g_img = match_bot_from_ua("Googlebot-Image/1.0").expect("Googlebot-Image");
    assert_eq!(g_img.canonical_name, "Googlebot-Image");
    assert_eq!(g_img.traffic_category, TrafficCategory::SearchCrawler);

    let g_news = match_bot_from_ua("Googlebot-News").expect("Googlebot-News");
    assert_eq!(g_news.canonical_name, "Googlebot-News");

    let g_video = match_bot_from_ua("Googlebot-Video/1.0").expect("Googlebot-Video");
    assert_eq!(g_video.canonical_name, "Googlebot-Video");

    let g_web = match_bot_from_ua("Mozilla/5.0 (compatible; Googlebot/2.1)").expect("Googlebot");
    assert_eq!(g_web.canonical_name, "Googlebot");
    assert!(g_web.is_primary_search);

    let meta_fetch =
        match_bot_from_ua("meta-externalfetcher/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)")
            .expect("Meta-ExternalFetcher");
    assert_eq!(meta_fetch.canonical_name, "Meta-ExternalFetcher");
    assert_eq!(meta_fetch.traffic_category, TrafficCategory::AiAssistant);

    let meta_train = match_bot_from_ua(
        "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
    )
    .expect("Meta-ExternalAgent");
    assert_eq!(meta_train.canonical_name, "Meta-ExternalAgent");
    assert_eq!(meta_train.traffic_category, TrafficCategory::AiTraining);

    let pplx_user = match_bot_from_ua("Perplexity-User/1.0").expect("Perplexity-User");
    assert_eq!(pplx_user.canonical_name, "Perplexity-User");
    assert_eq!(pplx_user.traffic_category, TrafficCategory::AiAssistant);

    let pplx_bot = match_bot_from_ua("PerplexityBot/1.0").expect("PerplexityBot");
    assert_eq!(pplx_bot.canonical_name, "PerplexityBot");
    assert_eq!(pplx_bot.traffic_category, TrafficCategory::AiAssistant);
}

#[test]
fn resolve_bot_refines_operator_prefix_with_specific_ua() {
    let resolved = resolve_bot(
        "Mozilla/5.0 (compatible; Applebot-Extended/0.1)",
        Some("Applebot"),
    )
    .expect("resolved");
    assert_eq!(resolved.canonical_name, "Applebot-Extended");
    assert_eq!(resolved.bucket, CanonicalBucket::AiCrawler);
    assert_eq!(resolved.traffic_category, TrafficCategory::AiTraining);

    let google = resolve_bot(
        "Mozilla/5.0 (compatible; Googlebot/2.1)",
        Some("GoogleOther"),
    )
    .expect("resolved googlebot");
    assert_eq!(google.canonical_name, "Googlebot");
    assert_eq!(google.bucket, CanonicalBucket::VerifiedAgent);

    let claude =
        resolve_bot("ClaudeBot/1.0", Some("Claude-SearchBot")).expect("resolved claudebot");
    assert_eq!(claude.canonical_name, "ClaudeBot");
    assert_eq!(claude.bucket, CanonicalBucket::AiCrawler);
}

#[test]
fn all_required_canonical_bots_are_present() {
    for expected in [
        // Search Engines
        "Googlebot",
        "Googlebot-Image",
        "Googlebot-News",
        "Googlebot-Video",
        "Google-InspectionTool",
        "AdsBot-Google",
        "GoogleOther",
        "Bingbot",
        "msnbot",
        "Applebot",
        "DuckDuckBot",
        "YandexBot",
        "Baiduspider",
        "PetalBot",
        "Qwantbot",
        "SeznamBot",
        "Sogou",
        "MojeekBot",
        "Yeti",
        "Yahoo Slurp",
        // AI Assistants
        "OAI-SearchBot",
        "ChatGPT-User",
        "Claude-SearchBot",
        "Claude-User",
        "PerplexityBot",
        "Perplexity-User",
        "Google-Agent",
        "DuckAssistBot",
        "MistralAI-User",
        "YouBot",
        "Meta-ExternalFetcher",
        "PanguBot",
        // AI Training
        "GPTBot",
        "ClaudeBot",
        "Applebot-Extended",
        "Bytespider",
        "CCBot",
        "Meta-ExternalAgent",
        "Amazonbot",
        "Google-Extended",
        "Diffbot",
        "DeepSeekBot",
        "Timpibot",
        "omgili",
        "cohere-ai",
        "AI2Bot",
        "ImagesiftBot",
        "Kangaroo Bot",
        // SEO
        "AhrefsBot",
        "SemrushBot",
        "MJ12bot",
        "DotBot",
        "DataForSeoBot",
        "Barkrowler",
        "BLEXBot",
        "Screaming Frog",
        "SiteAuditBot",
        // Link Previews
        "Slackbot",
        "Discordbot",
        "Twitterbot",
        "LinkedInBot",
        "WhatsApp",
        "TelegramBot",
        "facebookexternalhit",
        "FacebookBot",
        "Pinterestbot",
        "Redditbot",
        "Bluesky",
        "Mastodon",
        // Monitors & Webhooks
        "UptimeRobot",
        "Pingdom",
        "Datadog",
        "BetterStack",
        "StatusCake",
        "NewRelicPinger",
        "Alertmanager",
        "Prometheus",
        "Stripe",
        "GitHub-Hookshot",
        "Cloudflare-Healthchecks",
        "Let's Encrypt",
        // HTTP Clients
        "curl",
        "Wget",
        "HTTPie",
        "Go-http-client",
        "python-httpx",
        "python-requests",
        "axios",
        "undici",
        "node-fetch",
        "okhttp",
        "Apache-HttpClient",
    ] {
        assert!(
            lookup_bot_by_name(expected).is_some(),
            "missing canonical bot {expected}"
        );
    }
}

#[test]
fn http_clients_and_monitors_are_not_ip_verifiable() {
    for name in [
        "curl",
        "Wget",
        "HTTPie",
        "Go-http-client",
        "python-httpx",
        "python-requests",
        "axios",
        "undici",
        "node-fetch",
        "okhttp",
        "Apache-HttpClient",
        "UptimeRobot",
        "Pingdom",
        "Datadog",
        "BetterStack",
        "StatusCake",
        "NewRelicPinger",
        "Alertmanager",
        "Prometheus",
        "Stripe",
        "GitHub-Hookshot",
        "Cloudflare-Healthchecks",
        "Let's Encrypt",
    ] {
        let def = lookup_bot_by_name(name).expect("bot should exist");
        assert!(
            !def.verifiable_by_ip,
            "{name} must have verifiable_by_ip=false so it never triggers false spoofed verdicts"
        );
        assert_eq!(def.traffic_category, TrafficCategory::UtilityBot);
    }
}

#[test]
fn classify_cf_verified_category_maps_all_known_categories() {
    assert_eq!(
        classify_cf_verified_category("Search Engine Crawler"),
        TrafficCategory::SearchCrawler
    );
    assert_eq!(
        classify_cf_verified_category("AI Assistant"),
        TrafficCategory::AiAssistant
    );
    assert_eq!(
        classify_cf_verified_category("AI Search"),
        TrafficCategory::AiAssistant
    );
    assert_eq!(
        classify_cf_verified_category("AI Crawler"),
        TrafficCategory::AiTraining
    );
    // Critical: "Search Engine Optimization" is UtilityBot, NEVER SearchCrawler.
    assert_eq!(
        classify_cf_verified_category("Search Engine Optimization"),
        TrafficCategory::UtilityBot
    );
    assert_eq!(
        classify_cf_verified_category("Page Preview"),
        TrafficCategory::UtilityBot
    );
    assert_eq!(
        classify_cf_verified_category("Monitoring & Analytics"),
        TrafficCategory::UtilityBot
    );
    assert_eq!(
        classify_cf_verified_category("Webhooks"),
        TrafficCategory::UtilityBot
    );
    assert_eq!(
        classify_cf_verified_category("Feed Fetcher"),
        TrafficCategory::UtilityBot
    );
    assert_eq!(
        classify_cf_verified_category("Security"),
        TrafficCategory::UtilityBot
    );
    assert_eq!(
        classify_cf_verified_category("Some Future Category"),
        TrafficCategory::UtilityBot
    );
}

#[test]
fn extract_ua_identity_handles_real_bots_browsers_and_malicious_inputs() {
    // Explicit product/bot UAs
    let expected_hits = [
        ("Alertmanager/0.34.2", "Alertmanager"),
        (
            "Mozilla/5.0 (compatible; AcmeBot/2.0; +https://acme.example)",
            "AcmeBot",
        ),
        (
            "Mozilla/5.0 (compatible; CustomCrawl/1.2; +https://example.com)",
            "CustomCrawl",
        ),
        ("my-watchdog/1.0 (outside probe)", "my-watchdog"),
        ("my-health-probe (outside)", "my-health-probe"),
        ("my-health-probe (outside probe)", "my-health-probe"),
        ("PetalBot/1.0", "PetalBot"),
        ("Scrapy/2.11.2 (+https://scrapy.org)", "Scrapy"),
        ("python-urllib3/2.2.1", "python-urllib3"),
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (CustomAgent/0.1; +https://example.com)",
            "CustomAgent",
        ),
        (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 CustomScraper/1.0",
            "CustomScraper",
        ),
        (
            "Mozilla/5.0 (compatible; MyCustomIndexer; +https://example.com)",
            "MyCustomIndexer",
        ),
        (
            "Mozilla/5.0 (internal-health-probe)",
            "internal-health-probe",
        ),
        // `;`-separated declaration outside the comments.
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; AzureAI-SearchBot/1.0;",
            "AzureAI-SearchBot",
        ),
        // Nested comment holding the contact URL.
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 (compatible; meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))",
            "meta-webindexer",
        ),
        (
            "Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.1 (KHTML, like Gecko) Chrome/21.0.1180.89 Safari/537.1; 360Spider",
            "360Spider",
        ),
        // A contact URL names its host.
        (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/60.0.3112.113 Safari/537.36 (+https://whatis.contentkingapp.com)",
            "whatis.contentkingapp.com",
        ),
        ("https://example.com/bot", "example.com"),
        (
            "Mozilla/5.0 (compatible; +https://example.com/bot)",
            "example.com",
        ),
        // So do an e-mail and a bare domain; Ecosia's `android@158.0.0.0` is a version.
        ("Mozilla/5.0 (compatible; bot@example.com)", "example.com"),
        (
            "Mozilla/5.0 (Windows NT 5.1) brokenlinkcheck.com/1.2",
            "brokenlinkcheck.com",
        ),
        // Without a rendering engine a trailing product declares itself.
        (
            "Mozilla/5.0 (Windows NT; Windows NT 10.0; cs-CZ) WindowsPowerShell/5.1.26100.10248",
            "WindowsPowerShell",
        ),
    ];
    for (ua, expected) in expected_hits {
        assert_eq!(
            extract_ua_identity(ua).as_deref(),
            Some(expected),
            "extract_ua_identity failed for UA: {ua}"
        );
    }

    // Standard browsers must return None from BOTH extract_ua_identity and match_bot_from_ua.
    let standard_browsers = [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (iPad; CPU OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/132.0 Mobile/15E148 Safari/605.1.15",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (Linux; Android 14; SM-S918B Build/UP1A.231005.007) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/114.0.0.0",
        "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; Trident/6.0; en-US)",
        // Vendor and in-app browser tokens after the browser's own comments.
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 YaBrowser/26.10.0.0 Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 27_2_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) GSA/449.2.1027427929 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Linux; Android 9; STF-L09 Build/HUAWEISTF-L09; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/79.0.3945.79 Mobile Safari/537.36 [Pinterest/Android]",
        "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36 (Ecosia android@158.0.0.0)",
        // Platform-comment products and the `compatible; <browser>` convention.
        "Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10_6_3; en-us; Silk/1.0.146.3-Gen4_12000410) AppleWebKit/533.16 (KHTML, like Gecko) Version/5.0 Safari/533.16 Silk-Accelerated=true",
        "Mozilla/5.0 (compatible; Konqueror/4.4; Linux) KHTML/4.4.5 (like Gecko) Kubuntu",
        "Mozilla/5.0 (Linux; Android 6.0; CUBOT MAX) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/72.0.3626.121 Mobile Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.6422.60 Safari/537.36 Edge/12.246",
    ];
    for ua in standard_browsers {
        assert_eq!(
            extract_ua_identity(ua),
            None,
            "browser UA falsely produced identity: {ua}"
        );
        assert!(
            match_bot_from_ua(ua).is_none(),
            "browser UA falsely matched BOT_TAXONOMY: {ua}"
        );
    }

    // Empty, garbage, control chars, exploit probe URLs, and XSS payloads must be rejected.
    let rejected = [
        "",
        "   ",
        "Mozilla/5.0",
        "-",
        "12345",
        "http://victim.example/wp-admin/install.php?step=1",
        "https://shop.example/wp-login.php",
        "http://site.example/.env",
        "<script>alert(1)</script>",
        "<script>alert(1)</script>/1.0",
        "Mozilla/5.0 (compatible; <img src=x onerror=alert(1)>/1.0)",
        "javascript:alert(1)",
        "Bot\x00Name/1.0",
        "CleanBot/1.0\r\nX-Injected: true",
        "\x1b[31mRedBot/1.0",
    ];
    for ua in rejected {
        assert_eq!(
            extract_ua_identity(ua),
            None,
            "malicious/empty UA should be rejected: {ua:?}"
        );
    }
    assert!(is_bare_url_probe_ua(
        "http://victim.example/wp-admin/install.php?step=1"
    ));
    assert!(!is_bare_url_probe_ua("https://example.com/bot"));
    assert_eq!(
        bare_url_ua_host("http://www.victim.example/wp-admin/install.php?step=1").as_deref(),
        Some("victim.example")
    );

    // Overlong product token is truncated to at most 48 safe ASCII chars.
    let long_ua = "SuperLongCustomCrawlerProductIdentifierNameExceedingLimit/1.0";
    let truncated = extract_ua_identity(long_ua).expect("truncated identity");
    assert_eq!(truncated.len(), 48);
    assert!(
        truncated
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' '))
    );
}

#[test]
fn elevenlabs_crawler_and_bot_classify_separately() {
    let crawler = match_bot_from_ua(
        "Mozilla/5.0 (compatible; ElevenlabsCrawler/1.0; +https://elevenlabs.io/docs/bots)",
    )
    .expect("ElevenlabsCrawler must match taxonomy");
    assert_eq!(crawler.canonical_name, "ElevenlabsCrawler");
    assert_eq!(crawler.family, "elevenlabscrawler");
    assert_eq!(crawler.traffic_category, TrafficCategory::AiTraining);

    let assistant = match_bot_from_ua(
        "Mozilla/5.0 (compatible; ElevenlabsBot/1.0; +https://elevenlabs.io/docs/bots)",
    )
    .expect("ElevenlabsBot must match taxonomy");
    assert_eq!(assistant.canonical_name, "ElevenlabsBot");
    assert_eq!(assistant.family, "elevenlabsbot");
    assert_eq!(assistant.traffic_category, TrafficCategory::AiAssistant);

    let shap = match_bot_from_ua(
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ShapBot/0.1.0",
    )
    .expect("ShapBot must match taxonomy");
    assert_eq!(shap.canonical_name, "ShapBot");
    assert_eq!(shap.family, "shapbot");
    assert_eq!(shap.traffic_category, TrafficCategory::AiAssistant);
}

#[test]
fn as_host_accepts_rfc1123_digit_leading_and_punycode_urls_and_rejects_malformed_hosts() {
    assert_eq!(as_host("www.80legs.com", true), Some("80legs.com"));
    assert_eq!(as_host("360.cn", true), Some("360.cn"));
    assert_eq!(as_host("163.com", true), Some("163.com"));
    assert_eq!(as_host("example.xn--p1ai", true), Some("example.xn--p1ai"));
    assert_eq!(
        as_host("xn--bcher-kva.example", true),
        Some("xn--bcher-kva.example")
    );
    assert_eq!(as_host("Example.COM", false), Some("Example.COM"));
    assert_eq!(
        extract_ua_identity("Mozilla/5.0 (compatible; bot@example.COM)").as_deref(),
        Some("example.COM")
    );

    assert_eq!(
        extract_ua_identity(
            "Mozilla/5.0 (compatible; 008/0.83; http://www.80legs.com/webcrawler.html) Gecko/2008032620"
        )
        .as_deref(),
        Some("80legs.com")
    );
    assert_eq!(
        extract_ua_identity("Mozilla/5.0 (compatible; +https://360.cn/bot)").as_deref(),
        Some("360.cn")
    );
    assert_eq!(
        extract_ua_identity("Mozilla/5.0 (compatible; +https://163.com/)").as_deref(),
        Some("163.com")
    );
    assert_eq!(
        extract_ua_identity("Mozilla/5.0 (compatible; +https://example.xn--p1ai/)").as_deref(),
        Some("example.xn--p1ai")
    );
    assert_eq!(
        extract_ua_identity("Mozilla/5.0 (compatible; +https://xn--bcher-kva.example)").as_deref(),
        Some("xn--bcher-kva.example")
    );

    for rejected_url_host in [
        "1.2.3.4",
        "127.0.0.1",
        "[::1]",
        "[2001:db8::1]",
        "1.2ab",
        "1.xn--",
        "example.xn--",
        "1.xn---a",
        "1.xn--ab-",
        "-bad.com",
        "bad-.com",
        "foo.aäöö",
    ] {
        assert_eq!(
            as_host(rejected_url_host, true),
            None,
            "expected invalid URL host to be rejected: {rejected_url_host}"
        );
    }
    assert_eq!(as_host("1.7412.EU", false), None);

    for forged_ua in [
        "Mozlila/5.0 (Linux; Android 7.0; SM-G892A Bulid/NRD90M; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/60.0.3112.107 Moblie Safari/537.36",
        "Mozilla/5.0 (Linux; Android 7.0; SM-G892A Bulid/NRD90M; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/145.0.0.0 Moblie Safari/537.36",
    ] {
        assert_eq!(
            extract_ua_identity(forged_ua),
            None,
            "forged browser UA must not be extracted as a benign bot identity: {forged_ua}"
        );
    }
}

#[test]
fn adsbot_google_and_googleother_keep_non_search_crawler_flag_and_new_bots_match() {
    assert_eq!(BOT_TAXONOMY.len(), 144);
    for family in ["adsbot-google", "googleother"] {
        let def = lookup_bot_by_name(family).expect("expected Google non-search crawler");
        assert_eq!(def.traffic_category, TrafficCategory::SearchCrawler);
        assert!(
            !def.is_search_crawler,
            "{family} must preserve is_search_crawler == false"
        );
        assert!(def.verifiable_by_ip);
    }

    let expected_new = [
        (
            "OpenCode-User",
            "opencode-user",
            TrafficCategory::AiAssistant,
            "ai_assistants",
        ),
        (
            "KeenableBot",
            "keenablebot",
            TrafficCategory::AiAssistant,
            "ai_assistants",
        ),
        (
            "SERankingBacklinksBot",
            "serankingbacklinksbot",
            TrafficCategory::UtilityBot,
            "seo",
        ),
        (
            "SEOJuice-SearchBot",
            "seojuice-searchbot",
            TrafficCategory::UtilityBot,
            "seo",
        ),
        (
            "HubSpot Crawler",
            "hubspot-crawler",
            TrafficCategory::UtilityBot,
            "seo",
        ),
        (
            "CensysInspect",
            "censysinspect",
            TrafficCategory::UtilityBot,
            "monitors_webhooks",
        ),
        (
            "InternetMeasurement",
            "internetmeasurement",
            TrafficCategory::UtilityBot,
            "monitors_webhooks",
        ),
    ];
    for (name, family, cat, dir_cat) in expected_new {
        let def = lookup_bot_by_name(family).expect("new taxonomy bot present");
        assert_eq!(def.canonical_name, name);
        assert_eq!(def.traffic_category, cat);
        assert_eq!(def.directory_category, dir_cat);
        assert!(!def.verifiable_by_ip);
    }
}
