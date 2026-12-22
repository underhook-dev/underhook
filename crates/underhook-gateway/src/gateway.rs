use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use underhook_core::admission::AdmissionPool;
use underhook_core::ip::{CidrPrefix, parse_ip};
use underhook_core::presets::{Conclusion, Mode, UnderhookConfig, build_enrichment_headers};
use underhook_core::signal::hash_bucket_key as core_hash_bucket_key;
use underhook_core::{ProtectInput, UnderhookEngine};

use crate::config::{GatewayConfig, MAX_ROUTINE_ALLOW_SAMPLE_RATE};
use crate::first_party::{
    FirstPartyState, RelayTransportFacts, complete_first_party_post as fp_complete_post,
    derive_ref_id, maybe_handle_first_party_route,
};
use crate::proxy::{
    allow_proxy_headers, check_browser_signal_verified, detect_effective_https, format_ipv4_or_v6,
    is_debug_key_authorized, resolve_trusted_client_ip, scrub_and_normalize_headers,
};
use crate::response::{
    ShadowL3Outcome, build_blocked_action, build_public_response_headers, build_telemetry_event,
    evaluate_live_pre_html_l3_gate, evaluate_shadow_pre_html_l3_gate,
    is_routine_clean_human_allow_sdk, maybe_build_pow_challenge_action,
    should_sample_routine_telemetry,
};
use crate::routes::match_route;
use crate::shields::AuthShieldState;
use crate::types::{
    AuthOutcome, AuthShieldVerdict, BodyReadOutcome, FleetBucketSpec, HttpAction, RawHttpRequest,
    RecheckContext, StatelessEvalResult,
};

#[derive(Debug)]
struct SharedState {
    first_party: FirstPartyState,
    auth_shield: AuthShieldState,
    next_slot_token: u64,
    slot_leases: HashMap<u64, AdmissionPool>,
}

impl SharedState {
    fn new() -> Self {
        Self {
            first_party: FirstPartyState::default(),
            auth_shield: AuthShieldState::new(10_000),
            next_slot_token: 1,
            slot_leases: HashMap::new(),
        }
    }

    fn alloc_slot_token(&mut self, pool: AdmissionPool) -> u64 {
        let token = self.next_slot_token;
        self.next_slot_token = self.next_slot_token.wrapping_add(1).max(1);
        self.slot_leases.insert(token, pool);
        token
    }

    fn take_slot_token(&mut self, token: u64) -> Option<AdmissionPool> {
        self.slot_leases.remove(&token)
    }
}

/// Sans-I/O HTTP gateway wrapping a shared `Arc<Mutex<UnderhookEngine>>`.
/// Safe to share across threads (Axum, Tower) and fork per wrapper/middleware with independent configs.
#[derive(Clone)]
pub struct Gateway {
    pub(crate) engine: Arc<Mutex<UnderhookEngine>>,
    shared: Arc<Mutex<SharedState>>,
    config: GatewayConfig,
    compiled_core: UnderhookConfig,
    trusted_proxies: Vec<CidrPrefix>,
    force_disable_proxy_headers: bool,
}

impl Gateway {
    pub fn new(config: GatewayConfig) -> Result<Self, String> {
        let (trusted_proxies, force_disable_proxy_headers) = config.parse_trusted_proxies(true)?;
        config.validate_expected_tenant_tag()?;
        let compiled_core = config.compile_underhook_config();
        let engine = Arc::new(Mutex::new(UnderhookEngine::new(compiled_core.clone())));
        Ok(Self {
            engine,
            shared: Arc::new(Mutex::new(SharedState::new())),
            config,
            compiled_core,
            trusted_proxies,
            force_disable_proxy_headers,
        })
    }

    /// Infallible constructor for Tower's builder API: skips malformed CIDRs and forces
    /// `trust_proxy_headers = false` if a non-empty `trusted_proxies` list yields zero valid CIDRs.
    pub fn new_infallible(config: GatewayConfig) -> Self {
        let (trusted_proxies, force_disable_proxy_headers) = config
            .parse_trusted_proxies(false)
            .unwrap_or_else(|_| (Vec::new(), true));
        let compiled_core = config.compile_underhook_config();
        let engine = Arc::new(Mutex::new(UnderhookEngine::new(compiled_core.clone())));
        Self {
            engine,
            shared: Arc::new(Mutex::new(SharedState::new())),
            config,
            compiled_core,
            trusted_proxies,
            force_disable_proxy_headers,
        }
    }

    /// Wrap an existing `Arc<Mutex<UnderhookEngine>>` with an independent `GatewayConfig`
    /// (zero mutation of parent engine config).
    pub fn with_shared_engine(
        engine: Arc<Mutex<UnderhookEngine>>,
        config: GatewayConfig,
        strict_proxies: bool,
    ) -> Result<Self, String> {
        let (trusted_proxies, force_disable_proxy_headers) =
            config.parse_trusted_proxies(strict_proxies)?;
        config.validate_expected_tenant_tag()?;
        let compiled_core = config.compile_underhook_config();
        if let Some(tag) = compiled_core.expected_tenant_tag.as_deref() {
            let mut guard = match engine.lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    engine.clear_poison();
                    poisoned.into_inner()
                }
            };
            guard.pin_expected_tenant_tag(tag)?;
        }
        Ok(Self {
            engine,
            shared: Arc::new(Mutex::new(SharedState::new())),
            config,
            compiled_core,
            trusted_proxies,
            force_disable_proxy_headers,
        })
    }

    /// Fork a sibling `Gateway` sharing the underlying engine, buckets, slots, intelligence,
    /// replay caches, and auth shields while applying an independent `GatewayConfig`.
    pub fn fork(&self, config: GatewayConfig) -> Result<Self, String> {
        let (trusted_proxies, force_disable_proxy_headers) = config.parse_trusted_proxies(true)?;
        config.validate_expected_tenant_tag()?;
        let compiled_core = config.compile_underhook_config();
        if let Some(tag) = compiled_core.expected_tenant_tag.as_deref() {
            self.lock_engine().pin_expected_tenant_tag(tag)?;
        }
        Ok(Self {
            engine: Arc::clone(&self.engine),
            shared: Arc::clone(&self.shared),
            config,
            compiled_core,
            trusted_proxies,
            force_disable_proxy_headers,
        })
    }

    pub fn config(&self) -> &GatewayConfig {
        &self.config
    }

    pub fn engine(&self) -> &Arc<Mutex<UnderhookEngine>> {
        &self.engine
    }

    pub(crate) fn lock_engine(&self) -> std::sync::MutexGuard<'_, UnderhookEngine> {
        match self.engine.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                self.engine.clear_poison();
                poisoned.into_inner()
            }
        }
    }

    fn lock_shared(&self) -> std::sync::MutexGuard<'_, SharedState> {
        match self.shared.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                self.shared.clear_poison();
                poisoned.into_inner()
            }
        }
    }

    pub fn release_slot(&self, slot_token: u64) {
        let pool = {
            let mut shared = self.lock_shared();
            shared.take_slot_token(slot_token)
        };
        if let Some(pool) = pool {
            let mut engine = self.lock_engine();
            engine.release_slot(pool);
        }
    }

    pub fn check_auth_shield(
        &self,
        peer_ip: Option<&str>,
        raw_headers: &[(String, String)],
        now_ms: i64,
        key_check_cost: Option<f64>,
    ) -> AuthShieldVerdict {
        let parsed_peer = peer_ip.and_then(parse_ip);
        let allow_proxy = allow_proxy_headers(
            &self.config,
            &self.trusted_proxies,
            self.force_disable_proxy_headers,
            parsed_peer,
        );
        let norm = scrub_and_normalize_headers(&self.config, raw_headers, allow_proxy, None);
        let trusted_ip = resolve_trusted_client_ip(
            &self.config,
            &self.trusted_proxies,
            &norm,
            None,
            parsed_peer,
            allow_proxy,
        );
        let mut shared = self.lock_shared();
        shared.auth_shield.check(
            self.config.auth_shield.as_ref(),
            self.config.process_share,
            raw_headers,
            &norm,
            allow_proxy,
            &self.config.proxy.extra_verified_bot_headers,
            trusted_ip,
            now_ms,
            key_check_cost,
        )
    }

    pub fn record_auth_outcome(&self, shield_key: &str, outcome: AuthOutcome, now_ms: i64) {
        let mut shared = self.lock_shared();
        shared.auth_shield.record_outcome(
            self.config.auth_shield.as_ref(),
            shield_key,
            outcome,
            now_ms,
        );
    }

    pub fn complete_first_party_post(
        &self,
        req: &RawHttpRequest,
        outcome: &BodyReadOutcome,
    ) -> HttpAction {
        let ref_id = derive_ref_id(&req.entropy_hex, req.now_ms);
        let parsed_peer = req.peer_ip.as_deref().and_then(parse_ip);
        let allow_proxy = allow_proxy_headers(
            &self.config,
            &self.trusted_proxies,
            self.force_disable_proxy_headers,
            parsed_peer,
        );
        let norm = scrub_and_normalize_headers(
            &self.config,
            &req.headers,
            allow_proxy,
            req.host.as_deref(),
        );
        let resolved_ip = resolve_trusted_client_ip(
            &self.config,
            &self.trusted_proxies,
            &norm,
            req.overrides.client_ip.as_deref(),
            parsed_peer,
            allow_proxy,
        )
        .map(format_ipv4_or_v6);
        let effective_https = detect_effective_https(req.is_tls, &norm, allow_proxy);
        let mut shared = self.lock_shared();
        fp_complete_post(
            &self.config.first_party,
            &mut shared.first_party,
            req,
            &norm,
            resolved_ip.as_deref(),
            effective_https,
            outcome,
            &ref_id,
        )
    }

    pub fn handle_request(&self, req: &RawHttpRequest) -> HttpAction {
        self.evaluate_internal(req, false).action
    }

    /// Stateless evaluation for distributed external rate-limit stores (Valkey / Redis / D1).
    /// Returns `{ action: HttpAction, bucket_specs }` with fleet-wide un-divided allowances.
    pub fn evaluate_stateless(&self, req: &RawHttpRequest) -> StatelessEvalResult {
        self.evaluate_internal(req, true)
    }

    fn evaluate_internal(
        &self,
        req: &RawHttpRequest,
        stateless_external: bool,
    ) -> StatelessEvalResult {
        let ref_id = derive_ref_id(&req.entropy_hex, req.now_ms);
        let parsed_peer = req.peer_ip.as_deref().and_then(parse_ip);
        let allow_proxy = allow_proxy_headers(
            &self.config,
            &self.trusted_proxies,
            self.force_disable_proxy_headers,
            parsed_peer,
        );

        // Merge preserved headers from FastAPI `RecheckContext` when re-evaluating a route dependency.
        let merged_headers: Vec<(String, String)>;
        let active_raw_headers: &[(String, String)] =
            if let Some(rc) = &req.overrides.recheck_context {
                let mut combined = req.headers.clone();
                for (k, v) in &rc.preserved_headers {
                    if !combined.iter().any(|(ek, _)| ek.eq_ignore_ascii_case(k)) {
                        combined.push((k.clone(), v.clone()));
                    }
                }
                merged_headers = combined;
                &merged_headers
            } else {
                &req.headers
            };

        let debug_authorized = req
            .overrides
            .recheck_context
            .as_ref()
            .map(|rc| rc.debug_authorized)
            .unwrap_or_else(|| {
                is_debug_key_authorized(
                    active_raw_headers,
                    self.config.response.debug_key.as_deref(),
                )
            });

        let norm = scrub_and_normalize_headers(
            &self.config,
            active_raw_headers,
            allow_proxy,
            req.host.as_deref(),
        );
        let override_ip = req.overrides.client_ip.as_deref().or_else(|| {
            req.overrides
                .recheck_context
                .as_ref()
                .and_then(|rc| rc.client_ip.as_deref())
        });
        let resolved_ip = resolve_trusted_client_ip(
            &self.config,
            &self.trusted_proxies,
            &norm,
            override_ip,
            parsed_peer,
            allow_proxy,
        )
        .map(format_ipv4_or_v6);
        let effective_https = detect_effective_https(req.is_tls, &norm, allow_proxy);
        let trust_edge = allow_proxy && self.config.effective_trust_edge_headers();
        let has_cf_ray = norm.map.get("cf-ray").is_some_and(|v| !v.trim().is_empty());
        let edge_trusted = trust_edge && (!self.config.proxy.require_edge_ray || has_cf_ray);
        let proxy_headers_trusted = trust_edge
            && !(self.config.proxy.edge_provider
                == Some(underhook_core::presets::EdgeProvider::Cloudflare)
                && self.config.proxy.require_edge_ray
                && !has_cf_ray);
        let explicit_is_plain_http = if req.is_tls == Some(false) {
            Some(true)
        } else {
            None
        };

        // 1. Intercept `/_uh/*` first-party proxy endpoints before routing or classification.
        let relay_transport = {
            let ua_str = norm.map.get("user-agent").map(String::as_str).unwrap_or("");
            let visitor_ja4 = req
                .runtime
                .ja4
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    underhook_core::facts::resolve_trusted_ja4(
                        &norm.map,
                        edge_trusted,
                        self.config.proxy.edge_provider,
                    )
                });
            let visitor_h2_pseudo = req
                .runtime
                .h2_pseudo_order
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    underhook_core::facts::resolve_trusted_h2_pseudo_order(
                        &norm.map,
                        edge_trusted,
                        self.config.proxy.edge_provider,
                    )
                });
            let wire_order_drift = req.runtime.wire_header_order_drift
                || self
                    .lock_engine()
                    .has_wire_header_order_drift(resolved_ip.as_deref(), ua_str);
            let visitor_plain_http = underhook_core::facts::is_actual_plain_http_transport(
                &norm.map,
                proxy_headers_trusted,
                self.config.proxy.edge_provider,
                explicit_is_plain_http,
            );
            RelayTransportFacts {
                visitor_accept_encoding: norm.map.get("accept-encoding").cloned(),
                visitor_ja4,
                visitor_h2_pseudo,
                wire_order_drift,
                visitor_plain_http,
            }
        };
        if let Some(fp_action) = maybe_handle_first_party_route(
            &self.config.first_party,
            req,
            &norm,
            resolved_ip.as_deref(),
            effective_https,
            relay_transport,
            &ref_id,
        ) {
            return StatelessEvalResult {
                action: fp_action,
                bucket_specs: Vec::new(),
            };
        }

        // 2. Route matching with hard fail-closed malformed/traversal & sitemap precedence.
        let route_match = match_route(&self.config.routes, &req.raw_path_and_query, &req.method);
        let request_host = req
            .host
            .as_deref()
            .or_else(|| norm.map.get("host").map(String::as_str))
            .and_then(underhook_core::normalize_policy_host);
        let raw_sitemap_matched = self.config.sitemap_protection.is_enabled()
            && underhook_core::sitemap::matches_sitemap_path(
                &route_match.raw_pathname,
                &self.config.sitemap_protection,
            );
        let canonical_sitemap_matched = !raw_sitemap_matched
            && self.config.sitemap_protection.is_enabled()
            && route_match.canonical_path.as_deref().is_some_and(|p| {
                underhook_core::sitemap::matches_sitemap_path(p, &self.config.sitemap_protection)
            });
        let (remote_raw_sitemap_matched, remote_canonical_sitemap_matched) = if !raw_sitemap_matched
            && !canonical_sitemap_matched
        {
            let engine = self.lock_engine();
            let raw_hit = engine
                .matches_remote_host_sitemap(request_host.as_deref(), &route_match.raw_pathname);
            let canon_hit = !raw_hit
                && route_match.canonical_path.as_deref().is_some_and(|p| {
                    engine.matches_remote_host_sitemap(request_host.as_deref(), p)
                });
            (raw_hit, canon_hit)
        } else {
            (false, false)
        };
        let sitemap_matched = raw_sitemap_matched
            || canonical_sitemap_matched
            || remote_raw_sitemap_matched
            || remote_canonical_sitemap_matched;

        if !route_match.malformed
            && !sitemap_matched
            && (route_match.exempt || req.overrides.exempt)
        {
            return StatelessEvalResult {
                action: HttpAction::Exempt {
                    strip_request_headers: norm.strip_names,
                },
                bucket_specs: Vec::new(),
            };
        }

        let effective_mode = req.overrides.mode_override.unwrap_or(self.config.mode);
        let eval_path = route_match
            .canonical_path
            .as_deref()
            .unwrap_or(&route_match.raw_pathname);
        let core_path = if raw_sitemap_matched || remote_raw_sitemap_matched {
            route_match.raw_pathname.as_str()
        } else {
            eval_path
        };
        let tier = if route_match.malformed {
            self.config.routes.malformed_tier.clone()
        } else {
            req.overrides
                .tier
                .clone()
                .or(route_match.tier)
                .unwrap_or_else(|| self.config.routes.default_tier.clone())
        };
        let cost = req
            .overrides
            .cost
            .filter(|c| c.is_finite() && *c >= 0.0)
            .unwrap_or(1.0);

        let browser_signal_verified = req.runtime.browser_signal_verified
            || check_browser_signal_verified(
                &self.config,
                &norm,
                resolved_ip.as_deref(),
                req.now_ms,
            );
        let is_recheck = req.overrides.recheck_context.is_some();
        let want_slot = self.config.acquire_slot
            && !is_recheck
            && req.overrides.external_bucket_denied.is_none();

        let protect_input = ProtectInput {
            method: req.method.clone(),
            path: core_path.to_string(),
            host: request_host.clone(),
            tier: tier.clone(),
            cost,
            authenticated: req.overrides.authenticated.unwrap_or(false),
            principal_id: req.overrides.principal_id.clone(),
            client_ip: resolved_ip.clone(),
            asn: req.runtime.asn,
            now_ms: req.now_ms,
            browser_signal_verified,
            web_bot_auth_agent: req.runtime.web_bot_auth_agent.clone(),
            acquire_slot: want_slot && !stateless_external,
            headers: norm.map.clone(),
            cloud_cidr_source: req.runtime.cloud_cidr_source.clone(),
            is_anonymizer: req.runtime.is_anonymizer,
            mode_override: req.overrides.mode_override,
            trust_edge_headers_override: Some(
                allow_proxy && self.config.effective_trust_edge_headers(),
            ),
            edge_provider_override: self.config.proxy.edge_provider,
            is_plain_http: explicit_is_plain_http,
            ja4: req.runtime.ja4.clone(),
            h2_pseudo_order: req.runtime.h2_pseudo_order.clone(),
            wire_header_order_hash: req
                .wire_header_order_preserved
                .then(|| crate::response::compute_stable_wire_header_order_hash(&req.headers))
                .flatten(),
            wire_header_order_drift: req.runtime.wire_header_order_drift,
            ..ProtectInput::default()
        };

        // 3. Evaluate through `underhook-core` (stateless external-store OR stateful local LRU).
        let (mut decision, mut fleet_specs, mut slot_token, engine_has_loaded_intelligence) =
            if let Some(ext_denied) = &req.overrides.external_bucket_denied {
                let engine = self.lock_engine();
                let loaded = engine.has_loaded_intelligence();
                let mut d =
                    engine.evaluate_stateless_with_config(&self.compiled_core, &protect_input);
                if d.conclusion == Conclusion::Allow && !d.bucket_keys.is_empty() {
                    d.conclusion = Conclusion::Throttle;
                    d.enforced_conclusion = match effective_mode {
                        Mode::Shadow => Conclusion::Allow,
                        Mode::Live => Conclusion::Throttle,
                    };
                    d.allowed = d.enforced_conclusion == Conclusion::Allow;
                    d.retry_after_seconds = ext_denied.retry_after_ms.div_ceil(1000).max(1) as u32;
                    d.remaining = Some(0);
                    if !d.reasons.iter().any(|r| r == &ext_denied.reason) {
                        d.reasons.push(ext_denied.reason.clone());
                    }
                    d.enrichment_headers = build_enrichment_headers(
                        d.conclusion,
                        effective_mode,
                        d.client_kind,
                        d.risk_score,
                        d.bot_name.as_deref(),
                        d.reasons.last().map(String::as_str),
                    );
                }
                (d, Vec::new(), None, loaded)
            } else if stateless_external {
                let (d, raw_specs, loaded) = {
                    let mut engine = self.lock_engine();
                    let loaded = engine.has_loaded_intelligence();
                    let (mut d, raw_specs) = engine
                        .evaluate_stateless_with_fleet_specs(&self.compiled_core, &protect_input);
                    // Acquire concurrency admission slot when `want_slot` is true and policy passed
                    // (never shed authenticated-exempt requests).
                    let is_shed_exempt = d.reasons.iter().any(|r| r == "authenticated_exempt");
                    if want_slot
                        && !is_shed_exempt
                        && d.conclusion == Conclusion::Allow
                        && let Some(pool) = d.pool
                    {
                        let is_live = effective_mode == Mode::Live;
                        if engine.try_acquire_slot_with_config(
                            &self.compiled_core.admission,
                            pool,
                            is_live,
                        ) {
                            d.slot_acquired = is_live;
                        } else {
                            d.conclusion = Conclusion::Shed;
                            d.enforced_conclusion = if is_live {
                                Conclusion::Shed
                            } else {
                                Conclusion::Allow
                            };
                            d.allowed = !is_live;
                            d.risk_score = d.risk_score.max(50);
                            d.retry_after_seconds =
                                self.compiled_core.admission.retry_after_seconds.max(1);
                            d.reasons.push("admission_pool_saturated".to_string());
                            d.enrichment_headers = build_enrichment_headers(
                                d.conclusion,
                                effective_mode,
                                d.client_kind,
                                d.risk_score,
                                d.bot_name.as_deref(),
                                Some("admission_pool_saturated"),
                            );
                        }
                    }
                    (d, raw_specs, loaded)
                };
                let st = if d.slot_acquired {
                    d.pool.map(|p| self.lock_shared().alloc_slot_token(p))
                } else {
                    None
                };
                let specs = if d.conclusion == Conclusion::Allow {
                    raw_specs
                        .into_iter()
                        .map(|(key, spec, reason)| FleetBucketSpec { key, spec, reason })
                        .collect()
                } else {
                    Vec::new()
                };
                (d, specs, st, loaded)
            } else {
                let (d, loaded) = {
                    let mut engine = self.lock_engine();
                    let loaded = engine.has_loaded_intelligence();
                    (
                        engine.protect_with_config(&self.compiled_core, &protect_input),
                        loaded,
                    )
                };
                let st = if d.slot_acquired {
                    d.pool.map(|p| self.lock_shared().alloc_slot_token(p))
                } else {
                    None
                };
                (d, Vec::new(), st, loaded)
            };

        // 4. Apply optional `routes.malformed_tier == "block_403"` obeying Shadow mode
        //    (preserving sitemap-protection stealth status & reason when Step 0 already decided).
        if route_match.malformed
            && self.config.routes.malformed_tier == "block_403"
            && !(decision.conclusion == Conclusion::Deny
                && decision.reasons.iter().any(|r| {
                    matches!(
                        r.as_str(),
                        "policy_sitemap_protection" | "policy_local_bot_block"
                    )
                }))
        {
            decision.conclusion = Conclusion::Deny;
            decision.enforced_conclusion = match effective_mode {
                Mode::Shadow => Conclusion::Allow,
                Mode::Live => Conclusion::Deny,
            };
            decision.allowed = decision.enforced_conclusion == Conclusion::Allow;
            if !decision.reasons.iter().any(|r| r == "malformed_path") {
                decision.reasons.push("malformed_path".to_string());
            }
            decision.enrichment_headers = build_enrichment_headers(
                decision.conclusion,
                effective_mode,
                decision.client_kind,
                decision.risk_score,
                decision.bot_name.as_deref(),
                decision.reasons.last().map(String::as_str),
            );
            fleet_specs.clear();
        }

        // 5. Live pre-HTML L3 gate (runs before generic blocks/PoW for hosting_scraper / challenge_l3).
        if let Some(l3_action) = evaluate_live_pre_html_l3_gate(
            &self.config,
            req,
            &norm,
            &decision,
            &tier,
            eval_path,
            resolved_ip.as_deref(),
            effective_https,
            &ref_id,
            debug_authorized,
        ) {
            if let Some(t) = slot_token.take() {
                self.release_slot(t);
            }
            return StatelessEvalResult {
                action: l3_action,
                bucket_specs: Vec::new(),
            };
        }

        // 6. Enforced deny / throttle / shed / challenge responses.
        if !decision.allowed || decision.enforced_conclusion != Conclusion::Allow {
            if let Some(t) = slot_token.take() {
                self.release_slot(t);
            }
            if let Some(pow_action) = maybe_build_pow_challenge_action(
                &self.config,
                req,
                &norm,
                &decision,
                &tier,
                eval_path,
                resolved_ip.as_deref(),
                &ref_id,
                debug_authorized,
            ) {
                return StatelessEvalResult {
                    action: pow_action,
                    bucket_specs: Vec::new(),
                };
            }
            return StatelessEvalResult {
                action: build_blocked_action(
                    &self.config,
                    req,
                    &norm,
                    decision,
                    &tier,
                    eval_path,
                    resolved_ip.as_deref(),
                    &ref_id,
                    debug_authorized,
                    Vec::new(),
                ),
                bucket_specs: Vec::new(),
            };
        }

        // 7. Forward action (allowed or Shadow mode).
        let mut add_request_headers = Vec::new();
        if self.config.response.stamp_request_headers {
            add_request_headers.push(("X-Underhook-Ref".to_string(), ref_id.clone()));
            for (k, v) in &decision.enrichment_headers {
                add_request_headers.push((k.clone(), v.clone()));
            }
        }
        let add_response_headers = build_public_response_headers(
            &decision,
            &ref_id,
            debug_authorized,
            self.config.response.stamp_response_headers,
        );
        let shadow_l3_hdr = self
            .config
            .first_party
            .shadow_l3_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let shadow_l3_outcome = if (effective_mode == Mode::Shadow
            || !self.config.first_party.pre_html_l3_gate)
            && shadow_l3_hdr.is_some()
        {
            evaluate_shadow_pre_html_l3_gate(&self.config, req, &norm, &decision)
        } else {
            None
        };
        if let (Some(outcome), Some(hdr)) = (shadow_l3_outcome, shadow_l3_hdr) {
            let val = match outcome {
                ShadowL3Outcome::WouldChallenge => "would_challenge",
                ShadowL3Outcome::WouldDeny => "would_deny",
            };
            add_request_headers.push((hdr.to_string(), val.to_string()));
        }

        let mut telemetry = build_telemetry_event(
            &self.config,
            req,
            &norm,
            &decision,
            &tier,
            eval_path,
            resolved_ip.as_deref(),
            &ref_id,
            None,
        );
        if let Some(outcome) = shadow_l3_outcome {
            telemetry.conclusion = match outcome {
                ShadowL3Outcome::WouldChallenge => Conclusion::Challenge,
                ShadowL3Outcome::WouldDeny => Conclusion::Deny,
            };
            telemetry.enforced_conclusion = Conclusion::Allow;
            if !telemetry.reasons.iter().any(|r| r == "l3_gate_shadow") {
                telemetry.reasons.push("l3_gate_shadow".to_string());
            }
            if outcome == ShadowL3Outcome::WouldDeny
                && !telemetry
                    .reasons
                    .iter()
                    .any(|r| r == "l3_gate_invalid_token")
            {
                telemetry.reasons.push("l3_gate_invalid_token".to_string());
            }
        }
        if decision.enforced_conclusion == Conclusion::Allow
            && let Some(sc) = decision.shadow_policy_conclusion
            && (sc == Conclusion::Deny || telemetry.conclusion == Conclusion::Allow)
        {
            telemetry.conclusion = sc;
            telemetry.enforced_conclusion = Conclusion::Allow;
        }
        let configured_sample_rate = self.config.effective_routine_allow_sample_rate();
        let is_routine = is_routine_clean_human_allow_sdk(
            &self.config,
            req,
            &norm,
            &decision,
            &telemetry,
            eval_path,
            resolved_ip.as_deref(),
            route_match.malformed,
            debug_authorized,
            engine_has_loaded_intelligence,
        );
        let (telemetry_event, recheck_sampled_in, recheck_sample_rate) =
            if !is_routine || configured_sample_rate == 1 {
                telemetry.sample_rate = 1;
                (Some(telemetry), true, 1)
            } else if let Some(rc) = &req.overrides.recheck_context {
                let eff_rate = rc
                    .telemetry_sample_rate
                    .clamp(1, MAX_ROUTINE_ALLOW_SAMPLE_RATE);
                if rc.telemetry_sampled_in {
                    telemetry.sample_rate = eff_rate;
                    (Some(telemetry), true, eff_rate)
                } else {
                    (None, false, eff_rate)
                }
            } else if should_sample_routine_telemetry(
                &req.entropy_hex,
                &ref_id,
                req.now_ms,
                eval_path,
                resolved_ip.as_deref(),
                configured_sample_rate,
            ) {
                telemetry.sample_rate = configured_sample_rate;
                (Some(telemetry), true, configured_sample_rate)
            } else {
                (None, false, configured_sample_rate)
            };
        let recheck_context = Some(RecheckContext {
            preserved_headers: norm.preserved_for_recheck,
            client_ip: resolved_ip,
            debug_authorized,
            base_tier: tier,
            base_cost: cost,
            telemetry_sampled_in: recheck_sampled_in,
            telemetry_sample_rate: recheck_sample_rate,
        });

        StatelessEvalResult {
            action: HttpAction::Forward {
                strip_request_headers: norm.strip_names,
                add_request_headers,
                add_response_headers,
                debug_cache_guard: debug_authorized,
                decision,
                slot_token,
                ref_id,
                telemetry_event,
                recheck_context,
            },
            bucket_specs: fleet_specs,
        }
    }
}

pub fn hash_bucket_key(secret: &[u8], namespace: &str, subject: &str, tier: &str) -> String {
    core_hash_bucket_key(secret, namespace, subject, tier)
}
