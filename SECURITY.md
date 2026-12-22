# Security Policy

## Reporting a Vulnerability

Do not open public GitHub issues for security vulnerabilities.

Please [report a vulnerability privately on GitHub](https://github.com/underhook-dev/underhook/security/advisories/new) and include the following details.

- Affected component (`underhook-core`, `underhook-gateway`, `underhook-proxy`, `@underhook/sdk`, or `underhook-wasm`) and version.
- Minimal reproduction steps or failing request trace.
- Expected security boundary and observed behavior.

We coordinate disclosure with the reporter once a fix is available.

## Scope

In scope for this repository:

- Incorrect [IP and network range parsing](crates/underhook-core/src/ip.rs) in `underhook-core`
- Incorrect [client IP selection](crates/underhook-gateway/src/proxy.rs) or [path normalization](crates/underhook-gateway/src/routes.rs) in `underhook-gateway`, the HTTP library shared by the SDK and reverse proxy
- Signature verification bugs in RFC 9421 Web Bot Auth, signed intelligence feeds, PoW clearances, or Ed25519/HMAC browser tokens
- Request smuggling, header injection, or SSRF bugs in `underhook-proxy` or `@underhook/sdk` adapters
- Denial-of-service bugs (unbounded memory growth, panics, or algorithmic complexity bugs on untrusted HTTP input)

Out of scope:

- Vulnerabilities in customer origin applications behind Underhook
- Reports requiring attacker control of trusted edge headers when `trust_edge_headers` is explicitly enabled without `trusted_proxies`
