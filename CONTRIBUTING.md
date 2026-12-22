# Contributing a crawler

Check the [directory](CRAWLERS.md) first. For a new crawler, link the operator's documentation and explain whether it collects training data, indexes search results or fetches pages at a user's request.

1. Edit the [Rust registry](crates/underhook-core/src/taxonomy/registry.rs). Give each distinct purpose its own stable family ID.
2. Add a positive example and a nearby name that should stay allowed in [taxonomy tests](crates/underhook-core/src/taxonomy/tests.rs). Use synthetic requests and remove any personal data.
3. Run `cargo run -p underhook-core --example directory` to refresh the directory and SDK keys.
4. Run `cargo test --workspace --locked`, `bun install`, `bun run build`, and `bun test`. Include the regenerated files in the pull request.

For security reports, follow [SECURITY.md](SECURITY.md).
