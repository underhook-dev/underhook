//! Generate the public directory and SDK configuration keys from the shared registry.
use std::fmt::Write;
use std::path::Path;
use underhook_core::taxonomy::{all_bots, lookup_bot_by_name};

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut entries = all_bots().to_vec();
    entries.sort_by_key(|bot| bot.family);
    let mut markdown = String::from(
        "# Crawler directory\n\nUse a family ID in `block` to select one crawler. The `ai-training` group selects all rows marked AI Training. A name alone does not verify a crawler's identity.\n\n| Family ID | Crawler | Operator | Category |\n| --- | --- | --- | --- |\n",
    );
    let mut typescript = String::from(
        "// Generated from the Rust registry by the directory example.\nexport const crawlerIds: readonly string[] = `",
    );
    for bot in entries {
        assert_eq!(lookup_bot_by_name(bot.family).unwrap().family, bot.family);
        writeln!(typescript, "{}", bot.family).unwrap();
        writeln!(
            markdown,
            "| `{}` | {} | {} | {} |",
            bot.family,
            bot.canonical_name,
            bot.operator,
            bot.traffic_category.display_label()
        )
        .unwrap();
    }
    typescript.push_str("`\n  .trim()\n  .split(\"\\n\");\n");
    let check = std::env::args().nth(1).as_deref() == Some("--check");
    for (path, content) in [
        ("CRAWLERS.md", markdown),
        ("ts/src/crawlers.ts", typescript),
    ] {
        let dest = root.join(path);
        if check {
            assert!(
                std::fs::read_to_string(dest).is_ok_and(|s| s == content),
                "Regenerate {path} with cargo run -p underhook-core --example directory"
            );
        } else {
            std::fs::write(dest, content).unwrap();
        }
    }
}
