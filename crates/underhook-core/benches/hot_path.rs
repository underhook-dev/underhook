use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use underhook_core::presets::{Mode, Preset};
use underhook_core::{ProtectInput, UnderhookEngine};

struct CountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn build_input(ua: &str, extra: &[(&str, &str)]) -> ProtectInput {
    let mut headers = HashMap::new();
    headers.insert("User-Agent".to_string(), ua.to_string());
    headers.insert(
        "Accept".to_string(),
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_string(),
    );
    headers.insert("Accept-Language".to_string(), "en-US,en;q=0.9".to_string());
    headers.insert(
        "Accept-Encoding".to_string(),
        "gzip, deflate, br, zstd".to_string(),
    );
    headers.insert("Sec-Fetch-Site".to_string(), "none".to_string());
    headers.insert("Sec-Fetch-Mode".to_string(), "navigate".to_string());
    headers.insert("Sec-Fetch-Dest".to_string(), "document".to_string());
    headers.insert(
        "Sec-CH-UA".to_string(),
        "\"Google Chrome\";v=\"159\", \"Chromium\";v=\"159\"".to_string(),
    );
    headers.insert("Sec-CH-UA-Mobile".to_string(), "?0".to_string());
    headers.insert("Sec-CH-UA-Platform".to_string(), "\"macOS\"".to_string());
    headers.insert("X-Forwarded-Proto".to_string(), "https".to_string());
    for (k, v) in extra {
        headers.insert((*k).to_string(), (*v).to_string());
    }
    ProtectInput {
        method: "GET".to_string(),
        path: "/articles/benchmark-hot-path".to_string(),
        tier: "page".to_string(),
        client_ip: Some("203.0.113.42".to_string()),
        now_ms: 1_798_000_000_000,
        headers,
        ..ProtectInput::default()
    }
}

fn bench_case(name: &str, engine: &UnderhookEngine, input: &ProtectInput, iters: usize) {
    // Warm up caches / OnceLocks.
    for _ in 0..200 {
        black_box(engine.evaluate_stateless(black_box(input)));
    }
    ALLOC_COUNT.store(0, Ordering::Relaxed);
    ALLOC_BYTES.store(0, Ordering::Relaxed);

    let mut samples_ns = Vec::with_capacity(iters);
    let total_t0 = Instant::now();
    for _ in 0..iters {
        let t0 = Instant::now();
        let dec = engine.evaluate_stateless(black_box(input));
        black_box(dec);
        samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let total_ns = total_t0.elapsed().as_nanos() as f64;
    let allocs = ALLOC_COUNT.load(Ordering::Relaxed);
    let bytes = ALLOC_BYTES.load(Ordering::Relaxed);
    samples_ns.sort_unstable();
    let p50 = samples_ns[iters / 2];
    let p95 = samples_ns[(iters * 95) / 100];
    let p99 = samples_ns[(iters * 99) / 100];
    let mean_ns = total_ns / iters as f64;
    println!(
        "{name:<28} mean={mean_ns:8.1} ns  p50={p50:6} ns  p95={p95:6} ns  p99={p99:6} ns  allocs/op={:.1}  bytes/op={:.0}",
        allocs as f64 / iters as f64,
        bytes as f64 / iters as f64,
    );
}

fn main() {
    let engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    let chrome_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
    let clean_human = build_input(chrome_ua, &[]);
    let googlebot = build_input(
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        &[],
    );
    let headless = build_input(
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/159.0.0.0 Safari/537.36",
        &[],
    );
    let scout_like = build_input(chrome_ua, &[("Accept-Encoding", "gzip")]);

    println!("=== underhook-core hot_path benchmark (10,000 iters) ===");
    bench_case("clean_human_chrome", &engine, &clean_human, 10_000);
    bench_case("googlebot_ua", &engine, &googlebot, 10_000);
    bench_case("headless_chrome", &engine, &headless, 10_000);
    bench_case("scout_like_gzip_only", &engine, &scout_like, 10_000);
}
