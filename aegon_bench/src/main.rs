//! akd_compat_bench — drive facebook/akd through the same workload our
//! aegon_lookup_bench runs, emitting a JSON in the same schema so the
//! existing plot scripts (plot_lookup.py) can ingest it side-by-side
//! with our regime-coloured curves.
//!
//! Mapping of operations:
//!   aegon                          | facebook/akd
//!   ------------------------------ | ----------------------------------
//!   publish_two_layer              | Directory::publish
//!   lookup_value                   | Directory::lookup
//!   lookup_history                 | Directory::key_history (Complete)
//!   audit_invariance               | Directory::audit(prev, prev+1)
//!
//! akd has no separate `lookup_label` (the lookup proof already binds
//! label↔value); we copy the `lookup` numbers into `server_lookup_label_*`
//! so plot panels still render. Same for `label_history` — akd's
//! key_history is the single object.
//!
//! Backend: AsyncMySqlDatabase (vendored from
//! facebook-akd/examples/src/mysql_demo/) — the same MySQL backend
//! Meta's WhatsApp Key Transparency deployment uses. Single-process
//! AKD library calls; MySQL is on a separate host.

mod mysql_backend;

use std::sync::Arc;
use std::time::{Duration, Instant};

use akd::append_only_zks::AzksParallelismConfig;
use akd::ecvrf::HardCodedAkdVRF;
use akd::storage::manager::StorageManager;
use akd::{AkdLabel, AkdValue, Directory};
use akd_core::verify::history::HistoryParams;
use akd_core::WhatsAppV1Configuration;
use clap::Parser;
use mysql_backend::AsyncMySqlDatabase;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::Serialize;
use serde_json::Value;

type Config = WhatsAppV1Configuration;
type Db = StorageManager<AsyncMySqlDatabase>;
type Vrf = HardCodedAkdVRF;
type Dir = Directory<Config, AsyncMySqlDatabase, Vrf>;

#[derive(Parser, Debug, Clone)]
#[command(name = "akd_compat_bench")]
struct Args {
    /// log2 of the "true" keyspace size (small=20, medium=26, large=32).
    #[arg(long)]
    true_log_capacity: u32,

    /// Comma-separated fill targets, percentages of true capacity.
    #[arg(long, value_delimiter = ',', default_value = "1,30,60,90")]
    fill_percents: Vec<u32>,

    /// Preload publish batch size used when climbing levels.
    #[arg(long, default_value_t = 1048576)]
    publish_batch_size: usize,

    /// Comma-separated batch sizes for the per-level publish_bench.
    #[arg(long, value_delimiter = ',', default_value = "2,4,8,16,32,64")]
    publish_batch_sizes: Vec<usize>,

    /// Samples per publish_batch_size.
    #[arg(long, default_value_t = 3)]
    publish_samples_per_batch: usize,

    /// Random lookup samples per level.
    #[arg(long, default_value_t = 100)]
    samples_per_level: usize,

    /// Single-epoch audit samples per level.
    #[arg(long, default_value_t = 100)]
    audit_samples: usize,

    /// Concurrency points for the throughput sweep.
    #[arg(long, value_delimiter = ',', default_value = "1,4,16,64,256,512,1024")]
    throughput_concurrencies: Vec<usize>,

    /// Throughput sweep window per concurrency point.
    #[arg(long, default_value_t = 20)]
    throughput_window_secs: u64,

    /// Throughput sweep warmup per concurrency point.
    #[arg(long, default_value_t = 3)]
    throughput_warmup_secs: u64,

    /// "value" or "history" — which op the throughput sweep hammers.
    #[arg(long, default_value = "value")]
    throughput_lookup_kind: String,

    /// Deterministic label/value generator seed.
    #[arg(long, default_value_t = 1)]
    prefill_seed: u64,

    /// Output JSON path.
    #[arg(long, default_value = "/tmp/akd-compat-lookup-bench.json")]
    output: String,

    /// MySQL host.
    #[arg(long, default_value = "127.0.0.1")]
    mysql_host: String,

    /// MySQL port.
    #[arg(long, default_value_t = 8001)]
    mysql_port: u16,

    /// MySQL database name.
    #[arg(long, default_value = "default")]
    mysql_db: String,

    /// MySQL user.
    #[arg(long, default_value = "root")]
    mysql_user: String,

    /// MySQL password.
    #[arg(long, default_value = "example")]
    mysql_password: String,

    /// MySQL tunable multi-row insert depth (akd's `multirow_size`).
    #[arg(long, default_value_t = 100)]
    mysql_insert_depth: usize,

    /// Drop existing AKD tables before starting (so each run starts clean).
    #[arg(long)]
    reset: bool,
}

fn label_of(idx: u64) -> AkdLabel {
    AkdLabel(format!("user-{idx:020}").into_bytes())
}

fn value_of(idx: u64, version: u32) -> AkdValue {
    AkdValue(format!("val-{idx}-v{version}").into_bytes())
}

fn proof_bytes<T: serde::Serialize>(p: &T) -> usize {
    bincode::serialize(p).map(|v| v.len()).unwrap_or(0)
}

async fn build_directory(args: &Args) -> Dir {
    let database = AsyncMySqlDatabase::new(
        args.mysql_host.clone(),
        args.mysql_db.clone(),
        Some(args.mysql_user.clone()),
        Some(args.mysql_password.clone()),
        Some(args.mysql_port),
        args.mysql_insert_depth,
    )
    .await
    .expect("AsyncMySqlDatabase::new failed");

    if args.reset {
        eprintln!("--reset: dropping existing AKD tables");
        database
            .delete_data()
            .await
            .expect("delete_data failed");
    }

    let vrf = HardCodedAkdVRF {};
    let db = StorageManager::new(
        database,
        Some(Duration::from_secs(10 * 60)),
        None,
        Some(Duration::from_secs(15)),
    );
    Directory::<Config, _, _>::new(db, vrf, AzksParallelismConfig::default())
        .await
        .expect("Directory::new failed")
}

async fn publish_range(dir: &Dir, start_idx: u64, end_idx: u64, batch_size: usize) -> u64 {
    let mut total_ms = 0u64;
    let mut idx = start_idx;
    while idx < end_idx {
        let n = std::cmp::min(batch_size as u64, end_idx - idx);
        let mut updates: Vec<(AkdLabel, AkdValue)> = Vec::with_capacity(n as usize);
        for i in idx..(idx + n) {
            updates.push((label_of(i), value_of(i, 0)));
        }
        let t0 = Instant::now();
        dir.publish(updates).await.expect("publish failed");
        let elapsed = t0.elapsed().as_millis() as u64;
        total_ms += elapsed;
        eprintln!("  published {} labels ({}..{}) in {} ms", n, idx, idx + n, elapsed);
        idx += n;
    }
    total_ms
}

#[derive(Serialize)]
struct LookupSample {
    sample_idx: usize,
    label_idx: u64,
    server_lookup_label_ns: u64,
    server_lookup_value_ns: u64,
    server_lookup_history_ns: u64,
    server_lookup_label_history_ns: u64,
    client_lookup_label_ns: u64,
    client_lookup_value_ns: u64,
    client_lookup_history_ns: u64,
    client_lookup_label_history_ns: u64,
    history_entries: u64,
    label_lookup_data_bytes: u64,
    label_lookup_proof_bytes: u64,
    label_lookup_total_bytes: u64,
    value_lookup_data_bytes: u64,
    value_lookup_proof_bytes: u64,
    value_lookup_total_bytes: u64,
    value_history_lookup_data_bytes: u64,
    value_history_lookup_proof_bytes: u64,
    value_history_lookup_total_bytes: u64,
    label_history_lookup_data_bytes: u64,
    label_history_lookup_proof_bytes: u64,
    label_history_lookup_total_bytes: u64,
    label_slot_bytes: u64,
    label_response_wire_bytes: u64,
    value_response_wire_bytes: u64,
    history_response_wire_bytes: u64,
    label_history_response_wire_bytes: u64,
}

#[derive(Serialize)]
struct AuditSample {
    sample_idx: usize,
    prev_epoch: u64,
    next_epoch: u64,
    server_fetch_ns: u64,
    audit_invariance_ns: u64,
    audit_proof_bytes: u64,
}

#[derive(Serialize)]
struct ConcSample {
    concurrency: usize,
    n_requests: u64,
    errors: u64,
    window_s: f64,
    qps: f64,
    latency_ms_p50: f64,
    latency_ms_p90: f64,
    latency_ms_p99: f64,
}

#[derive(Serialize)]
struct PublishBatchSample {
    batch_size: usize,
    samples_ms: Vec<f64>,
    fastest_ms: f64,
    slowest_ms: f64,
    median_ms: f64,
    mean_ms: f64,
    index_commitment_bytes: u64,
    value_commitment_bytes: u64,
    rand_index_commitment_bytes: u64,
    rand_value_commitment_bytes: u64,
    total_commit_bytes: u64,
}

fn pct(mut v: Vec<f64>, p: f64) -> f64 {
    if v.is_empty() { return 0.0; }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let i = ((p / 100.0) * (v.len() as f64 - 1.0)).round() as usize;
    v[i.min(v.len() - 1)]
}

async fn sample_lookups(dir: &Dir, total_labels: u64, n_samples: usize, seed: u64) -> Vec<LookupSample> {
    let mut samples = Vec::with_capacity(n_samples);
    let mut rng = StdRng::seed_from_u64(seed);
    for s in 0..n_samples {
        let label_idx = rng.random_range(0..total_labels);
        let label = label_of(label_idx);

        let t = Instant::now();
        let (lookup_proof, _) = dir.lookup(label.clone()).await.expect("lookup failed");
        let value_ns = t.elapsed().as_nanos() as u64;
        let value_proof_bytes = proof_bytes(&lookup_proof) as u64;

        let t = Instant::now();
        let (history_proof, _) = dir.key_history(&label, HistoryParams::Complete).await.expect("key_history failed");
        let history_ns = t.elapsed().as_nanos() as u64;
        let history_proof_bytes = proof_bytes(&history_proof) as u64;
        let history_entries = history_proof.update_proofs.len() as u64;

        samples.push(LookupSample {
            sample_idx: s,
            label_idx,
            server_lookup_label_ns: value_ns,
            server_lookup_value_ns: value_ns,
            server_lookup_history_ns: history_ns,
            server_lookup_label_history_ns: history_ns,
            client_lookup_label_ns: value_ns,
            client_lookup_value_ns: value_ns,
            client_lookup_history_ns: history_ns,
            client_lookup_label_history_ns: history_ns,
            history_entries,
            label_lookup_data_bytes: 0,
            label_lookup_proof_bytes: value_proof_bytes,
            label_lookup_total_bytes: value_proof_bytes,
            value_lookup_data_bytes: lookup_proof.value.0.len() as u64,
            value_lookup_proof_bytes: value_proof_bytes,
            value_lookup_total_bytes: value_proof_bytes + lookup_proof.value.0.len() as u64,
            value_history_lookup_data_bytes: 0,
            value_history_lookup_proof_bytes: history_proof_bytes,
            value_history_lookup_total_bytes: history_proof_bytes,
            label_history_lookup_data_bytes: 0,
            label_history_lookup_proof_bytes: history_proof_bytes,
            label_history_lookup_total_bytes: history_proof_bytes,
            label_slot_bytes: 0,
            label_response_wire_bytes: value_proof_bytes,
            value_response_wire_bytes: value_proof_bytes + lookup_proof.value.0.len() as u64,
            history_response_wire_bytes: history_proof_bytes,
            label_history_response_wire_bytes: history_proof_bytes,
        });
    }
    samples
}

async fn sample_audits(dir: &Dir, current_epoch: u64, n_samples: usize) -> Vec<AuditSample> {
    let mut samples = Vec::with_capacity(n_samples);
    if current_epoch == 0 { return samples; }
    let prev = current_epoch - 1;
    for s in 0..n_samples {
        let t = Instant::now();
        let proof = dir.audit(prev, prev + 1).await.expect("audit failed");
        let ns = t.elapsed().as_nanos() as u64;
        let bytes = proof_bytes(&proof) as u64;
        samples.push(AuditSample {
            sample_idx: s,
            prev_epoch: prev,
            next_epoch: prev + 1,
            server_fetch_ns: 0,
            audit_invariance_ns: ns,
            audit_proof_bytes: bytes,
        });
    }
    samples
}

async fn publish_bench(dir: &Dir, batch_sizes: &[usize], samples_per: usize, next_idx: &mut u64) -> Vec<PublishBatchSample> {
    let mut out = Vec::new();
    for &bs in batch_sizes {
        let mut sample_ms = Vec::with_capacity(samples_per);
        for _ in 0..samples_per {
            let mut updates: Vec<(AkdLabel, AkdValue)> = Vec::with_capacity(bs);
            for i in 0..bs as u64 {
                updates.push((label_of(*next_idx + i), value_of(*next_idx + i, 0)));
            }
            let t = Instant::now();
            dir.publish(updates).await.expect("publish failed");
            let ms = t.elapsed().as_secs_f64() * 1000.0;
            sample_ms.push(ms);
            *next_idx += bs as u64;
        }
        let fastest = sample_ms.iter().cloned().fold(f64::INFINITY, f64::min);
        let slowest = sample_ms.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let mean = sample_ms.iter().sum::<f64>() / (sample_ms.len() as f64);
        let median = pct(sample_ms.clone(), 50.0);
        out.push(PublishBatchSample {
            batch_size: bs,
            samples_ms: sample_ms,
            fastest_ms: fastest,
            slowest_ms: slowest,
            median_ms: median,
            mean_ms: mean,
            index_commitment_bytes: 0,
            value_commitment_bytes: 0,
            rand_index_commitment_bytes: 0,
            rand_value_commitment_bytes: 0,
            total_commit_bytes: 32, // EpochHash is 32 bytes
        });
        eprintln!("  publish_bench: batch={} samples={} median={:.1}ms", bs, samples_per, median);
    }
    out
}

async fn throughput_sweep(dir: Arc<Dir>, total_labels: u64, concurrencies: &[usize], window: Duration, warmup: Duration, kind: &str) -> Vec<ConcSample> {
    let mut out = Vec::with_capacity(concurrencies.len());
    for &c in concurrencies {
        eprintln!("  throughput_sweep: kind={} concurrency={} window={}s warmup={}s", kind, c, window.as_secs(), warmup.as_secs());

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let count = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let errors = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let latencies_us = Arc::new(std::sync::Mutex::new(Vec::<u64>::with_capacity(c * 1000)));

        let mut tasks = Vec::with_capacity(c);
        for tid in 0..c {
            let dir = Arc::clone(&dir);
            let stop = Arc::clone(&stop);
            let count = Arc::clone(&count);
            let errors = Arc::clone(&errors);
            let latencies_us = Arc::clone(&latencies_us);
            let kind = kind.to_string();
            tasks.push(tokio::spawn(async move {
                let mut local_lat = Vec::with_capacity(2048);
                let mut rng = StdRng::seed_from_u64((tid as u64).wrapping_add(0x42));
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let label_idx = rng.random_range(0..total_labels);
                    let label = label_of(label_idx);
                    let t = Instant::now();
                    let ok = match kind.as_str() {
                        "history" => dir.key_history(&label, HistoryParams::Complete).await.is_ok(),
                        _ => dir.lookup(label).await.is_ok(),
                    };
                    let elapsed_us = t.elapsed().as_micros() as u64;
                    if ok {
                        local_lat.push(elapsed_us);
                        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    } else {
                        errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                let mut g = latencies_us.lock().unwrap();
                g.extend(local_lat);
            }));
        }

        // warmup
        tokio::time::sleep(warmup).await;
        count.store(0, std::sync::atomic::Ordering::Relaxed);
        errors.store(0, std::sync::atomic::Ordering::Relaxed);
        { let mut g = latencies_us.lock().unwrap(); g.clear(); }

        let measure_t0 = Instant::now();
        tokio::time::sleep(window).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for t in tasks { let _ = t.await; }
        let elapsed = measure_t0.elapsed().as_secs_f64();

        let n = count.load(std::sync::atomic::Ordering::Relaxed);
        let e = errors.load(std::sync::atomic::Ordering::Relaxed);
        let lat_us = std::mem::take(&mut *latencies_us.lock().unwrap());
        let lat_ms: Vec<f64> = lat_us.into_iter().map(|u| (u as f64) / 1000.0).collect();
        let p50 = pct(lat_ms.clone(), 50.0);
        let p90 = pct(lat_ms.clone(), 90.0);
        let p99 = pct(lat_ms.clone(), 99.0);
        let qps = (n as f64) / elapsed;
        eprintln!("    qps={:.0}  n={}  errs={}  p50={:.1}ms  p90={:.1}ms  p99={:.1}ms", qps, n, e, p50, p90, p99);

        out.push(ConcSample {
            concurrency: c,
            n_requests: n,
            errors: e,
            window_s: elapsed,
            qps,
            latency_ms_p50: p50,
            latency_ms_p90: p90,
            latency_ms_p99: p99,
        });
    }
    out
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let args = Args::parse();
    eprintln!(
        "akd_compat_bench: true_log_capacity={} fills={:?} backend=AsyncMySqlDatabase ({}:{}/{}) config=WhatsAppV1",
        args.true_log_capacity, args.fill_percents, args.mysql_host, args.mysql_port, args.mysql_db,
    );

    let true_cap: u64 = 1u64 << args.true_log_capacity;
    let preload_counts: Vec<u64> = args.fill_percents.iter().map(|p| ((*p as u64) * true_cap) / 100).collect();

    let setup_t = Instant::now();
    let dir = Arc::new(build_directory(&args).await);
    let setup_ms = setup_t.elapsed().as_millis() as u64;
    eprintln!("setup: {} ms", setup_ms);

    let mut levels = Vec::new();
    let mut current: u64 = 0;
    let mut current_epoch: u64 = 0;
    for (level_idx, &target) in preload_counts.iter().enumerate() {
        eprintln!("--- level {}/{}: target={} (current={}) ---", level_idx + 1, preload_counts.len(), target, current);
        let preload_ms = if target > current {
            let ms = publish_range(&dir, current, target, args.publish_batch_size).await;
            // each publish_range invocation does ceil((end-start)/batch_size) publishes; track epoch
            let n_pubs = ((target - current) + args.publish_batch_size as u64 - 1) / args.publish_batch_size as u64;
            current_epoch += n_pubs;
            current = target;
            ms
        } else { 0 };

        let lookup_samples = sample_lookups(&dir, current.max(1), args.samples_per_level, args.prefill_seed.wrapping_add(level_idx as u64)).await;
        let audit_samples_v = sample_audits(&dir, current_epoch, args.audit_samples).await;
        let mut next_idx = current;
        let publish_bench_v = publish_bench(&dir, &args.publish_batch_sizes, args.publish_samples_per_batch, &mut next_idx).await;
        // publish_bench did publishes too — bump current + epoch
        let pb_pubs: u64 = args.publish_batch_sizes.iter().sum::<usize>() as u64 * args.publish_samples_per_batch as u64;
        current_epoch += (args.publish_batch_sizes.len() * args.publish_samples_per_batch) as u64;
        current += pb_pubs;

        let conc = throughput_sweep(
            Arc::clone(&dir),
            current.max(1),
            &args.throughput_concurrencies,
            Duration::from_secs(args.throughput_window_secs),
            Duration::from_secs(args.throughput_warmup_secs),
            &args.throughput_lookup_kind,
        ).await;

        levels.push(serde_json::json!({
            "preload_count": target,
            "current_count_after_topup": current,
            "preload_publish_ms_total": preload_ms,
            "rss_kb": rss_kb(),
            "lookup": { "sample_count": lookup_samples.len(), "samples": lookup_samples },
            "publish_bench": { "batches": publish_bench_v },
            "audit": { "samples": audit_samples_v },
            "concurrency_sweep": { "lookup_kind": args.throughput_lookup_kind.clone(), "samples": conc },
        }));
    }

    let out: Value = serde_json::json!({
        "params": {
            "mode": "akd-mysql",
            "n_shards": 1,
            "log_n_shards": 0,
            "shard_log_capacity": args.true_log_capacity,
            "true_log_capacity": args.true_log_capacity,
            "kzh_k": 0,
            "private": true,
            "samples_per_level": args.samples_per_level,
            "publish_batch_size": args.publish_batch_size,
            "publish_batch_sizes": args.publish_batch_sizes,
            "publish_samples_per_batch": args.publish_samples_per_batch,
            "audit_samples": args.audit_samples,
            "initial_prefill_count": 0,
            "prefill_seed": args.prefill_seed,
            "endpoints": Vec::<String>::new(),
            "preload_counts": preload_counts,
            "fill_percents": args.fill_percents,
        },
        "setup_ms": setup_ms,
        "initial_prefill_ms": 0,
        "levels": levels,
    });

    std::fs::write(&args.output, serde_json::to_vec_pretty(&out).unwrap()).expect("write output");
    eprintln!("wrote {}", args.output);
}

fn rss_kb() -> u64 {
    use std::fs::read_to_string;
    let s = read_to_string("/proc/self/status").unwrap_or_default();
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(kb_str) = rest.split_whitespace().next() {
                return kb_str.parse().unwrap_or(0);
            }
        }
    }
    0
}
