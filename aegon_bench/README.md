# aegon_bench

Benchmark harness used to compare Facebook AKD against [aegon](https://github.com/alireza-shirzad/aegon) on the same hardware. Lives inside the AKD fork so it stays paired with the AKD version it builds against.

## What it measures

Per fill level (default `1,30,60,90` % of true keyspace):

- **publish_bench** — per-epoch publish latency at varying batch sizes
- **lookup** — server-side and client-side latency + proof bytes for `Directory::lookup` and `Directory::key_history` (recorded under aegon's four `lookup_{label,value,history,label_history}_*` field names; AKD only physically distinguishes lookup vs history, so the harness duplicates each into the label/value pair the aegon JSON shape expects)
- **audit** — `audit_verify` latency + audit proof bytes per epoch transition
- **throughput sweep** — sustained QPS vs concurrency under a closed-loop driver

Output is a single JSON whose shape matches aegon's lookup JSON, so aegon's plot scripts (`bench-results/plots/plot_lookup.py`) read it via the same `LevelStats` dataclass.

## Backend

The bench drives `AsyncMySqlDatabase` (vendored from `examples/src/mysql_demo/` into [src/mysql_backend/](src/mysql_backend) — `examples` is a binary crate so we can't depend on it as a library). Matches the production WhatsApp Key Transparency deployment, where AKD is backed by MySQL.

## Build

```
cargo build --release --bin akd_compat_bench
```

Builds from the workspace root. The bench depends on the workspace's `akd` and `akd_core` via path, so it tracks the AKD version it sits next to.

## Run

```
target/release/akd_compat_bench \
  --true-log-capacity 26 \
  --fill-percents 1,30,60,90 \
  --publish-batch-size 131072 \
  --publish-batch-sizes 64,128,256,512,1024,2048 \
  --samples-per-level 100 \
  --audit-samples 100 \
  --throughput-concurrencies 1,4,16,64,256,512,1024 \
  --mysql-host 127.0.0.1 \
  --mysql-port 3306 \
  --mysql-db default \
  --mysql-user akd \
  --mysql-password akdpw \
  --reset \
  --output bench.json
```

`--reset` drops the AKD tables before starting. `--true-log-capacity` is `log2(keyspace size)`: 22 = small, 26 = medium, 32 = large. See `--help` for the full flag set.

## MySQL prerequisite

A reachable MySQL server (8.x) with `akd` user granted on the target database:

```sql
CREATE USER 'akd'@'%' IDENTIFIED BY 'akdpw';
GRANT ALL PRIVILEGES ON `default`.* TO 'akd'@'%';
```

Tuning we used for the cluster-scale runs (160 GB buffer pool, SSD-targeted IO):

```
--innodb-buffer-pool-size=160G
--innodb-flush-log-at-trx-commit=2
--sync-binlog=0
--innodb-redo-log-capacity=8G
--innodb-io-capacity=4000
--innodb-io-capacity-max=8000
--innodb-flush-method=O_DIRECT
--skip-log-bin
```
