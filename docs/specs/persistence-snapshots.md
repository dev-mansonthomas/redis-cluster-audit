# Spec — Persistence & Snapshots section

**Status:** implemented (uncommitted) · **Branch:** `feat/persistence-snapshots` · **Date:** 2026-12-16

## Why

Snapshots (RDB `BGSAVE`, AOF rewrite, replica full-sync) `fork()` the process. The main thread is
blocked for the duration of the fork, memory can grow towards 2× under copy-on-write (COW), a failing
snapshot can make Redis refuse writes, and AOF fsync can stall behind a rewrite. Before this feature the
audit only echoed `save`/`appendonly` and two generic findings ("no persistence", "AOF + RDB both").
All the needed numbers were already collected (`INFO all`) but never analysed.

## Scope

Read-only. One new ACL grant, **`+LATENCY|DOCTOR`** (added to `READONLY_ACL_COMMANDS`, the single source for
`--print-acl`, `--print-acl-grants` and `create_audit_user.sh`); everything else (`INFO`, `CONFIG GET`,
`LATENCY LATEST/HISTORY`) was already granted. An audit user created **before** this change keeps working:
the report notes the missing grant (`ACL SETUSER <user> +LATENCY|DOCTOR`) instead of failing.
Per primary node: a report section + recommendations. Field names verified on a live Redis 8.8; every
field is optional (older servers lack some) — a missing field never raises and never produces a finding.

### LATENCY DOCTOR

Redis's own analysis of the recorded latency events (it even rates the fork rate in GB/s), kept **verbatim**
in a collapsible block per node in the **Latency** section; the Persistence section points to it when the
history table has fork/AOF rows. It is only requested when `LATENCY LATEST` has events (nothing to analyse
otherwise — no command sent). Reply formats captured on Redis 8.8: *monitor disabled* ("I'm sorry, Dave…") is
swallowed (the "monitor off" notes already cover it); *no events* never reaches the collector; *events* →
header + per-event lines + "I have a few advices for you". Errors: `NoPermissionError` → "not permitted"
note (once, listing nodes, with the exact grant command); other `ResponseError` → "unavailable".

### Signals

| Source | Fields |
|---|---|
| `INFO stats` | `latest_fork_usec`, `total_forks`, `sync_full`, `sync_partial_err` |
| `INFO persistence` | `rdb_last_bgsave_status`, `rdb_last_bgsave_time_sec`, `rdb_saves`, `rdb_saves_consecutive_failures`, `rdb_last_save_time`, `rdb_changes_since_last_save`, `rdb_last_cow_size`, `aof_last_cow_size`, `current_cow_peak`, `aof_enabled`, `aof_last_write_status`, `aof_last_bgrewrite_status`, `aof_delayed_fsync` |
| `INFO memory/server` | `used_memory`, `used_memory_rss`, `total_system_memory`, `maxmemory`, `uptime_in_seconds`, `connected_slaves` |
| `CONFIG GET` (new) | `stop-writes-on-bgsave-error`, `appendfsync`, `no-appendfsync-on-rewrite`, `repl-backlog-size`, `repl-diskless-sync`, `disable-thp` (+ existing `save`, `appendonly`, `maxmemory`) |
| `LATENCY HISTORY <event>` | only for `fork`, `aof-*`, `rdb-*` events present in `LATENCY LATEST` (monitor must be on) |

### Rules (aggregated across nodes; the detail names the affected nodes)

| # | Finding | Severity | Condition |
|---|---|---|---|
| P1 | Snapshot failing — writes rejected | CRITICAL | `rdb_last_bgsave_status != ok` **and** save rules set **and** `stop-writes-on-bgsave-error=yes` |
| P1b | Last RDB snapshot failed | HIGH | status `err` but writes not rejected (no save rules, or stop-writes `no`) |
| P2 | AOF write failing — writes rejected | CRITICAL | AOF on and `aof_last_write_status != ok` |
| P2b | Last AOF rewrite failed | HIGH | `aof_last_bgrewrite_status != ok` |
| P3 | Slow `fork()` | MEDIUM ≥ `FORK_WARN_MS` (100) · HIGH ≥ `FORK_HIGH_MS` (500) | `latest_fork_usec` (0 = no fork yet → ignored); shows ms/GB of RSS |
| P4 | Little RAM headroom for COW | MEDIUM ≥ `MEM_HEADROOM_WARN_PCT` (60 %) · HIGH ≥ 80 % | persistence active and `maxmemory` (else `used_memory`) ÷ `total_system_memory` |
| P5 | High COW observed | MEDIUM | max(`rdb_last_cow_size`, `aof_last_cow_size`, `current_cow_peak`) ÷ `used_memory` ≥ 25 % |
| P6 | Snapshots too frequent | MEDIUM | `uptime/rdb_saves` < `SNAPSHOT_MIN_INTERVAL_S` (300), only if ≥ 3 saves and uptime ≥ 30 min |
| P7 | Snapshot slower than shortest `save` interval | MEDIUM | `rdb_last_bgsave_time_sec` ≥ min(`save` seconds) → near-continuous child |
| P8 | AOF fsync delayed | MEDIUM | AOF on and `aof_delayed_fsync` > 0 (detail cites `appendfsync` / `no-appendfsync-on-rewrite`) |
| P9 | Replicas forced full resyncs | MEDIUM | `sync_full ≥ 3` and `sync_full − connected_slaves ≥ 2` (detail cites `repl-backlog-size`) |
| P10 | `disable-thp` is off | LOW | `CONFIG GET disable-thp` = `no` |

Caveat stated in P4's detail: `total_system_memory` is the host RAM Redis sees — inside a container the
cgroup limit may be lower.

### Report section "Persistence & Snapshots"

Per-node tables (RDB & fork · AOF & fsync · replication syncs), a fork/AOF latency-event history when the
monitor is on, and a static **host checklist** for what Redis cannot observe (`vm.overcommit_memory=1`,
THP, disk, swap, hypervisor).

## Non-goals

Any invasive command; replicas are not audited (the tool inspects primaries only).

## Test plan

Unit tests (`tests/test_persistence.py`) per rule fire / no-fire / missing-field, section rendering +
HTML escaping, `collect_config` new keys, `collect_latency_history`. Demo: the Docker fixture (6.2)
leaves one node with a failed `BGSAVE` (P1); slow-fork/COW/headroom thresholds are exercised against a
local cluster with the env overrides.

## Progress

- [x] Spec
- [x] Tests (red) → implementation (green) → ruff — `tests/test_persistence.py`, full suite + `ruff check` green
- [x] Fixture demo: `local-test/run.sh` (default mode, `seed.py` `SEED_DEMO_INCIDENTS=1`) records a latency spike on
      node 3 (LATENCY DOCTOR has a diagnosis to show) and, as the LAST seed step, leaves node 2 with a failed
      BGSAVE → P1 CRITICAL; verified end to end on Redis 6.2.20
- [x] LATENCY DOCTOR (`tests/test_latency_doctor.py`): grant, collector, Latency-section rendering, missing-grant note
- [x] Real-data E2E (local 3-primary cluster, ~400 MB on one node, latency monitor on, thresholds lowered by env):
      P3 fork (`latest_fork_usec` 17 451 µs → `17.5 ms (43 ms/GB)`), P4 headroom, `LATENCY HISTORY fork` row
- [x] README (audits table, config knobs)
- Not demonstrable live (unit-tested only): P2/P2b (AOF write/rewrite failure), P5 (needs heavy writes during a
  snapshot), P6/P7 (need hours of uptime / a slow disk), P8 (slow disk), P9 (replicas), P10 (`disable-thp no`)

`ms/GB` is shown only when RSS ≥ 256 MB (below that the fixed fork overhead dominates and the ratio is noise).
