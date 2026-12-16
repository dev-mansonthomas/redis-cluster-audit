# redis-cluster-audit

[![CI](https://github.com/dev-mansonthomas/redis-cluster-audit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dev-mansonthomas/redis-cluster-audit/actions/workflows/ci.yml)

A read-only audit script for Redis OSS clusters. Connects to a Redis Cluster, collects performance and security data across all shards, and produces a self-contained HTML report.

Read-only by design: it requires a read-only user, and the only write it attempts is a self-expiring canary in its permission check — which a read-only user rejects. If that write unexpectedly succeeds, the key is removed immediately (UNLINK) and the audit aborts before doing anything else.

---

## What it audits

| Section | Details |
|---|---|
| **Recommendations** | Prioritised findings (CRITICAL → LOW) |
| **Cluster Topology** | Nodes, versions, roles, replicas, memory, ops/sec |
| **Performance Stats** | Hit ratio, evictions, bandwidth, commands processed |
| **Configuration** | timeout, maxclients, maxmemory, slowlog, TLS, AOF/RDB |
| **Memory** | Used/peak, limit, fragmentation ratio, MEMORY DOCTOR |
| **Latency** | Spikes per event type (LATENCY LATEST) and Redis's own diagnosis of them (LATENCY DOCTOR) |
| **Persistence & Snapshots** | Why snapshots stall Redis: fork() duration (ms and ms/GB), failed BGSAVE / AOF (writes rejected), copy-on-write and RAM headroom, snapshot frequency, AOF fsync stalls, replica full resyncs, THP, plus fork/AOF latency history and a host checklist |
| **Connection Analysis** | Connections per source IP, idle distribution, last command |
| **Slow Log** | Top slow commands across all shards |
| **Key Space** | Key count, TTL distribution, type distribution, keys expiring soon |
| **Big Keys** | Top N keys by memory (SCAN + MEMORY USAGE — never KEYS *) |
| **Security Audit** | ACL users (over-privileged, nopass), network exposure, TLS, ACL LOG |
| **Hot Keys** *(opt-in `--hotkeys`)* | Per-key CPU / network share via `HOTKEYS` tracking (Redis ≥ 8.6) |

Recommendations now also cover: `noeviction` on a capped cache, an app connecting as the `default` user, connection concentration on one IP, monolithic-String data models, high fragmentation, latency-monitor/spikes, AOF+RDB both enabled, hot keys, and Redis releases that are past (or close to) end of life.

---

## Prerequisites

| Tool | Min version |
|---|---|
| Homebrew (macOS) | required on macOS: [brew.sh](https://brew.sh) |
| bash | 5.x. macOS ships 3.2 as `/bin/bash`, so run `brew install bash`. The scripts use `#!/usr/bin/env bash` and refuse to run under bash < 5. |
| Python | 3.10+ |
| Docker Desktop | 4.x (local test fixture only) |
| redis-cli | 6.x (cluster init + `create_audit_user.sh`) |

**Audited Redis server versions**

| Version | Status |
|---|---|
| **6.2 and later** | Supported. Tested on 6.2.20 (Docker fixture) and 8.x. |
| 6.0 | Best effort: ACLs exist, so the read-only user works, but it is not tested. |
| Before 6.0 | Cannot be audited: there are no ACLs, hence no read-only user, and the audit stops at its write check. |

On 6.2 a few signals do not exist (for example `rdb_saves`, so the "snapshots too frequent" check is skipped); every check degrades silently when a field is missing. The audit also flags a Redis release that is past, or close to, its end of life (see `EOL_WARN_DAYS`; the dates come from the [Redis Open Source supported-versions table](https://redis.io/docs/latest/operate/oss_and_stack/install/version-mgmt/) and are embedded in `audit.py`).

---

## Installation

The entry scripts (`run_audit.sh`, `create_audit_user.sh`, `local-test/run.sh`) create a local `.venv` and install dependencies automatically on first run. To install manually (e.g. to run `python audit.py` directly):

```bash
python3 -m venv .venv && source .venv/bin/activate
```
```bash
pip install -r requirements.txt
```

---

## Quick start — local Docker (test fixture)

To exercise the tool against a throwaway cluster, in one command:

```bash
bash local-test/run.sh
```

This is the internal **test fixture**, not the audit entry point: it creates a `.venv`, starts a 3-shard Redis 6.2.20 cluster, provisions a read-only user, seeds bad-practice data, and runs the audit. It uses fixed test credentials and does **not** read `.env`. To audit a real server, use the root scripts below.

---

## Production usage — audit a real server

Three root scripts handle everything (each creates a `.venv` and installs deps on first run):

| Script | Purpose |
|---|---|
| `./create_audit_user.sh` | Provision the read-only audit user on every node (prompts for the password) |
| `./run_audit.sh` | Run the read-only audit → `report.html` |
| `./run_audit_hotkeys.sh [N]` | Read-only audit **plus** invasive HOTKEYS tracking (Redis ≥ 8.6) |

### Step 1 — Point `.env` at your nodes, then create the user

```bash
cp .env.example .env      # set REDIS_HOST_*/PORT_* (the node addresses)
```
```bash
./create_audit_user.sh    # prompts for the new password + admin credentials
```

`create_audit_user.sh` provisions the user on every cluster node (discovered via `CLUSTER NODES`, or the `REDIS_HOST_*` seeds for a non-cluster server), using `audit.py --print-acl-grants` as the single source of truth for the grants. No secret ever appears on a `redis-cli` command line, where `ps` would show it. The admin password is passed through `REDISCLI_AUTH`. The audit password is hashed locally and sent as `#<sha256>` on stdin. Usernames are limited to letters, digits, `.`, `_` and `-`.

To do it by hand instead, run this command and apply the printed `ACL SETUSER …` on each node:

```bash
python audit.py --print-acl audit_ro          # prompts for the password (hidden, asked twice)
printf '%s' "$PW" | python audit.py --print-acl audit_ro   # or pipe it on stdin
```

> **Upgrading an existing audit user?** The grant list now includes `+LATENCY|DOCTOR` (Redis's own latency diagnosis, shown in the *Latency* section). A user created before this change still works: the report notes the missing grant instead of failing. Add it on each node with `ACL SETUSER audit_ro +LATENCY|DOCTOR`, or re-run `./create_audit_user.sh`.

The printed line carries the password's SHA-256 (`on #<hash>`), never the plaintext. The password is never a command-line argument, so it stays out of your shell history and out of `ps`. The old form `--print-acl USER PASSWORD` is refused with exit code 2. Treat the hash as sensitive anyway: an unsalted SHA-256 of a weak password can be brute-forced.

### Step 2 — Finish configuring `.env`

```env
REDIS_HOST_1=<node-1-ip>
REDIS_PORT_1=6379
REDIS_HOST_2=<node-2-ip>
REDIS_PORT_2=6379
REDIS_HOST_3=<node-3-ip>
REDIS_PORT_3=6379

REDIS_USERNAME=audit_ro
REDIS_PASSWORD=YOUR_PASSWORD

# Keep false for production
REDIS_DOCKER_REMAP=false
```

### Step 3 — Run

```bash
./run_audit.sh
# → report.html
```

---

## Project structure

```
redis-cluster-audit/
├── audit.py                 ← the audit (produces report.html)
├── run_audit.sh             ← entry point: read-only audit
├── run_audit_hotkeys.sh     ← entry point: audit + invasive HOTKEYS (Redis ≥ 8.6)
├── create_audit_user.sh     ← provision the read-only user on every node
├── requirements.txt
├── .env.example             ← production config template
├── tests/                   ← unit tests (pytest, no server needed)
├── .github/workflows/ci.yml ← CI: pytest (Linux + macOS), ruff, shellcheck
├── local-test/
│   └── run.sh               ← Docker integration fixture (NOT the entry point)
├── docker/
│   ├── docker-compose.yml     ← 3-node Redis 6.2.20 cluster (default fixture)
│   ├── docker-compose-8.yml   ← 3-node Redis 8.10 cluster (--hotkeys fixture)
│   └── init-cluster.sh
└── seed/
    ├── seed.py                ← loads test data (big keys, slow logs, TTL mix)
    └── hotkey_load.py         ← concentrated load on one key (for --hotkeys)
```

---

## Configuration reference

| Variable | Default | Description |
|---|---|---|
| `REDIS_HOST_1/2/3` | 127.0.0.1 | Cluster node addresses |
| `REDIS_PORT_1/2/3` | 6777/6778/6779 | Cluster node ports |
| `REDIS_USERNAME` | — | ACL username (leave empty for default user) |
| `REDIS_PASSWORD` | — | Password (leave empty if none) |
| `BIG_KEY_TOP_N` | 30 | Number of big keys in the report |
| `SCAN_SAMPLE_SIZE` | 5000 | Keys scanned per shard for TTL/type analysis |
| `SCAN_MEMORY_SAMPLES` | 5 | `MEMORY USAGE` sampling depth (0 = exact O(N) walk — avoid on prod) |
| `SLOWLOG_MAX_ENTRIES` | 25 | Slow log entries fetched per node |
| `CONN_PER_IP_WARN` | 200 | Warn when one source IP holds more than this many connections |
| `FORK_WARN_MS` / `FORK_HIGH_MS` | 100 / 500 | `fork()` time (ms) from which a snapshot stall is flagged MEDIUM / HIGH |
| `MEM_HEADROOM_WARN_PCT` | 60 | Warn when `maxmemory` (or used memory) exceeds this % of RAM while persistence is on — no room for copy-on-write |
| `SNAPSHOT_MIN_INTERVAL_S` | 300 | Warn when RDB snapshots average more often than this (seconds) |
| `EOL_WARN_DAYS` | 180 | Warn when a Redis release reaches its end of life within this many days (past end of life is always HIGH) |
| `REDIS_DOCKER_REMAP` | false | Enable only for the local Docker fixture on Mac |

---

## Optional — precise hot-key detection (Redis ≥ 8.6)

By default the audit is fully read-only and infers hot keys from the slow log. On Redis 8.6+ you can opt into **precise** per-key CPU/network tracking via the built-in `HOTKEYS` command:

```bash
./run_audit_hotkeys.sh 10   # track for 10 seconds per node
```

> ⚠️ This mode is **invasive**: it runs `HOTKEYS START/STOP/RESET`, which mutates the server's tracking state, and it needs a user permitted to run `HOTKEYS` (grant `+HOTKEYS` — `create_audit_user.sh` offers to do this). It is off by default — the standard audit never runs it. Nodes older than 8.6 are skipped automatically.

**Try it locally** against a throwaway Redis 8.10 cluster — this spins up the fixture, generates load on one key, then runs the HOTKEYS audit so the report's *Hot Keys* section is populated:

```bash
bash local-test/run.sh --hotkeys 10   # 10 = tracking seconds (default 10)
```

## Common findings

**`timeout=0`** — idle connections never close. They accumulate until `maxclients` is reached, at which point Redis refuses new connections. Fix:
```
CONFIG SET timeout 300
CONFIG SET tcp-keepalive 60
```

**`maxmemory=0`** — no memory cap. A memory leak or data burst will OOM-kill the process.

**Default user `nopass`** — any client can connect without authentication.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `ERROR: Cannot connect` | Check `REDIS_HOST_*`/`REDIS_PORT_*` and that the audit user exists on every node (`./create_audit_user.sh`). For the **local fixture** only, `REDIS_DOCKER_REMAP=true` is required. |
| `STOP — the Redis user has WRITE access` | You pointed the audit at a write-capable user. Use a read-only user (`./create_audit_user.sh`). The canary write is removed immediately. |
| `pip: externally-managed-environment` (macOS/Homebrew) | Use the entry scripts (they create a `.venv`), or install inside a venv: `python3 -m venv .venv && source .venv/bin/activate`. |
| `Cannot connect to the Docker daemon` | Start Docker Desktop before `local-test/run.sh`. |
| `ERROR: bash >= 5 required` | macOS: `brew install bash`, then open a new terminal (`bash --version` should print 5.x). |
| `redis-cli: command not found` | `brew install redis` (needed for the local fixture and `create_audit_user.sh`). |
| Port `6777/6778/6779` already in use | A previous fixture is still up: `docker compose -f docker/docker-compose.yml down && docker compose -f docker/docker-compose-8.yml down`. |
| `--hotkeys` shows "Redis < 8.6 — skipped" | HOTKEYS needs Redis ≥ 8.6; the default local fixture is 6.2.20 — use `local-test/run.sh --hotkeys` (Redis 8.10) or a real 8.6+ server. |

---

## Running the tests

The unit tests use fake Redis clients, so no live server or Docker is needed:

```bash
pip install -r requirements-dev.txt
pytest
```

`requirements-dev.txt` pins the dev tools (`ruff`, `PyYAML`), so your machine and CI run the same versions.

---

## Continuous integration

GitHub Actions (`.github/workflows/ci.yml`) runs on every pull request to `main` and every push to `main`. It needs no Redis server and no Docker:

| Check | What it runs |
|---|---|
| `test (ubuntu-latest, 3.10)` | `pytest -rs` on the oldest supported Python |
| `test (ubuntu-latest, 3.14)` | `pytest -rs` on the latest stable Python |
| `test (macos-latest, 3.14)` | `pytest -rs` with Homebrew bash 5, as on a Mac. Also checks that the stock `/bin/bash` 3.2 is refused. |
| `lint` | `ruff check .` and `shellcheck` on every tracked `*.sh` |

In CI a skipped test fails the run (`CI_FORBID_SKIPS=1`), so a missing tool can't pass as green. To reproduce CI locally:

```bash
CI_FORBID_SKIPS=1 python -m pytest -rs
```
```bash
ruff check . && git ls-files -z -- '*.sh' | xargs -0 shellcheck
```

The Docker fixture (`local-test/run.sh`) is not run in CI. Run it locally before changes that touch the audit's Redis calls.

Optional: to block merges on a red build, open the repository on GitHub, go to **Settings → Branches → Add branch protection rule** for `main`, enable **Require status checks to pass**, and select the four checks above.

---

## License

GNU Lesser General Public License v3.0 — see [LICENSE](LICENSE).
