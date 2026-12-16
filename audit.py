"""
Redis Cluster Audit Script
==========================

Usage:
    pip install -r requirements.txt
    cp .env.example .env          # fill in your credentials
    python audit.py               # produces report.html in the current directory

What this script audits (requires a read-only user — the only write attempted
is a self-expiring canary in the permission check below, which a read-only user
rejects, so a correctly-provisioned audit makes no changes to production):
    1.  Permission check     — exits if user has write access, prints ACL creation script.
    2.  Cluster topology     — shard list, roles, Redis version.
    3.  Configuration        — maxclients, timeout, tcp-keepalive, maxmemory, eviction,
                               slowlog thresholds, persistence, TLS.
    4.  Memory               — used/peak/fragmentation per shard, MEMORY DOCTOR.
    5.  Performance stats    — hit ratio, evictions, latency (LATENCY LATEST), bandwidth.
    6.  Connections          — CLIENT LIST: per source IP, idle distribution, last command.
    7.  Slow log             — top slow commands across all shards.
    8.  Key space            — DBSIZE per shard, TTL distribution, type distribution
                               (SCAN sample — never uses KEYS *).
    9.  Big keys             — top N keys by memory usage (MEMORY USAGE).
    10. Security audit       — ACL users (over-privileged, nopass, default user),
                               network exposure (bind, protected-mode, TLS),
                               ACL LOG (recent auth failures / permission denials).
    11. Recommendations      — auto-generated, severity-ranked.
"""

import argparse
import getpass
import hashlib
import html
import os
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import date, datetime, timezone

import redis
from dotenv import load_dotenv
from redis.cluster import ClusterNode, RedisCluster

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

load_dotenv()

STARTUP_NODES = [
    ClusterNode(os.getenv("REDIS_HOST_1", "127.0.0.1"), int(os.getenv("REDIS_PORT_1", "6777"))),
    ClusterNode(os.getenv("REDIS_HOST_2", "127.0.0.1"), int(os.getenv("REDIS_PORT_2", "6778"))),
    ClusterNode(os.getenv("REDIS_HOST_3", "127.0.0.1"), int(os.getenv("REDIS_PORT_3", "6779"))),
]
PASSWORD         = os.getenv("REDIS_PASSWORD") or None
USERNAME         = os.getenv("REDIS_USERNAME") or None
BIG_KEY_TOP_N    = int(os.getenv("BIG_KEY_TOP_N", "30"))
SCAN_SAMPLE_SIZE = int(os.getenv("SCAN_SAMPLE_SIZE", "5000"))
SLOWLOG_ENTRIES  = int(os.getenv("SLOWLOG_MAX_ENTRIES", "25"))
# MEMORY USAGE sampling depth. 0 = examine every element (exact but O(N) on the
# server) — avoid on production; a small sample gives a good estimate cheaply.
SCAN_MEMORY_SAMPLES = int(os.getenv("SCAN_MEMORY_SAMPLES", "5"))
# Warn when a single source IP holds more than this many connections (pool misconfig).
CONN_PER_IP_WARN = int(os.getenv("CONN_PER_IP_WARN", "200"))
# Persistence / snapshot thresholds (docs/specs/persistence-snapshots.md).
FORK_WARN_MS = int(os.getenv("FORK_WARN_MS", "100"))        # fork() blocks the main thread this long
FORK_HIGH_MS = int(os.getenv("FORK_HIGH_MS", "500"))
MEM_HEADROOM_WARN_PCT = int(os.getenv("MEM_HEADROOM_WARN_PCT", "60"))   # % of RAM used/capped
SNAPSHOT_MIN_INTERVAL_S = int(os.getenv("SNAPSHOT_MIN_INTERVAL_S", "300"))
EOL_WARN_DAYS = int(os.getenv("EOL_WARN_DAYS", "180"))      # warn this many days before a version's end of life
GIB = 1024 ** 3

# LOCAL DOCKER ONLY — maps internal Docker bridge IPs back to 127.0.0.1:port
# so MOVED redirects work from the Mac host. Set REDIS_DOCKER_REMAP=false for production.
_DOCKER_ADDR_REMAP = {
    ("172.29.0.10", 6777): ("127.0.0.1", 6777),
    ("172.29.0.11", 6778): ("127.0.0.1", 6778),
    ("172.29.0.12", 6779): ("127.0.0.1", 6779),
}
_USE_DOCKER_REMAP = os.getenv("REDIS_DOCKER_REMAP", "false").lower() == "true"

OUTPUT_FILE = "report.html"

# ---------------------------------------------------------------------------
# ACL script shown when the user has write access
# ---------------------------------------------------------------------------

# Single source of truth for the read-only audit user's command grants.
# run.sh provisions the user from this exact list via `audit.py --print-acl`,
# so the printed customer script and the local test setup can never drift.
READONLY_ACL_COMMANDS = [
    "+INFO", "+CONFIG|GET",
    "+SLOWLOG|GET", "+SLOWLOG|LEN",
    "+MEMORY|USAGE", "+MEMORY|DOCTOR", "+MEMORY|STATS",
    "+CLIENT|LIST",
    "+DBSIZE",
    "+CLUSTER|INFO", "+CLUSTER|NODES", "+CLUSTER|SLOTS",
    "+CLUSTER|SHARDS", "+CLUSTER|KEYSLOT", "+CLUSTER|MYID",
    "+SCAN", "+TYPE", "+TTL", "+OBJECT|ENCODING", "+OBJECT|IDLETIME",
    "+ACL|LIST", "+ACL|USERS", "+ACL|CAT", "+ACL|LOG",
    "+LATENCY|LATEST", "+LATENCY|HISTORY", "+LATENCY|DOCTOR",
    "+PING", "+READONLY", "+COMMAND",
]


def build_acl_grants() -> str:
    """The ACL rule tokens that follow `on >PASSWORD` — no password, so they are safe to pass as
    redis-cli argv (create_audit_user.sh applies them that way to avoid quoting/splitting bugs)."""
    return "~* &* nocommands " + " ".join(READONLY_ACL_COMMANDS)


def build_acl_setuser(user: str, password: str) -> str:
    """Build the `ACL SETUSER` line that grants exactly the read-only audit grants."""
    return f"ACL SETUSER {user} on >{password} {build_acl_grants()}"


# Same rule as create_audit_user.sh: the username ends up in a redis-cli command line, where
# whitespace or quotes would be parsed as extra ACL rules (e.g. `x nopass +@all`).
_SAFE_USERNAME = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._-]*")


def is_safe_username(user: str) -> bool:
    return _SAFE_USERNAME.fullmatch(user) is not None


def build_acl_setuser_hashed(user: str, password: str) -> str:
    """`ACL SETUSER` line carrying the password's SHA-256 (`#<hex>`), so the plaintext is never
    printed. Redis stores the same hash either way, and AUTH still takes the plaintext."""
    digest = hashlib.sha256(password.encode("utf-8")).hexdigest()
    return f"ACL SETUSER {user} on #{digest} {build_acl_grants()}"


def _read_new_password(user: str) -> str:
    """Prompt (hidden, confirmed) on a TTY; otherwise read stdin, dropping one trailing newline."""
    if sys.stdin.isatty():
        password = getpass.getpass(f"New password for '{user}': ")
        if getpass.getpass("Confirm password: ") != password:
            print("ERROR: passwords do not match.", file=sys.stderr)
            sys.exit(1)
    else:
        password = sys.stdin.read()
        password = password.removesuffix("\n").removesuffix("\r")
    if not password:
        print("ERROR: empty password is not allowed.", file=sys.stderr)
        sys.exit(1)
    return password


READONLY_ACL_SCRIPT = (
    "-- Run this on every Redis node as an admin user:\n\n"
    + build_acl_setuser("audit_ro", "{YOUR_PASSWORD}")
    + "\n\n-- Then set in your .env:\n"
    + "--   REDIS_USERNAME=audit_ro\n"
    + "--   REDIS_PASSWORD={YOUR_PASSWORD}"
)


# ---------------------------------------------------------------------------
# Connection helpers
# ---------------------------------------------------------------------------

def connect_cluster() -> RedisCluster:
    kwargs = {
        "startup_nodes": STARTUP_NODES,
        "password": PASSWORD,
        "decode_responses": True,
        # Tolerate partial slot coverage: an audit is often pointed at a
        # degraded cluster (a primary down / mid-resharding). This is the
        # real redis-py kwarg — skip_full_coverage_check is a legacy no-op.
        "require_full_coverage": False,
        "socket_timeout": 10,
        "socket_connect_timeout": 5,
    }
    if USERNAME:
        kwargs["username"] = USERNAME
    if _USE_DOCKER_REMAP:
        kwargs["address_remap"] = lambda addr: _DOCKER_ADDR_REMAP.get(addr, addr)
    return RedisCluster(**kwargs)


def node_direct_connection(node) -> redis.Redis:
    """Direct (non-cluster) connection to a single node for admin commands."""
    kwargs = {
        "host": node.host,
        "port": node.port,
        "password": PASSWORD,
        "decode_responses": True,
        "socket_timeout": 10,
    }
    if USERNAME:
        kwargs["username"] = USERNAME
    return redis.Redis(**kwargs)


# ---------------------------------------------------------------------------
# 1. Permission check
# ---------------------------------------------------------------------------

def check_permissions(rc: RedisCluster):
    """
    Verify the connection is read-only by attempting a single throwaway write.

    With the recommended read-only ACL user the write is rejected (NOPERM) and
    nothing is ever written. If it unexpectedly succeeds, the user can modify
    data: the canary is removed immediately (UNLINK) and the audit aborts so it
    never runs with a write-capable account against production.
    """
    CANARY = "__audit_permission_canary__"
    try:
        rc.set(CANARY, "1", ex=5)
    except redis.exceptions.NoPermissionError:
        return
    except redis.exceptions.ResponseError as e:
        err = str(e).upper()
        if "NOPERM" in err or "READONLY" in err or "NOAUTH" in err:
            return
        raise

    # The write succeeded — this user has write access. Undo it right away.
    # Only Redis errors are tolerated here (e.g. UNLINK unknown on a pre-4.0 server → fall back to
    # DEL); a programming error must surface. If both fail, say so — the key still expires (EX 5).
    try:
        rc.unlink(CANARY)
    except redis.exceptions.RedisError:
        try:
            rc.delete(CANARY)
        except redis.exceptions.RedisError as e:
            print(f"WARNING: could not remove the canary key {CANARY!r} ({e}); it expires in 5s.")

    print("\n" + "=" * 70)
    print("STOP — the Redis user has WRITE access.")
    print("The audit must run with a READ-ONLY user to avoid any risk")
    print("of accidental data modification on a production database.")
    print("(The canary key just written was removed immediately.)")
    print("\nCreate a read-only user with this ACL command:\n")
    print(READONLY_ACL_SCRIPT)
    print("=" * 70 + "\n")
    sys.exit(1)


# ---------------------------------------------------------------------------
# 2. Per-node collection helpers
# ---------------------------------------------------------------------------

def collect_info(r: redis.Redis) -> dict:
    return r.info("all")


def collect_config(r: redis.Redis) -> dict:
    keys = [
        "maxclients", "timeout", "tcp-keepalive",
        "maxmemory", "maxmemory-policy",
        "slowlog-log-slower-than", "slowlog-max-len",
        "bind", "protected-mode",
        "hz", "dynamic-hz", "lazyfree-lazy-eviction",
        "appendonly", "save",
        "tls-port", "aclfile",
        "latency-monitor-threshold",
        # snapshot / fork / AOF behaviour (Persistence & Snapshots section)
        "stop-writes-on-bgsave-error", "appendfsync", "no-appendfsync-on-rewrite",
        "repl-backlog-size", "repl-diskless-sync", "disable-thp",
    ]
    result = {}
    for key in keys:
        try:
            result.update(r.config_get(key))
        except (redis.exceptions.ResponseError, redis.exceptions.NoPermissionError):
            result[key] = "N/A"
    return result


def collect_slowlog(r: redis.Redis) -> list:
    try:
        entries = r.slowlog_get(SLOWLOG_ENTRIES)
    except (redis.exceptions.ResponseError, redis.exceptions.NoPermissionError):
        return []
    return [
        {
            "id":          e.get("id"),
            "duration_us": e.get("duration"),
            "duration_ms": round(e.get("duration", 0) / 1000, 2),
            "command":     " ".join(str(a) for a in e.get("command", [])) if isinstance(e.get("command"), (list, tuple)) else str(e.get("command", "")),
            "timestamp":   datetime.fromtimestamp(e.get("start_time", 0), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }
        for e in entries
    ]


def collect_client_list(r: redis.Redis) -> list:
    try:
        return r.client_list()
    except (redis.exceptions.ResponseError, redis.exceptions.NoPermissionError):
        return []


def collect_memory_doctor(r: redis.Redis) -> str:
    try:
        return r.execute_command("MEMORY DOCTOR")
    except (redis.exceptions.ResponseError, redis.exceptions.NoPermissionError):
        return "N/A"


def collect_latency(r: redis.Redis) -> list:
    """LATENCY LATEST returns the most recent latency spike per event type."""
    try:
        raw = r.execute_command("LATENCY LATEST")
        return [
            {"event": item[0], "latest_ms": item[2], "max_ms": item[3]}
            for item in (raw or [])
        ]
    except (redis.exceptions.ResponseError, redis.exceptions.NoPermissionError):
        return []


def collect_latency_doctor(r: redis.Redis, latest: list):
    """
    Redis's own analysis of the recorded latency events (LATENCY DOCTOR), kept verbatim.
    Returns {"text": str}; {"error": "no-permission" | "unavailable" | "monitor-disabled"};
    or None when there is nothing to analyse (no events in LATENCY LATEST: no command is sent).
    """
    if not latest:
        return None
    try:
        text = r.execute_command("LATENCY DOCTOR")
    except redis.exceptions.NoPermissionError:
        return {"error": "no-permission"}        # audit user predates the +LATENCY|DOCTOR grant
    except redis.exceptions.ResponseError:
        return {"error": "unavailable"}
    if not isinstance(text, str) or not text.strip():
        return None
    if "Latency monitoring is disabled" in text:
        return {"error": "monitor-disabled"}
    return {"text": text}


LATENCY_HISTORY_KEEP = 10  # most recent entries kept per event


def is_snapshot_event(event) -> bool:
    """LATENCY events caused by fork / AOF / RDB work (`fork`, `aof-*`, `rdb-*`)."""
    name = event.decode() if isinstance(event, bytes) else str(event)
    return name == "fork" or name.startswith(("aof-", "rdb-"))


def collect_latency_history(r: redis.Redis, latest: list) -> dict:
    """
    LATENCY HISTORY for the fork / AOF / RDB events present in LATENCY LATEST, as
    {event: [(unix_ts, ms), ...]}. Empty when the latency monitor is off (nothing in LATEST),
    so no extra command is issued in that case.
    """
    history = {}
    for item in latest or []:
        event = item.get("event")
        if not is_snapshot_event(event):
            continue
        try:
            raw = r.execute_command("LATENCY HISTORY", event)
        except (redis.exceptions.ResponseError, redis.exceptions.NoPermissionError):
            continue
        entries = []
        for pair in raw or []:
            try:
                entries.append((int(pair[0]), int(pair[1])))
            except (TypeError, ValueError, IndexError):
                continue
        if entries:
            history[event] = entries[-LATENCY_HISTORY_KEEP:]
    return history


HOTKEYS_MIN_VERSION = (8, 6)  # HOTKEYS command introduced in Redis 8.6


def version_at_least(version_str, minimum) -> bool:
    """True if a dotted version string is >= the minimum tuple. Tolerates a non-numeric suffix on a
    component (e.g. '8.6.0-rc1' or a vendor build) by taking that component's leading digits."""
    nums = []
    for part in str(version_str).split("."):
        lead = part[:len(part) - len(part.lstrip("0123456789"))]
        if not lead:
            break
        nums.append(int(lead))
    if not nums:
        return False
    nums += [0] * (len(minimum) - len(nums))
    return tuple(nums[:len(minimum)]) >= tuple(minimum)


def _parse_hotkeys_get(reply):
    """
    Parse a HOTKEYS GET reply into {by_cpu, by_net, total_cpu, total_net,
    duration_ms}, or None. Handles RESP2 (flat [k, v, ...] lists) and RESP3
    (dicts) — verified against Redis 8.6.5.
    """
    if not reply:
        return None
    data = reply[0] if isinstance(reply, list) and reply else reply
    if not isinstance(data, dict):
        return None

    def _to_dict(flat):
        if isinstance(flat, dict):
            return flat
        if isinstance(flat, (list, tuple)):
            return {flat[i]: flat[i + 1] for i in range(0, len(flat) - 1, 2)}
        return {}

    return {
        "by_cpu":      _to_dict(data.get("by-cpu-time-us", [])),
        "by_net":      _to_dict(data.get("by-net-bytes", [])),
        "total_cpu":   data.get("all-commands-all-slots-us", 0) or 0,
        "total_net":   data.get("total-net-bytes", 0) or 0,
        "duration_ms": data.get("collection-duration-ms", 0) or 0,
    }


def collect_hotkeys(r: redis.Redis, duration_s: int, top_k: int = 10):
    """
    INVASIVE (opt-in): run server-side HOTKEYS tracking for duration_s seconds,
    then fetch and release it. Requires Redis >= 8.6 and a user permitted to run
    HOTKEYS. Returns parsed results, or None if unavailable / not permitted.
    """
    try:
        r.execute_command("HOTKEYS", "START", "METRICS", "2", "CPU", "NET",
                          "COUNT", str(top_k), "DURATION", str(duration_s))
    except (redis.exceptions.ResponseError, redis.exceptions.NoPermissionError) as e:
        print(f"    HOTKEYS unavailable on this node ({e}); grant +HOTKEYS or use Redis >= 8.6.")
        return None

    time.sleep(duration_s + 1)   # let the tracking window elapse (auto-stops at DURATION)
    try:
        reply = r.execute_command("HOTKEYS", "GET")
    except (redis.exceptions.ResponseError, redis.exceptions.NoPermissionError):
        reply = None
    finally:
        for sub in ("STOP", "RESET"):   # release tracking resources, best-effort
            try:
                r.execute_command("HOTKEYS", sub)
            except redis.exceptions.ResponseError:
                pass
    return _parse_hotkeys_get(reply)


def collect_acl_data(r: redis.Redis) -> dict:
    """Fetch ACL users list and recent ACL log entries."""
    acl_list = []
    acl_log  = []

    try:
        raw_list = r.execute_command("ACL LIST")
        acl_list = [_parse_acl_entry(line) for line in (raw_list or [])]
    except (redis.exceptions.ResponseError, redis.exceptions.NoPermissionError):
        pass

    try:
        raw_log = r.execute_command("ACL LOG")
        for entry in (raw_log or []):
            if isinstance(entry, dict):
                acl_log.append(entry)
            elif isinstance(entry, list):
                # Older redis-py may return flat lists: [key, val, key, val, ...]
                acl_log.append(dict(zip(entry[::2], entry[1::2])))
    except (redis.exceptions.ResponseError, redis.exceptions.NoPermissionError):
        pass

    return {"users": acl_list, "log": acl_log}


def _parse_acl_entry(entry: str) -> dict:
    """
    Parse one ACL LIST line:
      user <name> on|off [nopass|#hash] [~pattern] [&pattern] [+cmd|-cmd ...]
    """
    parts = entry.split()
    name    = parts[1] if len(parts) > 1 else "?"
    enabled = parts[2] == "on" if len(parts) > 2 else False

    nopass       = "nopass" in parts
    has_password = any(p.startswith("#") for p in parts)
    key_patterns = [p for p in parts if p.startswith("~")]
    chan_patterns = [p for p in parts if p.startswith("&")]
    commands     = [p for p in parts if p.startswith(("+", "-"))]

    return {
        "name":             name,
        "enabled":          enabled,
        "nopass":           nopass,
        "has_password":     has_password,
        "key_patterns":     key_patterns,
        "channel_patterns": chan_patterns,
        "commands":         commands,
        "has_all_keys":     "~*" in key_patterns,
        "has_all_commands": "+@all" in commands,
        "has_dangerous":    any(c in commands for c in ("+@dangerous", "+@admin", "+@all")),
        "has_write":        any(c in commands for c in ("+@write", "+@all", "+set", "+del", "+flushdb", "+flushall")),
        "raw":              entry,
    }


# ---------------------------------------------------------------------------
# 3. Key space analysis — SCAN per shard (never KEYS *)
# ---------------------------------------------------------------------------

def scan_keyspace(node_connections: list) -> dict:
    """
    Scan up to SCAN_SAMPLE_SIZE keys per shard.
    Collects: TTL distribution, type distribution, memory per key (for big keys).
    Also tracks keys expiring within the next hour (potential burst expiry risk).
    """
    ttl_dist   = defaultdict(int)
    type_dist  = defaultdict(int)
    big_keys   = []
    expiring_soon = []  # keys with TTL < 3600s

    for r in node_connections:
        scanned = 0
        cursor  = 0

        while True:
            cursor, keys = r.scan(cursor=cursor, count=100)

            remaining = SCAN_SAMPLE_SIZE - scanned
            batch = keys[:remaining] if remaining > 0 else []
            if batch:
                # One pipeline per SCAN page instead of 3 blocking round-trips
                # per key. These are direct per-node connections, so there is
                # no CROSSSLOT concern — the node owns all the keys it returned.
                pipe = r.pipeline(transaction=False)
                for key in batch:
                    pipe.type(key)
                    pipe.ttl(key)
                    pipe.memory_usage(key, samples=SCAN_MEMORY_SAMPLES)
                results = pipe.execute()

                for i, key in enumerate(batch):
                    key_type = results[i * 3]
                    ttl      = results[i * 3 + 1]
                    size     = results[i * 3 + 2] or 0

                    # Key expired between SCAN and read — skip the ghost so it
                    # doesn't pollute the type/TTL distributions or big-keys.
                    if key_type == "none":
                        continue

                    type_dist[key_type] += 1

                    if ttl == -1:
                        ttl_dist["no_ttl"] += 1
                    elif ttl == -2:
                        ttl_dist["expired"] += 1
                    else:
                        ttl_dist["has_ttl"] += 1
                        if ttl < 3600:
                            expiring_soon.append({"key": key, "ttl": ttl})

                    big_keys.append({"key": key, "size_bytes": size, "type": key_type, "ttl": ttl})
                    scanned += 1

            if cursor == 0 or scanned >= SCAN_SAMPLE_SIZE:
                break

    big_keys.sort(key=lambda x: x["size_bytes"], reverse=True)
    expiring_soon.sort(key=lambda x: x["ttl"])

    return {
        "ttl_distribution":  dict(ttl_dist),
        "type_distribution": dict(type_dist),
        "big_keys":          big_keys[:BIG_KEY_TOP_N],
        "expiring_soon":     expiring_soon[:20],
        "total_scanned":     sum(type_dist.values()),
    }


# ---------------------------------------------------------------------------
# 4. Connection analysis
# ---------------------------------------------------------------------------

def analyse_connections(client_list_per_node: dict) -> dict:
    per_ip       = defaultdict(int)
    idle_buckets = {"<10s": 0, "10s-1min": 0, "1min-10min": 0, ">10min": 0}
    cmd_dist     = defaultdict(int)
    total        = 0
    default_user_external = 0   # app authenticating as 'default' from a non-loopback IP

    for clients in client_list_per_node.values():
        for c in clients:
            total += 1
            ip = c.get("addr", "unknown").split(":")[0]
            per_ip[ip] += 1

            idle = int(c.get("idle", 0))
            if idle < 10:
                idle_buckets["<10s"] += 1
            elif idle < 60:
                idle_buckets["10s-1min"] += 1
            elif idle < 600:
                idle_buckets["1min-10min"] += 1
            else:
                idle_buckets[">10min"] += 1

            cmd_dist[c.get("cmd", "unknown")] += 1

            if c.get("user") == "default" and not ip.startswith("127.") and ip != "unknown":
                default_user_external += 1

    return {
        "total":        total,
        "per_ip":       dict(sorted(per_ip.items(), key=lambda x: x[1], reverse=True)),
        "idle_buckets": idle_buckets,
        "cmd_dist":     dict(sorted(cmd_dist.items(), key=lambda x: x[1], reverse=True)),
        "default_user_external": default_user_external,
    }


# ---------------------------------------------------------------------------
# 5. Performance stats summary (from INFO)
# ---------------------------------------------------------------------------

def compute_stats_summary(all_node_data: list) -> dict:
    """Aggregate hit ratio, evictions, bandwidth across all nodes."""
    total_hits      = sum(nd["info"].get("keyspace_hits", 0)   for nd in all_node_data)
    total_misses    = sum(nd["info"].get("keyspace_misses", 0) for nd in all_node_data)
    total_evictions = sum(nd["info"].get("evicted_keys", 0)    for nd in all_node_data)
    total_expired   = sum(nd["info"].get("expired_keys", 0)    for nd in all_node_data)
    total_ops       = sum(nd["info"].get("instantaneous_ops_per_sec", 0) for nd in all_node_data)
    total_net_in    = sum(nd["info"].get("total_net_input_bytes", 0)     for nd in all_node_data)
    total_net_out   = sum(nd["info"].get("total_net_output_bytes", 0)    for nd in all_node_data)
    total_cmds      = sum(nd["info"].get("total_commands_processed", 0)  for nd in all_node_data)

    denominator = total_hits + total_misses
    hit_ratio   = total_hits / denominator if denominator > 0 else None

    return {
        "hit_ratio":      hit_ratio,
        "total_hits":     total_hits,
        "total_misses":   total_misses,
        "total_evictions": total_evictions,
        "total_expired":  total_expired,
        "total_ops_per_sec": total_ops,
        "total_net_in_bytes":  total_net_in,
        "total_net_out_bytes": total_net_out,
        "total_commands":      total_cmds,
    }


# ---------------------------------------------------------------------------
# 6. Security analysis
# ---------------------------------------------------------------------------

def analyse_security(all_node_data: list) -> dict:
    """
    Consolidate security findings from config + ACL data across EVERY node.

    In a Redis Cluster, ACLs and network config are per-node, so each primary
    is inspected. Identical findings are deduplicated; a finding present on only
    some nodes is annotated with the affected node labels.
    """
    if not all_node_data:
        return {"findings": [], "users": [], "acl_log": []}

    n_nodes = len(all_node_data)
    agg = {}  # (category, title) -> {severity, category, title, detail, nodes:set}

    def add(severity, category, title, detail, node):
        entry = agg.get((category, title))
        if entry is None:
            agg[(category, title)] = {
                "severity": severity, "category": category,
                "title": title, "detail": detail, "nodes": {node},
            }
        else:
            entry["nodes"].add(node)

    for nd in all_node_data:
        label    = nd.get("label", "?")
        cfg      = nd.get("config", {})
        acl_data = nd.get("acl_data", {})
        users    = acl_data.get("users", [])
        acl_log  = acl_data.get("log", [])

        # ── ACL user analysis ─────────────────────────────────────────────────
        for user in users:
            name = user["name"]

            if name == "default" and user["enabled"] and user["nopass"]:
                add("CRITICAL", "ACL", "Default user active with no password (nopass)",
                    "The 'default' user has no password. Any client can connect "
                    "without authentication. Disable or password-protect the default user: "
                    "ACL SETUSER default off", label)

            if name == "default" and user["enabled"] and user["has_all_commands"]:
                add("HIGH", "ACL", "Default user has full command access (+@all)",
                    "The default user can run every command including FLUSHALL, CONFIG, DEBUG. "
                    "Restrict to minimum required commands or disable the default user.", label)

            if user["enabled"] and user["has_all_commands"] and name != "default":
                add("HIGH", "ACL", f"User '{name}' has unrestricted command access (+@all)",
                    f"User '{name}' can execute any Redis command. Scope down to only the "
                    "commands this user actually needs.", label)

            if user["enabled"] and user["has_dangerous"] and not user["has_all_commands"] and name != "default":
                add("MEDIUM", "ACL", f"User '{name}' has access to dangerous command category",
                    f"User '{name}' has +@dangerous or +@admin. These categories include "
                    "DEBUG, CONFIG (write), FLUSHALL, SLAVEOF, etc. Review if this is intentional.", label)

            if user["enabled"] and user["has_write"] and user["has_all_keys"] and name != "default":
                add("MEDIUM", "ACL", f"User '{name}' can write to all keys (~*)",
                    f"User '{name}' has write access to all keyspaces (~*). "
                    "Restrict key patterns to the namespace this user owns (e.g. ~app:*).", label)

        # Flag if no ACL data was available (likely no ACL configured at all)
        if not users:
            add("HIGH", "ACL", "ACL data unavailable — may be running without ACL",
                "Could not retrieve ACL LIST. Redis may be running without ACL configuration "
                "(pre-Redis 6 mode or permission denied). All clients share the same access level.", label)

        # ── Network exposure ──────────────────────────────────────────────────
        bind_val = cfg.get("bind", "")
        if "0.0.0.0" in bind_val or bind_val == "":
            add("HIGH", "Network", f"Redis listening on all interfaces (bind: '{bind_val or 'unset'}')",
                "Redis is reachable from any network interface. "
                "Bind to the specific interface used by application servers only "
                "(e.g. bind 127.0.0.1 10.0.0.5).", label)

        if cfg.get("protected-mode") == "no":
            add("HIGH", "Network", "protected-mode is disabled",
                "With protected-mode off, Redis accepts connections from any IP "
                "even without a password when bind is not restricted. "
                "Re-enable: CONFIG SET protected-mode yes", label)

        tls_port = cfg.get("tls-port", "0")
        if str(tls_port) in ("0", "", "N/A"):
            add("MEDIUM", "Network", "TLS not configured",
                "Connections to Redis are unencrypted. Credentials and data travel in clear text. "
                "Configure tls-port and provide certificates (tls-cert-file, tls-key-file).", label)

        # ── Persistence / data safety ─────────────────────────────────────────
        aof  = cfg.get("appendonly", "no")
        save = cfg.get("save", "")
        if aof == "no" and (not save or save == '""' or save == ""):
            add("MEDIUM", "Persistence", "No persistence configured (no RDB save, no AOF)",
                "All data will be lost on restart. For a cache this may be acceptable, "
                "but the application must be able to handle a cold cache gracefully. "
                "Consider enabling at minimum RDB snapshots (save 900 1).", label)

        # ── ACL log — recent auth failures / permission denials ───────────────
        auth_failures = [e for e in acl_log if str(e.get("reason", "")).lower() in ("auth", "noauth")]
        # ACL LOG aggregates repeated identical failures into a single entry with
        # a `count`, so sum the counts rather than counting entries — otherwise a
        # brute-force from one source (one entry, high count) slips past.
        auth_failure_count = sum(int(e.get("count", 1) or 1) for e in auth_failures)
        if auth_failure_count > 5:
            add("MEDIUM", "ACL Log", f"{auth_failure_count} recent authentication failures in ACL LOG",
                "Multiple failed authentication attempts. Could indicate a misconfigured "
                "client, leaked credentials, or an active brute-force attempt. "
                "Check the source IPs in the ACL LOG.", label)

        perm_denials = [e for e in acl_log if str(e.get("reason", "")).lower() == "command"]
        if perm_denials:
            add("LOW", "ACL Log", f"{len(perm_denials)} recent permission-denied entries in ACL LOG",
                "A client is trying to run commands it is not allowed to execute. "
                "This may indicate a misconfigured application account. "
                "Review the ACL LOG for usernames and commands.", label)

    findings = []
    for entry in agg.values():
        detail = entry["detail"]
        if len(entry["nodes"]) < n_nodes:
            detail = f"{detail} (Affected nodes: {', '.join(sorted(entry['nodes']))})"
        findings.append({
            "severity": entry["severity"], "category": entry["category"],
            "title": entry["title"], "detail": detail,
        })

    # Representative ACL user list / log for the report tables (first node).
    first_acl = all_node_data[0].get("acl_data", {})
    return {"findings": findings, "users": first_acl.get("users", []),
            "acl_log": first_acl.get("log", [])}


# ---------------------------------------------------------------------------
# 7. Recommendations (performance + security)
# ---------------------------------------------------------------------------

def generate_recommendations(all_node_data: list, conn_analysis: dict,
                              keyspace: dict, security: dict, stats: dict) -> list:
    recs = []

    # ── Connection freeze ────────────────────────────────────────────────────
    for nd in all_node_data:
        if nd["config"].get("timeout") == "0":
            recs.append({
                "severity": "CRITICAL",
                "title":    "timeout=0 — idle connections never close",
                "detail":   "Idle client connections accumulate indefinitely. When maxclients is reached "
                            "Redis refuses new connections — this matches the reported freeze. "
                            "Fix: CONFIG SET timeout 300 && CONFIG SET tcp-keepalive 60",
            })
            break

    # ── Security findings as recommendations ─────────────────────────────────
    for finding in security["findings"]:
        recs.append({
            "severity": finding["severity"],
            "title":    f"[Security / {finding['category']}] {finding['title']}",
            "detail":   finding["detail"],
        })

    # ── Memory ───────────────────────────────────────────────────────────────
    for nd in all_node_data:
        if nd["config"].get("maxmemory") in ("0", 0):
            recs.append({
                "severity": "HIGH",
                "title":    "maxmemory=0 — no memory cap",
                "detail":   "Redis has no memory limit. A memory leak or sudden data burst will OOM-kill "
                            "the process. Set maxmemory to 80% of available RAM and pick an eviction policy "
                            "(allkeys-lru is typical for session/cache workloads).",
            })
            break

    # ── Replication ──────────────────────────────────────────────────────────
    for nd in all_node_data:
        if nd["info"].get("connected_slaves", 0) == 0 and nd["info"].get("role") == "master":
            recs.append({
                "severity": "HIGH",
                "title":    "No replicas — single point of failure per shard",
                "detail":   "Every shard is a standalone master. A single node failure causes data loss "
                            "and application downtime. Add at least one replica per shard (cluster-replicas 1).",
            })
            break

    # ── Hit ratio ────────────────────────────────────────────────────────────
    if stats["hit_ratio"] is not None and stats["hit_ratio"] < 0.80:
        pct = round(stats["hit_ratio"] * 100, 1)
        recs.append({
            "severity": "MEDIUM",
            "title":    f"Cache hit ratio is low: {pct}%",
            "detail":   f"Only {pct}% of GET-type commands hit the cache. "
                        "This means frequent misses force the application to reload from the database. "
                        "Investigate key TTLs, eviction policy, and whether the cache is being warmed correctly.",
        })

    # ── Evictions ─────────────────────────────────────────────────────────────
    if stats["total_evictions"] > 0:
        recs.append({
            "severity": "MEDIUM",
            "title":    f"{stats['total_evictions']:,} keys evicted",
            "detail":   "Redis is evicting keys due to memory pressure. This causes artificial cache misses. "
                        "Either increase maxmemory, review which keys should persist, or switch to a more "
                        "aggressive eviction policy (allkeys-lru).",
        })

    # ── TTL distribution ─────────────────────────────────────────────────────
    no_ttl        = keyspace["ttl_distribution"].get("no_ttl", 0)
    total_scanned = keyspace["total_scanned"]
    if total_scanned > 0 and no_ttl / total_scanned > 0.5:
        pct = round(no_ttl / total_scanned * 100)
        recs.append({
            "severity": "MEDIUM",
            "title":    f"{pct}% of keys have no TTL",
            "detail":   f"{no_ttl} of {total_scanned} sampled keys have no expiry. "
                        "For a cache layer, persistent keys indicate TTL is not being set on writes. "
                        "This leads to unbounded memory growth.",
        })

    # ── Big keys ─────────────────────────────────────────────────────────────
    if keyspace["big_keys"] and keyspace["big_keys"][0]["size_bytes"] > 50_000:
        biggest  = keyspace["big_keys"][0]
        size_kb  = round(biggest["size_bytes"] / 1024, 1)
        recs.append({
            "severity": "MEDIUM",
            "title":    f"Large keys detected (biggest: {size_kb} KB)",
            "detail":   f"Key '{biggest['key']}' uses {size_kb} KB. Large values increase "
                        "serialisation time, memory fragmentation, and block the Redis event loop. "
                        "Split large hashes/lists or compress values in the application.",
        })

    # ── Idle connections ─────────────────────────────────────────────────────
    idle_long = conn_analysis["idle_buckets"].get(">10min", 0)
    if idle_long > 10:
        recs.append({
            "severity": "MEDIUM",
            "title":    f"{idle_long} connections idle > 10 minutes",
            "detail":   "Stale idle connections waste file descriptors and memory slots. "
                        "Configure the Java connection pool to recycle idle connections "
                        "(testWhileIdle, minEvictableIdleTimeMillis in Jedis/Lettuce/HikariCP). "
                        "Also set CONFIG SET timeout 300 on Redis side.",
        })

    # ── Slowlog threshold ────────────────────────────────────────────────────
    for nd in all_node_data:
        threshold = nd["config"].get("slowlog-log-slower-than", "")
        try:
            if int(threshold) > 100_000:
                recs.append({
                    "severity": "LOW",
                    "title":    f"slowlog-log-slower-than={threshold}µs is too permissive",
                    "detail":   f"Only commands slower than {int(threshold)//1000} ms are logged. "
                                "Lower to 10000µs (10ms) to catch more problematic commands.",
                })
                break
        except (ValueError, TypeError):
            pass

    # ── Eviction policy on a capped cache ─────────────────────────────────────
    for nd in all_node_data:
        maxmem = str(nd["config"].get("maxmemory", "0"))
        if maxmem not in ("0", "", "N/A") and nd["config"].get("maxmemory-policy") == "noeviction":
            recs.append({
                "severity": "MEDIUM",
                "title":    "maxmemory-policy is noeviction on a capped instance",
                "detail":   "With a maxmemory cap and noeviction, Redis rejects writes with an OOM "
                            "error once full instead of evicting cold data. For a cache, use "
                            "allkeys-lru or allkeys-lfu.",
            })
            break

    # ── Application connecting as the 'default' user ──────────────────────────
    if conn_analysis.get("default_user_external", 0) > 0:
        recs.append({
            "severity": "HIGH",
            "title":    "Application connecting as the 'default' user",
            "detail":   f"{conn_analysis['default_user_external']} non-loopback client(s) are "
                        "authenticated as 'default'. Applications should use a dedicated, "
                        "least-privilege ACL user scoped to the keys and commands they need.",
        })

    # ── Connection concentration from a single IP ─────────────────────────────
    for ip, count in conn_analysis.get("per_ip", {}).items():
        if count > CONN_PER_IP_WARN and ip not in ("127.0.0.1", "unknown"):
            recs.append({
                "severity": "MEDIUM",
                "title":    f"{count} connections from a single IP ({ip})",
                "detail":   "A single host holds a very large number of connections — often an "
                            "oversized or leaking client pool, or no connection multiplexing. "
                            "Right-size the pool and enable idle-connection eviction.",
            })
            break

    # ── Monolithic-String data model ──────────────────────────────────────────
    total_scanned = keyspace.get("total_scanned", 0)
    types = keyspace.get("type_distribution", {})
    big_keys = keyspace.get("big_keys", [])
    if total_scanned > 0 and types.get("string", 0) / total_scanned >= 0.9:
        biggest = big_keys[0] if big_keys else None
        if biggest and biggest.get("type") == "string" and biggest.get("size_bytes", 0) >= 100_000:
            recs.append({
                "severity": "MEDIUM",
                "title":    "Data modelled as large monolithic strings",
                "detail":   "Almost all keys are Strings and the largest values are big serialised "
                            "blobs. Reading one field means fetching and deserialising the whole "
                            "value. Model records as Hash or JSON for field-level access "
                            "(HGET / JSON.GET), and cap value size.",
            })

    # ── Memory fragmentation ──────────────────────────────────────────────────
    for nd in all_node_data:
        try:
            frag = float(nd["info"].get("mem_fragmentation_ratio", 0))
        except (ValueError, TypeError):
            continue
        if frag > 1.5:
            recs.append({
                "severity": "MEDIUM",
                "title":    f"High memory fragmentation ratio ({frag})",
                "detail":   "The allocator holds much more RSS than live data. Consider enabling "
                            "activedefrag, running MEMORY PURGE, or (last resort) a rolling restart. "
                            "Often follows a memory peak — check used_memory_peak.",
            })
            break

    # ── Latency monitoring ────────────────────────────────────────────────────
    for nd in all_node_data:
        if str(nd["config"].get("latency-monitor-threshold", "0")) in ("0", "", "N/A"):
            recs.append({
                "severity": "LOW",
                "title":    "Latency monitor disabled (latency-monitor-threshold=0)",
                "detail":   "The built-in latency monitor is off, so LATENCY LATEST stays empty and "
                            "spikes go unrecorded. Set latency-monitor-threshold (e.g. 100 ms).",
            })
            break
    if any(nd.get("latency") for nd in all_node_data):
        recs.append({
            "severity": "MEDIUM",
            "title":    "Latency spikes recorded (LATENCY LATEST)",
            "detail":   "One or more nodes recorded latency events. Inspect LATENCY LATEST / "
                        "LATENCY HISTORY per event type (fork, aof-write, expire-cycle, command) "
                        "to find the cause.",
        })

    # ── Both AOF and RDB enabled ──────────────────────────────────────────────
    for nd in all_node_data:
        aof  = nd["config"].get("appendonly", "no")
        save = nd["config"].get("save", "")
        if aof == "yes" and save and save not in ('""', "", "N/A"):
            recs.append({
                "severity": "LOW",
                "title":    "Both AOF and RDB persistence are enabled",
                "detail":   "For a pure cache whose data is reconstructible, running both AOF "
                            "(fsync) and RDB (fork) adds I/O and latency for little benefit. "
                            "Consider RDB-only, or no persistence, if a cold cache is acceptable.",
            })
            break

    # ── Hot key (heuristic from slow log; prefer HOTKEYS on Redis >= 8.6) ──────
    slow_keys = []
    for nd in all_node_data:
        for e in nd.get("slowlog", []):
            parts = str(e.get("command", "")).split()
            if len(parts) >= 2:
                slow_keys.append(parts[1])
    if slow_keys:
        top_key, top_count = Counter(slow_keys).most_common(1)[0]
        if top_count >= 5 and top_count / len(slow_keys) >= 0.5:
            recs.append({
                "severity": "MEDIUM",
                "title":    f"Hot key in slow log: {top_key} ({top_count} slow ops)",
                "detail":   "A single key dominates the slow log — a hot key concentrating load on "
                            "one shard's single thread. Split the value, add a client-side "
                            "near-cache (CLIENT TRACKING), or shard it. On Redis >= 8.6, re-run "
                            "with --hotkeys N for precise per-key CPU/network metrics.",
            })

    return recs


HOTKEY_SHARE_WARN = 0.5  # a key taking >= this share of a shard's CPU or net is "hot"


def analyse_hotkeys(all_node_data: list) -> list:
    """Recommendations from HOTKEYS tracking data (present only with --hotkeys)."""
    recs = []
    for nd in all_node_data:
        hk = nd.get("hotkeys")
        if not hk:
            continue
        for metric_key, total_key, unit in (
            ("by_cpu", "total_cpu", "CPU time"),
            ("by_net", "total_net", "network bytes"),
        ):
            metric = hk.get(metric_key) or {}
            total = hk.get(total_key) or 0
            if not metric or total <= 0:
                continue
            top_key = max(metric, key=lambda k: metric[k])
            share = metric[top_key] / total
            if share >= HOTKEY_SHARE_WARN:
                recs.append({
                    "severity": "MEDIUM",
                    "title":    f"Hot key {top_key} — {round(share * 100)}% of {unit} on {nd['label']}",
                    "detail":   f"HOTKEYS tracking shows one key dominating this shard's {unit}, "
                                "concentrating load on a single thread. Split the value, add a "
                                "client-side near-cache (CLIENT TRACKING), or shard the key.",
                })
    return recs


# ---------------------------------------------------------------------------
# 7b. Persistence & snapshots (fork latency, COW, failures, AOF fsync, resyncs)
# ---------------------------------------------------------------------------

_SEV_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
COW_RATIO_WARN = 0.25   # observed copy-on-write >= 25 % of the dataset
FORK_PER_GB_MIN_RSS = 256 * 1024 ** 2   # below this RSS, ms/GB is noise and not shown


def parse_save_rules(save) -> list:
    """'3600 1 300 100' -> [(3600, 1), (300, 100)]; '', '""', 'N/A' or malformed -> []."""
    parts = str(save or "").replace('"', "").split()
    rules = []
    for i in range(0, len(parts) - 1, 2):
        try:
            rules.append((int(parts[i]), int(parts[i + 1])))
        except ValueError:
            return []
    return rules


def _num(d: dict, key: str):
    """A numeric INFO field, or None when absent / not a number (older servers lack some)."""
    v = d.get(key)
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _int_cfg(cfg: dict, key: str):
    try:
        return int(cfg.get(key))
    except (TypeError, ValueError):
        return None


def persistence_summary(nd: dict) -> dict:
    """Derived snapshot / fork / AOF values for one node; None where the server doesn't expose them."""
    info, cfg = nd.get("info", {}), nd.get("config", {})
    rules = parse_save_rules(cfg.get("save"))

    aof_info = _num(info, "aof_enabled")
    aof_on = bool(aof_info) if aof_info is not None else str(cfg.get("appendonly", "")).lower() == "yes"

    fork_usec = _num(info, "latest_fork_usec")
    fork_ms = fork_usec / 1000 if fork_usec else None          # 0 = no fork yet
    rss = _num(info, "used_memory_rss")
    # ms/GB is only meaningful once page-table copying dominates the fixed fork overhead.
    fork_per_gb = fork_ms / (rss / GIB) if fork_ms and rss and rss >= FORK_PER_GB_MIN_RSS else None

    used, total = _num(info, "used_memory"), _num(info, "total_system_memory")
    maxmem = _int_cfg(cfg, "maxmemory")
    basis = maxmem if maxmem else used                          # maxmemory 0 -> what is in use
    mem_pct = basis / total * 100 if basis and total else None

    cows = [v for v in (_num(info, "rdb_last_cow_size"), _num(info, "aof_last_cow_size"),
                        _num(info, "current_cow_peak")) if v is not None]
    cow = max(cows) if cows else None
    cow_ratio = cow / used if cow is not None and used else None

    saves, uptime = _num(info, "rdb_saves"), _num(info, "uptime_in_seconds")
    avg_interval = uptime / saves if saves and saves >= 3 and uptime and uptime >= 1800 else None
    bgsave_secs = _num(info, "rdb_last_bgsave_time_sec")
    if bgsave_secs is not None and bgsave_secs < 0:
        bgsave_secs = None                                      # -1 = never ran

    return {
        "label": nd.get("label", "?"),
        "save_rules": rules, "rdb_enabled": bool(rules), "aof_enabled": aof_on,
        "fork_ms": fork_ms, "fork_ms_per_gb": fork_per_gb, "total_forks": _num(info, "total_forks"),
        "mem_basis": basis, "mem_capped": bool(maxmem), "total_system_memory": total,
        "mem_pct_of_ram": mem_pct, "cow_bytes": cow, "cow_ratio": cow_ratio,
        "rdb_saves": saves, "avg_snapshot_interval_s": avg_interval,
        "min_save_interval_s": min((s for s, _ in rules), default=None),
        "bgsave_secs": bgsave_secs,
    }


def analyse_persistence(all_node_data: list) -> list:
    """
    Recommendations about snapshots: fork stalls, failed snapshots / AOF writes, copy-on-write
    memory headroom, snapshot frequency, AOF fsync stalls, replica full resyncs, THP.
    Read-only (INFO + CONFIG GET). A missing field never raises and never produces a finding.
    The same finding on several nodes is one recommendation naming every affected node.
    """
    hits = {}   # rule id -> {sev, title, why, nodes: {label: evidence}, mag}

    def hit(rule, sev, title, why, label, evidence, mag=0.0):
        h = hits.setdefault(rule, {"sev": sev, "title": title, "why": why, "nodes": {}, "mag": mag})
        h["nodes"][label] = evidence
        if (_SEV_RANK[sev], mag) > (_SEV_RANK[h["sev"]], h["mag"]):
            h.update(sev=sev, title=title, mag=mag)

    for nd in all_node_data:
        s, info, cfg = persistence_summary(nd), nd.get("info", {}), nd.get("config", {})
        label = s["label"]
        persistence_on = s["rdb_enabled"] or s["aof_enabled"]

        # P1 / P1b — failed RDB snapshot (Redis refuses writes while it is failing, if configured so)
        status = info.get("rdb_last_bgsave_status")
        if status not in (None, "ok"):
            fails = _num(info, "rdb_saves_consecutive_failures")
            ev = f"rdb_last_bgsave_status={status}" + (f", {fails:.0f} consecutive failure(s)" if fails else "")
            if s["rdb_enabled"] and str(cfg.get("stop-writes-on-bgsave-error", "yes")).lower() != "no":
                hit("p1", "CRITICAL", "RDB snapshot failing — writes are rejected (MISCONF)",
                    "The last BGSAVE failed and stop-writes-on-bgsave-error is yes, so Redis refuses "
                    "every write until a snapshot succeeds. Check free space and permissions on `dir`, "
                    "and vm.overcommit_memory=1 on the host (fork can fail with ENOMEM).", label, ev)
            else:
                hit("p1b", "HIGH", "Last RDB snapshot failed",
                    "The last BGSAVE failed, so the on-disk snapshot is stale. Check free space and "
                    "permissions on `dir`, and vm.overcommit_memory=1 on the host.", label, ev)

        # P2 / P2b — AOF failures
        if s["aof_enabled"]:
            if info.get("aof_last_write_status") not in (None, "ok"):
                hit("p2", "CRITICAL", "AOF write failing — writes are rejected (MISCONF)",
                    "Redis cannot write the append-only file (disk full / I/O error) and refuses "
                    "writes until it can. Free disk space or fix the volume.", label,
                    f"aof_last_write_status={info.get('aof_last_write_status')}")
            if info.get("aof_last_bgrewrite_status") not in (None, "ok"):
                hit("p2b", "HIGH", "Last AOF rewrite failed",
                    "The background AOF rewrite failed; the AOF keeps growing and a restart will "
                    "replay all of it. Check disk space, memory for the fork, and the Redis log.",
                    label, f"aof_last_bgrewrite_status={info.get('aof_last_bgrewrite_status')}")

        # P3 — fork() blocks the main thread
        ms = s["fork_ms"]
        if ms is not None and ms >= FORK_WARN_MS:
            per_gb = s["fork_ms_per_gb"]
            ev = f"{ms:.0f} ms" + (f" ({per_gb:.0f} ms/GB of RSS)" if per_gb else "")
            hit("p3", "HIGH" if ms >= FORK_HIGH_MS else "MEDIUM",
                f"Slow fork(): {ms:.0f} ms on {label}" + (f" ({per_gb:.0f} ms/GB)" if per_gb else ""),
                "The main thread is blocked while Redis fork()s for every BGSAVE, AOF rewrite and "
                "replica full sync — every client stalls that long. Cost grows with RSS and is much "
                "higher on some virtualised hosts (compare ms/GB across nodes). Fixes: more, smaller "
                "shards; fewer snapshots (none for a reconstructible cache); snapshot from a "
                "replica; check THP / hypervisor (see the report's host checklist).",
                label, ev, mag=ms)

        # P4 — RAM headroom for copy-on-write
        pct = s["mem_pct_of_ram"]
        if persistence_on and pct is not None and pct >= MEM_HEADROOM_WARN_PCT:
            what = "capped by maxmemory" if s["mem_capped"] else "in use"
            hit("p4", "HIGH" if pct >= 80 else "MEDIUM",
                f"Little RAM headroom for fork copy-on-write ({pct:.0f}% of RAM {what} on {label})",
                "Every snapshot / AOF rewrite forks; while clients keep writing, pages are copied, so "
                "peak memory can approach 2x the dataset. Past the RAM limit the OOM killer or swap "
                "hits during a snapshot. Keep maxmemory around 50-60% of RAM when persistence is on "
                "(or snapshot from a replica). total_system_memory is the host RAM Redis sees — in a "
                "container the cgroup limit may be lower.",
                label, f"{s['mem_basis'] / GIB:.1f} GB of {s['total_system_memory'] / GIB:.1f} GB ({pct:.0f}%)",
                mag=pct)

        # P5 — observed copy-on-write
        ratio = s["cow_ratio"]
        if ratio is not None and ratio >= COW_RATIO_WARN:
            hit("p5", "MEDIUM", f"High copy-on-write during snapshots ({ratio * 100:.0f}% of dataset on {label})",
                "A large share of memory was copied while the last snapshot / AOF rewrite ran because "
                "clients kept writing (or THP is on). Shorten or space out snapshots, reduce writes "
                "during them, check THP, and size RAM for the extra copy.",
                label, f"{s['cow_bytes'] / GIB:.2f} GB copied = {ratio * 100:.0f}% of dataset", mag=ratio)

        # P6 — snapshots too frequent
        avg = s["avg_snapshot_interval_s"]
        if avg is not None and avg < SNAPSHOT_MIN_INTERVAL_S:
            hit("p6", "MEDIUM", f"Frequent RDB snapshots — one every ~{avg:.0f} s on {label}",
                "A snapshot every few minutes means a fork, disk writes and copy-on-write almost "
                "continuously. Loosen the `save` rules, or disable RDB on a cache whose data is "
                "reconstructible.", label,
                f"{s['rdb_saves']:.0f} snapshots in {_num(info, 'uptime_in_seconds') / 3600:.1f} h",
                mag=1 / avg)

        # P7 — snapshot takes longer than the shortest save interval
        secs, shortest = s["bgsave_secs"], s["min_save_interval_s"]
        if secs is not None and shortest and secs >= shortest:
            hit("p7", "MEDIUM",
                f"RDB snapshot takes longer than the shortest save interval ({secs:.0f} s vs {shortest} s on {label})",
                "The next snapshot is due before the previous one finishes, so a child process "
                "(fork, disk I/O, copy-on-write) is almost always running. Loosen the `save` rules or "
                "speed up the disk.", label, f"last snapshot {secs:.0f} s, shortest save interval {shortest} s",
                mag=secs / shortest)

        # P8 — AOF fsync stalls
        delayed = _num(info, "aof_delayed_fsync")
        if s["aof_enabled"] and delayed:
            hit("p8", "MEDIUM", f"AOF fsync delayed {delayed:.0f} time(s) on {label}",
                "A background fsync was still running after ~2 s when Redis needed to write again: the "
                "disk cannot keep up, typically while a snapshot or AOF rewrite saturates I/O, and the "
                "main thread can block. Use a faster / dedicated disk, stagger rewrites, or set "
                "no-appendfsync-on-rewrite yes (accepts losing up to ~30 s of writes if Redis crashes "
                "during a rewrite).", label,
                f"{delayed:.0f} delayed fsync(s) (appendfsync={cfg.get('appendfsync', '?')}, "
                f"no-appendfsync-on-rewrite={cfg.get('no-appendfsync-on-rewrite', '?')})", mag=delayed)

        # P9 — replicas forcing repeated full resyncs (each one forks a BGSAVE)
        full, slaves = _num(info, "sync_full"), _num(info, "connected_slaves") or 0
        if full is not None and full >= 3 and full - slaves >= 2:
            hit("p9", "MEDIUM", f"Replicas forced full resyncs ({full:.0f} full syncs for {slaves:.0f} replica(s) on {label})",
                "Every full resync makes the primary fork and produce an RDB. Repeated ones mean "
                "replicas keep losing the stream: usually a too-small repl-backlog-size, network "
                "flaps, or replica output-buffer limits. Size the backlog to cover write rate x the "
                "longest expected disconnect.", label,
                f"{full:.0f} full syncs, {slaves:.0f} replica(s) attached, "
                f"repl-backlog-size={cfg.get('repl-backlog-size', '?')}", mag=full - slaves)

        # P10 — THP safeguard disabled
        if str(cfg.get("disable-thp", "")).lower() == "no":
            hit("p10", "LOW", "disable-thp is off — Redis does not opt out of Transparent Huge Pages",
                "With THP enabled on the host, copy-on-write copies 2 MB pages instead of 4 KB, which "
                "causes large latency spikes and memory blow-ups during snapshots. Set disable-thp yes "
                "(default) and/or `echo never > /sys/kernel/mm/transparent_hugepage/enabled`.",
                label, "disable-thp=no")

    recs = []
    for h in sorted(hits.values(), key=lambda x: -_SEV_RANK[x["sev"]]):
        affected = "; ".join(f"{lbl}: {ev}" for lbl, ev in h["nodes"].items())
        recs.append({"severity": h["sev"], "title": h["title"], "detail": f"{h['why']} Affected — {affected}."})
    return recs


# ---------------------------------------------------------------------------
# 7c. Redis version lifecycle (end of life)
# ---------------------------------------------------------------------------

# Redis Open Source "Supported versions" table:
#   https://redis.io/docs/latest/operate/oss_and_stack/install/version-mgmt/
# (major, minor) -> end-of-life date; None = not announced yet. A line that is NOT listed and is older than the
# newest listed one counts as already unsupported; a line newer than the table is unknown (no finding).
# Redis Software / Redis Cloud dates can differ. Refresh when the page changes (docs/specs/redis-version-support.md).
REDIS_EOL_CHECKED = "2026-12-16"
REDIS_EOL_SOURCE = "https://redis.io/docs/latest/operate/oss_and_stack/install/version-mgmt/"
REDIS_EOL = {
    (6, 2): date(2027, 4, 1),
    (7, 2): date(2029, 12, 1),
    (7, 4): date(2029, 12, 1),
    (8, 0): date(2026, 12, 1),
    (8, 2): date(2030, 9, 1),
    (8, 4): date(2026, 8, 10),
    (8, 6): date(2026, 11, 25),
    (8, 8): date(2027, 1, 29),
    (8, 10): None,
    (8, 12): None,
}


def parse_redis_version(version):
    """'6.2.20' -> (6, 2); None when it cannot be parsed."""
    parts = str(version or "").split(".")
    try:
        return int(parts[0]), int(parts[1])
    except (ValueError, IndexError):
        return None


def analyse_versions(all_node_data: list, today=None) -> list:
    """Recommendations for Redis releases that are past, or within EOL_WARN_DAYS of, end of life."""
    today = today or datetime.now(timezone.utc).date()
    newest = max(REDIS_EOL)
    nodes_by_line = {}
    for nd in all_node_data:
        line = parse_redis_version(nd.get("info", {}).get("redis_version"))
        if line:
            nodes_by_line.setdefault(line, []).append(nd.get("label", "?"))

    recs = []
    for line, labels in sorted(nodes_by_line.items()):
        name = f"{line[0]}.{line[1]}"
        if line in REDIS_EOL:
            eol = REDIS_EOL[line]
            if eol is None:
                continue                                    # end of life not announced
            days = (eol - today).days
            if days <= 0:
                sev, title = "HIGH", f"Redis {name} is past end of life (since {eol.isoformat()})"
            elif days <= EOL_WARN_DAYS:
                sev, title = "MEDIUM", f"Redis {name} reaches end of life on {eol.isoformat()} ({days} days)"
            else:
                continue
        elif line < newest:
            sev, title = "HIGH", f"Redis {name} is no longer supported"
        else:
            continue                                        # newer than the lifecycle table: unknown
        recs.append({
            "severity": sev, "title": title,
            "detail": "A release past end of life gets no security fixes or bug fixes: plan an upgrade to a "
                      "supported release. Lifecycle source: Redis Open Source supported-versions table "
                      f"({REDIS_EOL_SOURCE}), checked {REDIS_EOL_CHECKED} — Redis Software / Cloud dates can "
                      f"differ. Affected — {', '.join(labels)}.",
        })
    return recs


# ---------------------------------------------------------------------------
# 8. HTML report
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    "CRITICAL": "#d32f2f",
    "HIGH":     "#f57c00",
    "MEDIUM":   "#f9a825",
    "LOW":      "#388e3c",
}

CSS = """
body { font-family: Arial, sans-serif; margin: 0; background: #f5f5f5; color: #212121; }
.page { max-width: 1100px; margin: 0 auto; padding: 32px 24px; }
h1 { color: #b71c1c; margin-bottom: 4px; }
.meta { color: #757575; font-size: 14px; margin-bottom: 32px; }
h2 { color: #c62828; border-bottom: 2px solid #ef9a9a; padding-bottom: 6px; margin-top: 40px; }
h3 { color: #424242; margin-top: 20px; margin-bottom: 8px; }
table { width: 100%; border-collapse: collapse; font-size: 14px; background: #fff; margin-bottom: 16px; }
th { background: #c62828; color: #fff; padding: 8px 12px; text-align: left; }
td { padding: 7px 12px; border-bottom: 1px solid #e0e0e0; vertical-align: top; }
tr:hover td { background: #fce4e4; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 12px; font-weight: bold; color: #fff; }
.rec { background: #fff; border-left: 5px solid #ccc; padding: 12px 16px; margin: 10px 0; border-radius: 4px; }
.rec .title { font-weight: bold; margin-bottom: 4px; }
.rec .detail { font-size: 14px; color: #424242; }
.grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.card { background: #fff; padding: 16px; border-radius: 6px; box-shadow: 0 1px 3px rgba(0,0,0,.12); }
.card h3 { margin-top: 0; }
code { background: #f5f5f5; padding: 2px 6px; border-radius: 3px; font-size: 13px; }
pre  { background: #212121; color: #e0e0e0; padding: 16px; border-radius: 6px; overflow-x: auto; font-size: 12px; line-height: 1.5; }
.ok   { color: #2e7d32; font-weight: bold; }
.warn { color: #e65100; font-weight: bold; }
.crit { color: #b71c1c; font-weight: bold; }
.stat-box { background:#fff; border-radius:6px; padding:16px 20px; box-shadow:0 1px 3px rgba(0,0,0,.12); text-align:center; }
.stat-box .val { font-size: 28px; font-weight: bold; color: #c62828; }
.stat-box .lbl { font-size: 12px; color: #757575; margin-top: 4px; }
.stats-grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap:12px; margin-bottom:24px; }
"""


def h(text) -> str:
    return html.escape(str(text))


def badge(severity: str) -> str:
    color = SEVERITY_COLOR.get(severity, "#757575")
    return f'<span class="badge" style="background:{color}">{h(severity)}</span>'


def fmt_bytes(b: int) -> str:
    if b >= 1_073_741_824:
        return f"{b / 1_073_741_824:.1f} GB"
    if b >= 1_048_576:
        return f"{b / 1_048_576:.1f} MB"
    if b >= 1_024:
        return f"{b / 1_024:.1f} KB"
    return f"{b} B"


# ── HTML sections ────────────────────────────────────────────────────────────

def section_recommendations(recs: list) -> str:
    if not recs:
        return "<h2>Recommendations</h2><p class='ok'>No issues detected.</p>"
    items = ""
    for r in recs:
        color = SEVERITY_COLOR.get(r["severity"], "#757575")
        items += f"""
        <div class="rec" style="border-left-color:{color}">
            <div class="title">{badge(r['severity'])} &nbsp; {h(r['title'])}</div>
            <div class="detail">{h(r['detail'])}</div>
        </div>"""
    return f"<h2>Recommendations ({len(recs)})</h2>{items}"


def section_topology(all_node_data: list) -> str:
    rows = ""
    for nd in all_node_data:
        info = nd["info"]
        rows += f"""
        <tr>
            <td><code>{h(nd['label'])}</code></td>
            <td>{h(info.get('redis_version','?'))}</td>
            <td>{h(info.get('role','?'))}</td>
            <td>{h(info.get('connected_slaves',0))} replicas</td>
            <td>{h(info.get('used_memory_human','?'))}</td>
            <td>{h(info.get('connected_clients','?'))}</td>
            <td>{h(info.get('instantaneous_ops_per_sec','?'))} ops/s</td>
        </tr>"""
    return f"""
    <h2>Cluster Topology</h2>
    <table>
        <tr><th>Node</th><th>Version</th><th>Role</th><th>Replication</th><th>Memory Used</th><th>Connections</th><th>Ops/sec</th></tr>
        {rows}
    </table>"""


def section_stats(stats: dict) -> str:
    hit_pct  = f"{stats['hit_ratio']*100:.1f}%" if stats["hit_ratio"] is not None else "N/A"
    hit_cls  = "crit" if stats["hit_ratio"] is not None and stats["hit_ratio"] < 0.80 else "ok"
    evict_cls = "warn" if stats["total_evictions"] > 0 else "ok"
    return f"""
    <h2>Performance Stats</h2>
    <div class="stats-grid">
        <div class="stat-box">
            <div class="val {hit_cls}">{h(hit_pct)}</div>
            <div class="lbl">Cache Hit Ratio</div>
        </div>
        <div class="stat-box">
            <div class="val">{h(stats['total_ops_per_sec'])}</div>
            <div class="lbl">Total Ops/sec</div>
        </div>
        <div class="stat-box">
            <div class="val">{h(f"{stats['total_hits']:,}")}</div>
            <div class="lbl">Total Hits</div>
        </div>
        <div class="stat-box">
            <div class="val">{h(f"{stats['total_misses']:,}")}</div>
            <div class="lbl">Total Misses</div>
        </div>
        <div class="stat-box">
            <div class="val {evict_cls}">{h(f"{stats['total_evictions']:,}")}</div>
            <div class="lbl">Evicted Keys</div>
        </div>
        <div class="stat-box">
            <div class="val">{h(fmt_bytes(stats['total_net_in_bytes']))}</div>
            <div class="lbl">Net Input (total)</div>
        </div>
        <div class="stat-box">
            <div class="val">{h(fmt_bytes(stats['total_net_out_bytes']))}</div>
            <div class="lbl">Net Output (total)</div>
        </div>
        <div class="stat-box">
            <div class="val">{h(f"{stats['total_commands']:,}")}</div>
            <div class="lbl">Commands Processed</div>
        </div>
    </div>"""


def section_config(all_node_data: list) -> str:
    cfg = all_node_data[0]["config"]
    rows = ""
    important = {
        "maxclients":              "Max concurrent connections (default 10 000)",
        "timeout":                 "Idle connection timeout in seconds — 0 = never ⚠ connections accumulate indefinitely",
        "tcp-keepalive":           "TCP keepalive interval (0 = disabled)",
        "maxmemory":               "Memory cap (0 = unlimited ⚠)",
        "maxmemory-policy":        "Eviction policy when memory cap is reached",
        "slowlog-log-slower-than": "Slowlog threshold µs (10 000 recommended)",
        "slowlog-max-len":         "Max slowlog entries retained",
        "appendonly":              "AOF persistence (yes/no)",
        "save":                    "RDB snapshot schedule",
        "tls-port":                "TLS port (0 or empty = TLS disabled)",
        "aclfile":                 "External ACL file path (empty = inline ACL)",
        "hz":                      "Background tasks frequency",
        "lazyfree-lazy-eviction":  "Async key eviction",
    }
    for key, desc in important.items():
        val = cfg.get(key, "N/A")
        rows += f"<tr><td><code>{h(key)}</code></td><td>{h(val)}</td><td>{h(desc)}</td></tr>"
    return f"""
    <h2>Configuration</h2>
    <p>From <code>CONFIG GET</code> on first node (typically identical across all shards).</p>
    <table>
        <tr><th>Parameter</th><th>Value</th><th>Description</th></tr>
        {rows}
    </table>"""


def section_memory(all_node_data: list) -> str:
    rows = ""
    for nd in all_node_data:
        info = nd["info"]
        frag = info.get("mem_fragmentation_ratio", 0)
        frag_cls = "crit" if frag > 1.5 else ("warn" if frag > 1.2 else "ok")
        rows += f"""
        <tr>
            <td><code>{h(nd['label'])}</code></td>
            <td>{h(info.get('used_memory_human','?'))}</td>
            <td>{h(info.get('used_memory_peak_human','?'))}</td>
            <td>{h(info.get('maxmemory_human','unlimited'))}</td>
            <td><span class="{frag_cls}">{h(frag)}</span></td>
            <td style="font-size:13px">{h(nd.get('memory_doctor',''))}</td>
        </tr>"""
    return f"""
    <h2>Memory</h2>
    <table>
        <tr><th>Node</th><th>Used</th><th>Peak</th><th>Limit</th><th>Fragmentation ratio</th><th>MEMORY DOCTOR</th></tr>
        {rows}
    </table>"""


def section_latency(all_node_data: list) -> str:
    all_entries = []
    for nd in all_node_data:
        for e in nd.get("latency", []):
            all_entries.append({**e, "node": nd["label"]})
    if not all_entries:
        return "<h2>Latency</h2><p>No latency events recorded (LATENCY LATEST is empty — good sign).</p>"
    rows = "".join(
        f"<tr><td><code>{h(e['node'])}</code></td><td>{h(e['event'])}</td>"
        f"<td>{h(e['latest_ms'])} ms</td><td>{h(e['max_ms'])} ms</td></tr>"
        for e in all_entries
    )

    # Redis's own diagnosis (LATENCY DOCTOR), verbatim per node.
    doctor = ""
    denied, unavailable = [], []
    for nd in all_node_data:
        d = nd.get("latency_doctor") or {}
        if d.get("text"):
            doctor += (f"<details><summary>LATENCY DOCTOR — <code>{h(nd['label'])}</code></summary>"
                       f"<pre style=\"white-space:pre-wrap\">{h(d['text'])}</pre></details>")
        elif d.get("error") == "no-permission":
            denied.append(nd["label"])
        elif d.get("error") == "unavailable":
            unavailable.append(nd["label"])
    if denied:
        doctor += ("<p><strong>LATENCY DOCTOR not permitted</strong> for the audit user on "
                   f"{h(', '.join(denied))}. Grant it on each node: "
                   f"<code>ACL SETUSER {h(USERNAME or 'AUDIT_USER')} +LATENCY|DOCTOR</code> "
                   "(or re-run <code>./create_audit_user.sh</code>).</p>")
    if unavailable:
        doctor += f"<p>LATENCY DOCTOR is unavailable on {h(', '.join(unavailable))}.</p>"

    return f"""
    <h2>Latency</h2>
    <table>
        <tr><th>Node</th><th>Event</th><th>Latest spike</th><th>Max recorded</th></tr>
        {rows}
    </table>
    {doctor}"""


def section_connections(conn_analysis: dict) -> str:
    ip_rows = "".join(
        f"<tr><td>{h(ip)}</td><td>{h(count)}</td></tr>"
        for ip, count in list(conn_analysis["per_ip"].items())[:20]
    )
    idle_rows = "".join(
        f"<tr><td>{h(bucket)}</td><td>{h(count)}</td></tr>"
        for bucket, count in conn_analysis["idle_buckets"].items()
    )
    cmd_rows = "".join(
        f"<tr><td><code>{h(cmd)}</code></td><td>{h(count)}</td></tr>"
        for cmd, count in list(conn_analysis["cmd_dist"].items())[:15]
    )
    return f"""
    <h2>Connection Analysis <small>({conn_analysis['total']} total across all nodes)</small></h2>
    <div class="grid">
        <div class="card">
            <h3>Connections per source IP (top 20)</h3>
            <table><tr><th>IP</th><th>Connections</th></tr>{ip_rows}</table>
        </div>
        <div class="card">
            <h3>Idle time distribution</h3>
            <table><tr><th>Idle bucket</th><th>Count</th></tr>{idle_rows}</table>
        </div>
    </div>
    <div class="card" style="margin-top:16px">
        <h3>Last command per connection</h3>
        <table><tr><th>Command</th><th>Count</th></tr>{cmd_rows}</table>
    </div>"""


def section_slowlog(all_node_data: list) -> str:
    all_entries = []
    for nd in all_node_data:
        for e in nd["slowlog"]:
            all_entries.append({**e, "node": nd["label"]})
    all_entries.sort(key=lambda x: x["duration_us"], reverse=True)

    if not all_entries:
        return "<h2>Slow Log</h2><p>No slow log entries found.</p>"

    rows = ""
    for e in all_entries[:50]:
        cmd = e["command"]
        display_cmd = cmd[:120] + "…" if len(cmd) > 120 else cmd
        rows += f"""
        <tr>
            <td>{h(e['timestamp'])}</td>
            <td><code>{h(e['node'])}</code></td>
            <td><strong>{h(e['duration_ms'])} ms</strong></td>
            <td><code>{h(display_cmd)}</code></td>
        </tr>"""
    return f"""
    <h2>Slow Log <small>({len(all_entries)} entries — top 50 by duration)</small></h2>
    <table>
        <tr><th>Timestamp</th><th>Node</th><th>Duration</th><th>Command</th></tr>
        {rows}
    </table>"""


def section_keyspace(keyspace: dict, all_node_data: list) -> str:
    def _db_keys(info):
        db0 = info.get("db0")
        if isinstance(db0, dict):       # redis-py parses "db0:keys=N,..." into a dict
            return db0.get("keys", "—")
        return db0 if db0 is not None else "—"

    dbsize_rows = "".join(
        f"<tr><td><code>{h(nd['label'])}</code></td>"
        f"<td>{h(_db_keys(nd['info']))}</td>"
        f"<td>{h(nd['info'].get('expired_keys','?'))} expired</td></tr>"
        for nd in all_node_data
    )
    total_scanned = keyspace["total_scanned"]
    ttl   = keyspace["ttl_distribution"]
    types = keyspace["type_distribution"]
    den         = max(total_scanned, 1)
    no_ttl      = ttl.get("no_ttl", 0)
    has_ttl     = ttl.get("has_ttl", 0)
    expired     = ttl.get("expired", 0)
    no_ttl_pct  = round(no_ttl / den * 100)
    has_ttl_pct = round(has_ttl / den * 100)
    expired_pct = round(expired / den * 100)

    ttl_rows = f"""
        <tr><td>No TTL (persistent)</td><td>{h(no_ttl)}</td>
            <td class="{'crit' if no_ttl_pct>70 else 'warn' if no_ttl_pct>40 else 'ok'}">{no_ttl_pct}%</td></tr>
        <tr><td>Has TTL</td><td>{h(has_ttl)}</td><td>{has_ttl_pct}%</td></tr>
        <tr><td>Expired (vanished during scan)</td><td>{h(expired)}</td><td>{expired_pct}%</td></tr>
    """
    type_rows = "".join(
        f"<tr><td><code>{h(t)}</code></td><td>{h(c)}</td></tr>"
        for t, c in sorted(types.items(), key=lambda x: x[1], reverse=True)
    )

    expiring_rows = ""
    if keyspace["expiring_soon"]:
        expiring_rows = "<h3>Keys expiring in the next hour (sample)</h3><table><tr><th>Key</th><th>TTL (s)</th></tr>"
        for k in keyspace["expiring_soon"][:10]:
            expiring_rows += f"<tr><td><code>{h(k['key'])}</code></td><td>{h(k['ttl'])}</td></tr>"
        expiring_rows += "</table>"

    return f"""
    <h2>Key Space <small>(sample of {total_scanned} keys via SCAN)</small></h2>
    <div class="grid">
        <div class="card">
            <h3>DBSIZE per shard</h3>
            <table><tr><th>Node</th><th>Keyspace</th><th>Expired</th></tr>{dbsize_rows}</table>
        </div>
        <div class="card">
            <h3>TTL distribution</h3>
            <table><tr><th>Category</th><th>Count</th><th>%</th></tr>{ttl_rows}</table>
        </div>
    </div>
    <div class="card" style="margin-top:16px">
        <h3>Data type distribution</h3>
        <table><tr><th>Type</th><th>Count in sample</th></tr>{type_rows}</table>
    </div>
    {expiring_rows}"""


def section_big_keys(keyspace: dict) -> str:
    if not keyspace["big_keys"]:
        return "<h2>Big Keys</h2><p>No keys found in scan.</p>"
    rows = ""
    for i, k in enumerate(keyspace["big_keys"], 1):
        ttl_str = "no TTL" if k["ttl"] == -1 else f"{k['ttl']}s"
        rows += f"""
        <tr>
            <td>{i}</td>
            <td style="word-break:break-all"><code>{h(k['key'])}</code></td>
            <td>{h(k['type'])}</td>
            <td><strong>{h(fmt_bytes(k['size_bytes']))}</strong></td>
            <td>{h(ttl_str)}</td>
        </tr>"""
    return f"""
    <h2>Big Keys <small>(top {len(keyspace['big_keys'])} by memory — SCAN sample)</small></h2>
    <table>
        <tr><th>#</th><th>Key</th><th>Type</th><th>Memory</th><th>TTL</th></tr>
        {rows}
    </table>"""


def section_security(security: dict) -> str:
    users = security["users"]
    findings = security["findings"]
    acl_log  = security["acl_log"]

    # ACL user table
    if users:
        user_rows = ""
        for u in users:
            name_cell = f"<strong>{h(u['name'])}</strong>"
            status    = '<span class="ok">on</span>' if u["enabled"] else '<span style="color:#9e9e9e">off</span>'
            auth_cell = '<span class="crit">nopass</span>' if u["nopass"] else ("password" if u["has_password"] else "—")
            keys_cell = h(", ".join(u["key_patterns"]) or "none")
            cmd_flags = []
            if u["has_all_commands"]:
                cmd_flags.append('<span class="crit">+@all</span>')
            if u["has_dangerous"] and not u["has_all_commands"]:
                cmd_flags.append('<span class="warn">+@dangerous</span>')
            cmds_summary = " ".join(cmd_flags) or f'<span style="color:#9e9e9e">{len(u["commands"])} rules</span>'
            user_rows += f"<tr><td>{name_cell}</td><td>{status}</td><td>{auth_cell}</td><td>{keys_cell}</td><td>{cmds_summary}</td></tr>"
        acl_table = f"""
        <h3>ACL Users</h3>
        <table>
            <tr><th>Username</th><th>Status</th><th>Auth</th><th>Key patterns</th><th>Commands</th></tr>
            {user_rows}
        </table>"""
    else:
        acl_table = "<p>ACL LIST not available (permission denied or ACL not configured).</p>"

    # Security findings
    if findings:
        finding_rows = "".join(
            f"<tr><td>{badge(f['severity'])}</td><td>{h(f['category'])}</td>"
            f"<td><strong>{h(f['title'])}</strong><br><span style='font-size:13px;color:#616161'>{h(f['detail'])}</span></td></tr>"
            for f in findings
        )
        findings_table = f"""
        <h3>Security Findings</h3>
        <table>
            <tr><th>Severity</th><th>Category</th><th>Detail</th></tr>
            {finding_rows}
        </table>"""
    else:
        findings_table = "<p class='ok'>No security findings.</p>"

    # ACL log
    if acl_log:
        log_rows = ""
        for entry in acl_log[:10]:
            log_rows += (
                f"<tr><td>{h(entry.get('reason','?'))}</td>"
                f"<td><code>{h(entry.get('object','?'))}</code></td>"
                f"<td>{h(entry.get('username','?'))}</td>"
                f"<td>{h(str(entry.get('client-info','?'))[:80])}</td>"
                f"<td>{h(entry.get('count','?'))}</td></tr>"
            )
        acl_log_section = f"""
        <h3>ACL Log <small>(last 10 entries)</small></h3>
        <table>
            <tr><th>Reason</th><th>Command / Object</th><th>Username</th><th>Client</th><th>Count</th></tr>
            {log_rows}
        </table>"""
    else:
        acl_log_section = "<h3>ACL Log</h3><p>Empty — no recent auth failures or permission denials.</p>"

    return f"<h2>Security Audit</h2>{findings_table}{acl_table}{acl_log_section}"


def _utc(ts) -> str:
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OverflowError, OSError):
        return "—"


def section_persistence(all_node_data: list) -> str:
    if not all_node_data:
        return ""

    def mark(text, level=None):
        return f'<span class="{level}">{text}</span>' if level else text

    def status(value):
        if value is None:
            return "—"
        return mark(h(value), "ok" if value == "ok" else "crit")

    rdb_rows = aof_rows = hist_rows = ""
    monitor_off = []
    for nd in all_node_data:
        s, info, cfg = persistence_summary(nd), nd.get("info", {}), nd.get("config", {})
        label = f"<code>{h(s['label'])}</code>"

        ms, per_gb, forks = s["fork_ms"], s["fork_ms_per_gb"], s["total_forks"]
        if ms is None:
            fork_cell = "—"
        else:
            level = "crit" if ms >= FORK_HIGH_MS else "warn" if ms >= FORK_WARN_MS else None
            fork_cell = mark(f"{ms:.1f} ms" + (f" ({per_gb:.0f} ms/GB)" if per_gb else ""), level)
            if forks is not None:
                fork_cell += f"<br><small>{forks:.0f} fork(s) since start</small>"

        if s["cow_bytes"] is None:
            cow_cell = "—"
        else:
            ratio = s["cow_ratio"]
            cow_cell = mark(h(fmt_bytes(int(s["cow_bytes"]))) + (f" ({ratio * 100:.0f}%)" if ratio is not None else ""),
                            "warn" if ratio is not None and ratio >= COW_RATIO_WARN else None)

        secs = s["bgsave_secs"]
        last_ok = info.get("rdb_last_save_time")
        bgsave_cell = (f"{status(info.get('rdb_last_bgsave_status'))} · "
                       f"{f'{secs:.0f} s' if secs is not None else '—'}"
                       f"<br><small>last OK save: {h(_utc(last_ok)) if last_ok else '—'}</small>")

        saves, avg = s["rdb_saves"], s["avg_snapshot_interval_s"]
        saves_cell = "—" if saves is None else f"{saves:.0f}" + (f" (~{avg:.0f} s apart)" if avg else "")

        full, backlog = _num(info, "sync_full"), _int_cfg(cfg, "repl-backlog-size")
        sync_cell = "—" if full is None else f"{full:.0f}"
        if backlog is not None:
            sync_cell += f"<br><small>backlog {h(fmt_bytes(backlog))}, diskless={h(cfg.get('repl-diskless-sync', '?'))}</small>"

        rdb_rows += (f"<tr><td>{label}</td>"
                     f"<td>{'<code>' + h(cfg.get('save')) + '</code>' if s['rdb_enabled'] else 'off'}</td>"
                     f"<td>{bgsave_cell}</td><td>{fork_cell}</td><td>{cow_cell}</td>"
                     f"<td>{saves_cell}</td><td>{sync_cell}</td></tr>")

        delayed = _num(info, "aof_delayed_fsync")
        if s["aof_enabled"]:
            aof_rows += (f"<tr><td>{label}</td><td>{mark('on', 'ok')}</td>"
                         f"<td>{h(cfg.get('appendfsync', '—'))}</td>"
                         f"<td>{h(cfg.get('no-appendfsync-on-rewrite', '—'))}</td>"
                         f"<td>{status(info.get('aof_last_write_status'))}</td>"
                         f"<td>{status(info.get('aof_last_bgrewrite_status'))}</td>"
                         f"<td>{'—' if delayed is None else mark(f'{delayed:.0f}', 'warn' if delayed else None)}</td></tr>")
        else:
            aof_rows += f"<tr><td>{label}</td><td>off</td><td colspan='5'>—</td></tr>"

        for event, entries in (nd.get("latency_history") or {}).items():
            for ts, lat in entries:
                hist_rows += (f"<tr><td>{label}</td><td>{h(event)}</td>"
                              f"<td>{h(_utc(ts))}</td><td>{h(lat)} ms</td></tr>")
        if str(cfg.get("latency-monitor-threshold", "0")) in ("0", "", "N/A"):
            monitor_off.append(s["label"])

    if hist_rows:
        history = ("<h3>Fork / AOF latency events <small>(LATENCY HISTORY, most recent per event)</small></h3>"
                   "<table><tr><th>Node</th><th>Event</th><th>Time</th><th>Latency</th></tr>"
                   f"{hist_rows}</table>")
        if any((nd.get("latency_doctor") or {}).get("text") for nd in all_node_data):
            history += ("<p><small>Redis's own diagnosis of these events (LATENCY DOCTOR, incl. its fork-rate "
                        "verdict) is in the Latency section above.</small></p>")
    elif monitor_off:
        history = ("<p><strong>Latency monitor is off</strong> on "
                   f"{h(', '.join(monitor_off))}: fork / AOF stalls are not being recorded. Enable it "
                   "before the next incident: <code>CONFIG SET latency-monitor-threshold 100</code>.</p>")
    else:
        history = "<p>No fork / AOF latency event above the monitor threshold.</p>"

    return f"""
    <h2>Persistence &amp; Snapshots</h2>
    <p>Snapshots (<code>BGSAVE</code>, AOF rewrite, replica full sync) <code>fork()</code> the process: the main
    thread stalls during the fork, memory can grow towards 2&times; under copy-on-write, and a failing
    snapshot can make Redis refuse writes. From <code>INFO</code> and <code>CONFIG GET</code> (read-only).</p>
    <h3>RDB snapshots &amp; fork</h3>
    <table>
        <tr><th>Node</th><th>save rules</th><th>Last BGSAVE</th><th>Last fork</th><th>Copy-on-write</th>
            <th>Snapshots since start</th><th>Full syncs served</th></tr>
        {rdb_rows}
    </table>
    <h3>AOF &amp; fsync</h3>
    <table>
        <tr><th>Node</th><th>AOF</th><th>appendfsync</th><th>no-appendfsync-on-rewrite</th>
            <th>Last write</th><th>Last rewrite</th><th>Delayed fsyncs</th></tr>
        {aof_rows}
    </table>
    {history}
    <h3>Host checks <small>(not visible to Redis — verify on each server)</small></h3>
    <ul>
        <li><code>vm.overcommit_memory = 1</code> — otherwise <code>fork()</code> can fail under memory pressure and every BGSAVE ends in <code>err</code>.</li>
        <li>Transparent Huge Pages off: <code>cat /sys/kernel/mm/transparent_hugepage/enabled</code> should show <code>[never]</code>.</li>
        <li>No swap (or <code>vm.swappiness=1</code>): pages swapped out during a fork / copy-on-write turn into huge stalls.</li>
        <li>Fast, dedicated disk for <code>dir</code>; watch <code>iostat</code> during a snapshot (RDB and AOF share its bandwidth).</li>
        <li>Fork cost varies a lot with the hypervisor — compare the <em>ms/GB</em> column across nodes and environments.</li>
    </ul>"""


def section_hotkeys(all_node_data: list) -> str:
    nodes_with = [nd for nd in all_node_data if nd.get("hotkeys")]
    if not nodes_with:
        return ""   # only shown when the invasive --hotkeys mode was used

    def _rows(metric, total):
        rows = ""
        for k, v in sorted(metric.items(), key=lambda x: x[1], reverse=True):
            pct = f"{v / total * 100:.1f}%" if total else "—"
            rows += f"<tr><td style='word-break:break-all'><code>{h(k)}</code></td><td>{pct}</td></tr>"
        return rows or "<tr><td colspan='2'>no data</td></tr>"

    blocks = ""
    for nd in nodes_with:
        hk = nd["hotkeys"]
        blocks += f"""
        <h3><code>{h(nd['label'])}</code></h3>
        <div class="grid">
            <div class="card"><h3>Top keys by CPU time</h3>
                <table><tr><th>Key</th><th>Share</th></tr>{_rows(hk.get('by_cpu') or {}, hk.get('total_cpu') or 0)}</table></div>
            <div class="card"><h3>Top keys by network bytes</h3>
                <table><tr><th>Key</th><th>Share</th></tr>{_rows(hk.get('by_net') or {}, hk.get('total_net') or 0)}</table></div>
        </div>"""
    return f"""
    <h2>Hot Keys <small>(HOTKEYS tracking — invasive, opt-in)</small></h2>
    <p>Server-side per-key CPU / network share during the tracking window (Redis &ge; 8.6).</p>
    {blocks}"""


def build_html_report(all_node_data, conn_analysis, keyspace, stats, security, recs, duration_s) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    nodes_str    = ", ".join(nd["label"] for nd in all_node_data)
    version      = all_node_data[0]["info"].get("redis_version", "?")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Redis Cluster Audit — {generated_at}</title>
  <style>{CSS}</style>
</head>
<body>
<div class="page">
  <h1>Redis Cluster Audit Report</h1>
  <p class="meta">
    Generated: {generated_at} &nbsp;|&nbsp;
    Nodes: {h(nodes_str)} &nbsp;|&nbsp;
    Redis {h(version)} &nbsp;|&nbsp;
    Audit duration: {duration_s:.1f}s
  </p>
  {section_recommendations(recs)}
  {section_topology(all_node_data)}
  {section_stats(stats)}
  {section_config(all_node_data)}
  {section_memory(all_node_data)}
  {section_latency(all_node_data)}
  {section_persistence(all_node_data)}
  {section_connections(conn_analysis)}
  {section_slowlog(all_node_data)}
  {section_keyspace(keyspace, all_node_data)}
  {section_big_keys(keyspace)}
  {section_hotkeys(all_node_data)}
  {section_security(security)}
</div>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _positive_int(s):
    """argparse type: a strictly positive integer (rejects 0 and negatives with a clear error)."""
    v = int(s)
    if v <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer (seconds)")
    return v


def main():
    parser = argparse.ArgumentParser(description="Read-only audit of a Redis OSS cluster.")
    parser.add_argument(
        "--print-acl", nargs="+", metavar="USER",
        help="Print the ACL SETUSER line for a read-only audit user, then exit. The password is "
             "prompted (hidden) on a terminal, or read from stdin when piped; the line carries its "
             "SHA-256 (#<hash>), never the plaintext.",
    )
    parser.add_argument(
        "--print-acl-grants", action="store_true",
        help="Print just the ACL rule tokens (no password) for scripted provisioning, then exit.",
    )
    parser.add_argument(
        "--hotkeys", type=_positive_int, metavar="SECONDS",
        help="INVASIVE (opt-in): run HOTKEYS tracking for SECONDS (a positive integer) per node to "
             "find hot keys (Redis >= 8.6; needs a user permitted to run HOTKEYS). Mutates server "
             "tracking state.",
    )
    args = parser.parse_args()
    if args.print_acl:
        if len(args.print_acl) > 1:
            parser.error(
                "--print-acl no longer takes the password as an argument (it would leak into shell "
                "history and `ps`). Run `audit.py --print-acl USER` to be prompted, or pipe it on "
                "stdin: printf '%s' \"$PW\" | audit.py --print-acl USER")
        user = args.print_acl[0]
        if not is_safe_username(user):
            parser.error(f"invalid username {user!r}: use only letters, digits, '.', '_' or '-' "
                         "(not leading '-').")
        print(build_acl_setuser_hashed(user, _read_new_password(user)))
        return
    if args.print_acl_grants:
        print(build_acl_grants())
        return

    t_start = time.time()
    print("Redis Cluster Audit")
    print("=" * 50)

    print("Connecting to cluster...")
    try:
        rc = connect_cluster()
    except (redis.exceptions.RedisError, redis.exceptions.RedisClusterException) as e:
        print(f"ERROR: Cannot connect — {e}")
        sys.exit(1)
    print("  Connected.\n")

    print("Checking permissions (read-only required)...")
    check_permissions(rc)
    print("  OK — user is read-only.\n")

    primaries  = rc.get_primaries()
    if not primaries:
        print("ERROR: No primary nodes found in the cluster — nothing to audit.")
        print("Check cluster health (CLUSTER INFO / CLUSTER NODES) and connectivity.")
        sys.exit(1)
    node_conns = [node_direct_connection(n) for n in primaries]
    print(f"Primaries found: {len(primaries)}")
    for n in primaries:
        print(f"  {n.host}:{n.port}")
    print()

    all_node_data = []
    for i, (node, r) in enumerate(zip(primaries, node_conns), 1):
        label = f"{node.host}:{node.port}"
        print(f"[{i}/{len(primaries)}] Collecting data from {label}...")
        latency = collect_latency(r)
        all_node_data.append({
            "label":           label,
            "info":            collect_info(r),
            "config":          collect_config(r),
            "slowlog":         collect_slowlog(r),
            "client_list":     collect_client_list(r),
            "memory_doctor":   collect_memory_doctor(r),
            "latency":         latency,
            "latency_history": collect_latency_history(r, latency),
            "latency_doctor":  collect_latency_doctor(r, latency),
            "acl_data":        collect_acl_data(r),
        })

    if args.hotkeys is not None:
        print(f"\n[INVASIVE] HOTKEYS tracking for {args.hotkeys}s per node (Redis >= 8.6)...")
        for nd, r in zip(all_node_data, node_conns):
            version = nd["info"].get("redis_version", "0")
            if not version_at_least(version, HOTKEYS_MIN_VERSION):
                print(f"    {nd['label']}: Redis {version} < 8.6 — skipped")
                continue
            print(f"    {nd['label']}: tracking {args.hotkeys}s...")
            nd["hotkeys"] = collect_hotkeys(r, args.hotkeys)

    print("\nAnalysing connections...")
    client_lists  = {nd["label"]: nd["client_list"] for nd in all_node_data}
    conn_analysis = analyse_connections(client_lists)
    print(f"  {conn_analysis['total']} total connections.")

    print(f"\nScanning key space (up to {SCAN_SAMPLE_SIZE} keys/shard)...")
    keyspace = scan_keyspace(node_conns)
    print(f"  {keyspace['total_scanned']} keys sampled, {len(keyspace['big_keys'])} big keys found.")

    print("\nComputing stats and security analysis...")
    stats    = compute_stats_summary(all_node_data)
    security = analyse_security(all_node_data)
    print(f"  Hit ratio: {stats['hit_ratio']*100:.1f}%" if stats["hit_ratio"] is not None else "  Hit ratio: N/A (no commands yet)")
    print(f"  Security findings: {len(security['findings'])}")

    recs     = generate_recommendations(all_node_data, conn_analysis, keyspace, security, stats)
    recs    += analyse_versions(all_node_data)
    recs    += analyse_persistence(all_node_data)
    recs    += analyse_hotkeys(all_node_data)
    duration = time.time() - t_start

    print("\nGenerating HTML report...")
    report   = build_html_report(all_node_data, conn_analysis, keyspace, stats, security, recs, duration)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write(report)

    print(f"  Report written to: {os.path.abspath(OUTPUT_FILE)}")
    print(f"\nAudit complete in {duration:.1f}s")
    print(f"\n{'=' * 50}")
    print(f"RECOMMENDATIONS ({len(recs)} total):")
    for r in recs:
        print(f"  [{r['severity']}] {r['title']}")
    print("=" * 50)


if __name__ == "__main__":
    main()
