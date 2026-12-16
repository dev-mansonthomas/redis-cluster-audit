# Spec — Supported Redis versions & end-of-life check

**Status:** implemented · **Branch:** `feat/persistence-snapshots` · **Date:** 2026-12-16

## Decision

The audited server must be **Redis ≥ 6.2** (decided 2026-12-16). 6.2 is the last 6.x line; at that date it is
still listed as supported by Redis Open Source (*Extended* release) and by Redis Software (database version,
LTS), both ending **2027-04-01**. Redis Software's *cluster* version 6.2 already ended on 2025-02-28 — only the
database version matters here.

| Version | Status | Why |
|---|---|---|
| ≥ 6.2 | supported | tested: Docker fixture 6.2.20, 8.x (local binary 8.8, fixture 8.10) |
| 6.0 | best effort | ACLs exist (read-only user works), not tested |
| < 6.0 | cannot be audited | no ACL → no read-only user → the write check stops the audit |

On 6.2 some signals are absent (`rdb_saves` is 7.0+, so the "snapshots too frequent" rule is skipped). Every check
treats a missing field as "no finding", never as an error.

## End-of-life check (`audit.py`: `REDIS_EOL`, `analyse_versions`)

Source: Redis Open Source *Supported versions* table
(`https://redis.io/docs/latest/operate/oss_and_stack/install/version-mgmt/`), embedded in the code with a
`REDIS_EOL_CHECKED` date — a lifecycle table is data that goes stale, so it is dated and sourced in the finding.

| Situation | Finding |
|---|---|
| line listed, EOL date ≤ today | HIGH — "Redis X.Y is past end of life (since …)" |
| line listed, EOL within `EOL_WARN_DAYS` (default 180) | MEDIUM — "Redis X.Y reaches end of life on … (N days)" |
| line listed, EOL not announced (`None`) or far away | none |
| line **not** listed and older than the newest listed one (6.0, 5.x, 7.0…) | HIGH — "Redis X.Y is no longer supported" |
| line newer than the table (unknown) | none |

The same line on several nodes is one recommendation naming every node. `today` is injectable
(`analyse_versions(nodes, today=...)`), so the tests never depend on the clock.

Redis Software / Redis Cloud use their own dates (e.g. 8.4: 2027-01-01 vs 2026-08-10 for Open Source); the
finding says so. Data as of 2026-12-16: 6.2 → 2027-04-01 · 7.2 and 7.4 → 2029-12-01 · 8.0 → 2026-12-01 ·
8.2 → 2030-09-01 · 8.4 → 2026-08-10 · 8.6 → 2026-11-25 · 8.8 → 2027-01-29 · 8.10, 8.12 → TBD.

## Refreshing the table

Re-read the page above, update `REDIS_EOL` and `REDIS_EOL_CHECKED`, run `pytest` (the tests pin their own `today`,
and rows whose expected severity changes with the table must be adjusted). No test fails merely because time
passed — by design.

## Tests

`tests/test_version_support.py`: version parsing, 6.2 at 106 days (MEDIUM), lines past EOL (HIGH), unlisted older
lines, supported / unknown lines (quiet), the `EOL_WARN_DAYS` boundary, per-line aggregation, source and
freshness in the detail, missing/unparsable version ignored.
