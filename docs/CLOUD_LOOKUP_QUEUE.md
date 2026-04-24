# Cloud Lookup Queue — Design & Implementation

## Problem

The original `backgroundLookup` approach spawned one goroutine per MAC address the moment RADIUS queried an unknown device.  This had several failure modes:

- **Lost on restart** — in-flight lookups evaporated if the process restarted (container restart, deploy).
- **No backpressure** — a burst of new MACs (e.g. large event, VLAN scan) could queue hundreds of concurrent HTTP requests against the Fingerbank API, instantly hitting the 250 req/min rate limit.
- **Duplicate work** — if two RADIUS queries arrived for the same MAC within the 5-second DHCP wait, two parallel goroutines were racing to call the API.
- **Silent failures** — a 429 or 502 response simply logged a warning and wrote `CloudLookupStatus = "failed"` with a 1-hour TTL, with no retry.

## Solution

A **Redis Streams work queue** (`profiler:cloud:queue`) with a single background consumer (`cloudworker.Worker`).

### Architecture

```
RADIUS query (GetDeviceContext)
        │
        ▼
 cloudQueue.EnqueueCloudLookup()
        │  ┌── SetNX dedup key (NX, TTL=30min) ──► if already set: skip
        │  └── XADD profiler:cloud:queue
        │
        ▼ (stream)
 cloudworker.Worker.Start()  ← runs as a goroutine in the same binary
        │
        ├── XREADGROUP BLOCK 5s  (fetch up to 5 messages)
        │
        ├── wait 5s  (first attempt only — DHCP packet may arrive with richer signals)
        │
        ├── check Redis: CloudLookupStatus == "done"?  → XACK, skip
        │
        ├── check PG: fp_hash already has a stored cloud response?  → reuse, XACK, skip
        │
        ├── fingerbank.APIClient.Interrogate()
        │       │
        │       ├── 200 OK  → persistResult() → Redis + PG + Notify → DeleteDedupKey → XACK
        │       │
        │       ├── 429     → MarkBackoff(75s, NX)  — no XACK (stays in PEL, redelivered after backoff)
        │       │
        │       ├── 404     → writeNotFound() → Redis(24h) + PG event → DeleteDedupKey → XACK
        │       │
        │       ├── 401/403 → log critical, DeleteDedupKey → XACK (no retry, key is broken)
        │       │
        │       ├── 5xx     → RetryCount < 3  → RequeueJob (XACK old + XADD new with RetryCount+1)
        │       │             RetryCount ≥ 3  → writeFailed() → Redis(1h) + PG event → DeleteDedupKey → XACK
        │       │
        │       └── network → same as 5xx path
        │
        └── XAUTOCLAIM on startup — reclaims PEL entries idle > 2 min (crash recovery)
```

### Deduplication

Key: `profiler:cloud:dedup:<canonical-mac>:<fp_hash>` (TTL 30 min)

The dedup key is set with `NX` **before** `XADD`.  If it already exists the job is not enqueued.

- **On success**: key is deleted immediately → same MAC can be re-enqueued if its fingerprint changes later (new DHCP signals).
- **On 429**: key is left alive → prevents re-enqueuing the same MAC during the backoff window.
- **On 404/error**: key is deleted → allows a fresh attempt if the device reappears with different signals.

When `EnqueueCloudLookup` is called with `FPHash == 0` (RADIUS miss path — no DHCP signals yet), the dedup key is `profiler:cloud:dedup:<mac>:0`.  As soon as DHCP arrives and updates the fp_hash, a new key with the real hash will be used.

### At-Least-Once Delivery

Redis Streams Pending Entry List (PEL) guarantees that unACKed messages survive:

- Worker crash → on restart, `XAUTOCLAIM` reclaims all entries idle > 2 min.
- 429 response → message stays in PEL, redelivered after `BackoffRemaining()` drops to zero.
- Max retries exceeded → message is ACKed (removed from PEL) and result written to Redis/PG as `failed`.

### Backoff

Key: `profiler:cloud:backoff` (TTL = remaining backoff duration)

Set with `NX` so a flood of 429 responses from parallel messages does not keep extending the backoff window.  The `Worker.Start()` loop checks `BackoffRemaining()` at the top of each iteration and sleeps until the flag expires.

### Fingerprint Cache

Before calling the Fingerbank API, the worker checks if a cloud response is already stored for the same `fp_hash`:

```
PG: SELECT raw_cloud_response FROM profiler_profile_snapshots
    WHERE fp_hash = $1 AND raw_cloud_response IS NOT NULL
    LIMIT 1
```

If a cached response exists, the worker rehydrates Redis from the PG endpoint record and ACKs without making an API call.  This is especially useful when the same device type appears across many MACs.

## Rate Limiter Fix

The Fingerbank API allows **250 requests/minute** (not 600/hour as previously coded).  The token bucket in `fingerbank/api.go` was corrected:

| | Before | After |
|---|---|---|
| Max tokens | 600 | 250 |
| Refill rate | 600/hr (0.167/s) | 250/min (4.17/s) |
| Timeout | 10s | 15s |

## Typed Errors

`fingerbank.Interrogate()` now returns sentinel errors checkable with `errors.Is()`:

| Sentinel | HTTP Status | Worker Action |
|---|---|---|
| `ErrRateLimit` | 429 or client bucket | `MarkBackoff(75s)`, no XACK |
| `ErrNotFound` | 404 | write `not_found`, XACK |
| `ErrForbidden` | 401 / 403 | log critical, XACK |
| `ErrServerError` | 5xx | retry up to 3×, then dead-letter |

## Raw Response Preservation

`InterrogateResponse.RawJSON []byte` now carries the original JSON body.  It is written to `profiler_profile_snapshots.raw_cloud_response` (JSONB) by the worker.  The fingerprint cache query reads this column to avoid redundant API calls.

## Files

| File | Role |
|---|---|
| `internal/fingerbank/api.go` | HTTP client + token bucket + typed errors |
| `internal/store/cloud_queue.go` | `RedisCloudQueue` — XADD/XREADGROUP/XACK/XAUTOCLAIM/dedup/backoff |
| `internal/store/redis.go` | Added `Client()` accessor |
| `internal/cloudworker/worker.go` | `Worker` — consumer loop, per-error routing, PG/Redis write, notify |
| `internal/grpcapi/server.go` | Removed `backgroundLookup` + `inFlight`; uses `EnqueueCloudLookup` |
| `cmd/profiler/main.go` | Wires `RedisCloudQueue` + `Worker.Start()` at boot |

## Configuration

No new env vars required.  The queue is enabled automatically when both Redis and the Fingerbank cloud API are configured (`URSA_REDIS_HOST` + `URSA_PROFILER_FB_API_KEY` + `URSA_PROFILER_FB_CLOUD_ENABLED=true`).

If Redis is unavailable at startup, `cloudQueue` is `nil` and `enqueueCloudLookup` becomes a no-op — the service starts without cloud enrichment rather than failing.

## Stream Keys

| Key | Type | Purpose |
|---|---|---|
| `profiler:cloud:queue` | Stream | Work queue |
| `profiler:cloud:dedup:<mac>:<fp_hash>` | String (NX, TTL 30m) | Deduplication |
| `profiler:cloud:backoff` | String (NX, TTL dynamic) | API rate-limit backoff flag |
