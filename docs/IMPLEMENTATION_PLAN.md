# Profiler Implementation Plan

Each stage produces a testable, runnable binary. Stages build on the previous.

---

## Stage 1 — Config & Types (foundation)
- [ ] Parse all `URSA_PROFILER_*` env vars in `main.go` into a typed `Config` struct
- [ ] Define core domain types in `internal/engine/types.go`: `Device`, `Combination`, `DHCPFingerprint`, `DHCPVendor`, `MACVendor`, `MatchResult`
- [ ] Wire config into `main.go`, log resolved values on startup
- **Verify:** binary starts, logs config values

## Stage 2 — PostgreSQL Schema (data layer)
- [ ] Migration `000002_create_profiler_tables.up.sql` — `profile_events`, `endpoints`, `manual_signatures`
- [ ] Corresponding down migration
- [ ] sqlc queries for all CRUD operations + codegen
- **Verify:** `docker compose up`, tables created, visible in Adminer

## Stage 3 — BadgerDB Store (fingerprint engine core)
- [ ] `internal/engine/store.go` — open/close BadgerDB, two namespaces (manual, upstream)
- [ ] `internal/engine/match.go` — lookup chain: manual → upstream, scoring
- [ ] Unit tests with hardcoded fingerprint→device entries
- **Verify:** unit tests pass with in-memory BadgerDB

## Stage 4 — Fingerbank Client (SQLite ingestion + cloud API)
- [ ] `internal/fingerbank/download.go` — HTTP downloader for SQLite DB (`GET /api/v2/download/db`)
- [ ] `internal/fingerbank/ingest.go` — parse SQLite → write to upstream BadgerDB namespace
- [ ] `internal/fingerbank/api.go` — cloud API client (`POST /api/v2/combinations/interrogate`, fallback)
- [ ] `internal/fingerbank/sync.go` — cron scheduler wrapping download+ingest
- [ ] `auto` mode logic: API key set → enable cloud fallback + enable sync
- **Verify:** `POST /api/v1/db/sync` triggers download, BadgerDB populated, cloud query works

## Stage 5 — DHCP Listener
- [ ] `internal/dhcp/listener.go` — UDP socket on configurable port, parse relay packets
- [ ] Extract option 55 (param request list), option 60 (vendor class), option 12 (hostname), chaddr (MAC)
- [ ] Feed extracted signals into profiling engine
- [ ] Write result to PG (`profile_events` insert + `endpoints` upsert)
- **Verify:** send crafted DHCP packet via `nc -u`, verify PG row created

## Stage 6 — REST API Endpoints
- [ ] Profile: `POST /profile`, `GET /profile/:mac`
- [ ] Endpoints: `GET /endpoints`, `GET /endpoints/:mac`, `GET /endpoints/:mac/history`
- [ ] Signatures CRUD: `GET/POST/PUT/DELETE /signatures`
- [ ] DB management: `POST /db/sync`, `GET /db/status`
- [ ] Manual classify: `PUT /endpoints/:mac/classify`
- [ ] Swagger annotations
- **Verify:** curl all endpoints, Swagger UI shows full API

## Stage 7 — Manual Signature Lifecycle
- [ ] On startup: load `manual_signatures` from PG → manual BadgerDB namespace
- [ ] On CRUD: dual-write PG + BadgerDB
- [ ] Import/export (`POST /signatures/import`, `GET /signatures/export`)
- [ ] Verify manual entry overrides upstream match
- **Verify:** create manual sig → profile device → confirm override

## Stage 8 — Integration & Hardening
- [ ] Docker Compose test setup with simulated DHCP relay
- [ ] Device class change detection (score drop / type change logging)
- [ ] Rate limiter for Fingerbank API calls (respect 600/hr free tier)
- [ ] Graceful shutdown: close BadgerDB, drain DHCP listener
- [ ] Update root `docker-compose.yml` with profiler as optional service
