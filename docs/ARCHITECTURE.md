# Profiler Service — Architecture Design

## Vision

A fast, self-contained network device fingerprinting microservice with an integrated DHCP collector. It replaces the PacketFence/Fingerbank dependency with a Go-native implementation that can profile devices locally at wire speed, while maintaining compatibility with the Fingerbank upstream database for broad device coverage.

## How PacketFence + Fingerbank Works (Reference)

PacketFence uses Fingerbank for device profiling through this pipeline:

1. **`pfdhcplistener`** captures DHCP packets on registration/production VLANs (via IP helpers, port mirroring, or DHCP relay).
2. Extracted signals (DHCP fingerprint = ordered list of requested option codes, DHCP vendor class, hostname) are stored in the **Fingerbank Collector**, which also aggregates HTTP User-Agents, mDNS, UPnP, TCP signatures, etc.
3. On each new DHCP event for a MAC, `pf::fingerbank::process($mac)` is called.
4. The Fingerbank library (`fingerbank::Query->match()`) looks up the combination of signals against two **SQLite databases**:
   - **Upstream DB** — downloaded periodically from `api.fingerbank.org/api/v2/download/db`
   - **Local DB** — admin-created overrides (cloned/modified upstream entries)
5. **Local entries match first**, overriding upstream. This is how manual signatures survive database upgrades.
6. If no local match, it optionally queries the **Fingerbank Cloud API** (`POST /api/v2/combinations/interrogate`).
7. Results (device type, device class, version, score, manufacturer) are written to the `node` table.
8. Device class changes trigger security events (potential MAC spoofing detection).

### Fingerbank Data Model

The upstream DB contains these core entities:
- **DHCP_Fingerprint** — `{id, value}` where value = `"1,15,3,6,44,46,47,31,33,121,249,43"`
- **DHCP_Vendor** — `{id, value}` where value = `"MSFT 5.0"`
- **MAC_Vendor** (OUI) — `{id, mac, name}` mapping first 6 hex chars → manufacturer
- **User_Agent** — `{id, value}`
- **Device** — hierarchical tree `{id, name, parent_id, virtual_parent_id}`
  - Example: `Galaxy S6 → Samsung Android → Generic Android → Phone, Tablet or Wearable`
  - Top-level classes: Operating System, Phone/Tablet/Wearable, Printer/Scanner, IoT, etc.
- **Combination** — the core matching table `{id, dhcp_fingerprint_id, dhcp_vendor_id, user_agent_id, mac_vendor_id, device_id, score, version}`

The matching algorithm scores combinations by signal strength (DHCP > TCP > User-Agent) and returns the device with the highest weighted score.

---

## Profiler Architecture

### Component Overview

```
┌─────────────────────────────────────────────────────────┐
│                    URSA Profiler                        │
│                                                         │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  │
│  │ DHCP Listener│  │  REST API    │  │  DB Syncer   │  │
│  │  (UDP :67)   │  │ (HTTP :8080) │  │  (cron)      │  │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  │
│         │                 │                  │          │
│         ▼                 ▼                  ▼          │
│  ┌─────────────────────────────────────────────────┐    │
│  │            Profiling Engine                      │    │
│  │  ┌─────────────┐  ┌─────────────────────────┐   │    │
│  │  │ Manual Store│  │   Upstream Fingerprint   │   │    │
│  │  │ (BadgerDB)  │  │   Store (BadgerDB)       │   │    │
│  │  │ CHECKED     │  │   CHECKED                │   │    │
│  │  │ FIRST       │  │   SECOND                 │   │    │
│  │  └─────────────┘  └─────────────────────────┘   │    │
│  └─────────────────────────────────────────────────┘    │
│         │                                               │
│         ▼                                               │
│  ┌──────────────────┐                                   │
│  │   PostgreSQL     │                                   │
│  │ (profiler schema)│                                   │
│  │ - profile_events │ ← timeline per MAC                │
│  │ - manual_sigs    │ ← manual fingerprints (backup)    │
│  │ - devices        │ ← known device cache              │
│  └──────────────────┘                                   │
└─────────────────────────────────────────────────────────┘
```

### 1. DHCP Listener

**Purpose:** Receive forwarded DHCP packets and extract fingerprinting signals.

**Design:**
- Listens on UDP port (configurable, default `:6767`) for relayed DHCP packets.
- Supports **DHCP relay** (option 82 / giaddr-based forwarding) — the standard way to forward DHCP to a remote server.
- Parses DHCP DISCOVER/REQUEST packets to extract:
  - **Parameter Request List** (option 55) → DHCP fingerprint (comma-separated ordered option codes)
  - **Vendor Class Identifier** (option 60) → DHCP vendor
  - **Hostname** (option 12)
  - **Client MAC** (chaddr field)
  - **DHCPv6** options when applicable (option 6 for fingerprint, option 16 for enterprise)
- Does NOT respond to DHCP — it's a passive listener/collector only.
- On each captured packet, triggers the profiling engine asynchronously.

**Go libraries:** `github.com/insomniacslk/dhcp` for DHCP packet parsing.

### 2. Profiling Engine

**Purpose:** Match collected signals against known fingerprints and produce a device classification.

**Design:**
- Three-tier lookup with **manual overrides first**:
  1. Check manual/local BadgerDB store → if match found, use it (highest precedence)
  2. Check upstream Fingerbank BadgerDB store → if match found, use it
  3. Fall back to Fingerbank Cloud API for unresolved fingerprints — **auto-enabled when `URSA_PROFILER_FB_API_KEY` is set** (free Community tier: unlimited queries, 600 req/hr). Can be force-disabled via `URSA_PROFILER_FB_CLOUD_ENABLED=false`.

**Matching Algorithm:**
- Primary key: `dhcp_fingerprint` (most reliable signal)
- Secondary enrichment: `dhcp_vendor`, `mac_oui`, `hostname_pattern`
- The combination `{dhcp_fingerprint, dhcp_vendor}` is usually sufficient for 75+ score
- Adding `user_agent` or `mac` increases score/specificity

**BadgerDB Key Design:**
```
Prefix: "fp:" → DHCP fingerprint lookups
  Key:   fp:<dhcp_fingerprint_hash>
  Value: []CombinationEntry{device_id, dhcp_vendor_id, score, version}

Prefix: "dev:" → Device tree
  Key:   dev:<device_id>
  Value: Device{id, name, parent_id, virtual_parent_id}

Prefix: "oui:" → MAC OUI lookups
  Key:   oui:<first6hex>
  Value: Manufacturer{id, name}

Prefix: "dv:" → DHCP Vendor lookups
  Key:   dv:<vendor_hash>
  Value: DHCPVendor{id, value}
```

### 3. DB Syncer (Upstream Fingerbank Ingestion)

**Purpose:** Download and ingest the Fingerbank upstream database into the local BadgerDB store.

**Design:**
- Periodic task (configurable, default: daily at 03:00)
- Downloads SQLite DB from `api.fingerbank.org/api/v2/download/db` (requires API key)
- Parses SQLite tables and writes entries to the upstream BadgerDB namespace
- **Never touches the manual/local BadgerDB namespace** — this is how manual entries survive upgrades
- Stores DB version/timestamp for change detection
- Can also accept a manually placed SQLite file for air-gapped environments

### 4. PostgreSQL Schema (Profiling History)

**Purpose:** Maintain a timeline of profiling events per MAC address, plus persistent storage for manual signatures.

```sql
-- Profiling event timeline
CREATE TABLE profiler.profile_events (
    id              BIGSERIAL PRIMARY KEY,
    mac             MACADDR       NOT NULL,
    event_time      TIMESTAMPTZ   NOT NULL DEFAULT now(),
    source          TEXT          NOT NULL DEFAULT 'dhcp',  -- dhcp, manual, api
    dhcp_fingerprint TEXT,
    dhcp_vendor     TEXT,
    hostname        TEXT,
    user_agent      TEXT,
    device_id       INTEGER,
    device_name     TEXT,
    device_class    TEXT,
    manufacturer    TEXT,
    os_name         TEXT,
    version         TEXT,
    score           SMALLINT,
    raw_options     JSONB,        -- full captured DHCP options for forensics
    source_ip       INET,         -- relay agent / giaddr
    CONSTRAINT score_range CHECK (score >= 0 AND score <= 100)
);

CREATE INDEX idx_profile_events_mac ON profiler.profile_events (mac);
CREATE INDEX idx_profile_events_mac_time ON profiler.profile_events (mac, event_time DESC);
CREATE INDEX idx_profile_events_device_class ON profiler.profile_events (device_class);

-- Latest known profile per MAC (materialized/updated on each event)
CREATE TABLE profiler.endpoints (
    mac             MACADDR       PRIMARY KEY,
    first_seen      TIMESTAMPTZ   NOT NULL DEFAULT now(),
    last_seen       TIMESTAMPTZ   NOT NULL DEFAULT now(),
    device_id       INTEGER,
    device_name     TEXT,
    device_class    TEXT,
    manufacturer    TEXT,
    os_name         TEXT,
    version         TEXT,
    score           SMALLINT,
    dhcp_fingerprint TEXT,
    dhcp_vendor     TEXT,
    hostname        TEXT,
    event_count     INTEGER       NOT NULL DEFAULT 1,
    is_manual       BOOLEAN       NOT NULL DEFAULT false,
    notes           TEXT
);

-- Manual fingerprint signatures (survive upstream DB upgrades)
CREATE TABLE profiler.manual_signatures (
    id              SERIAL PRIMARY KEY,
    created_at      TIMESTAMPTZ   NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ   NOT NULL DEFAULT now(),
    dhcp_fingerprint TEXT,         -- can be NULL if matching by other criteria
    dhcp_vendor     TEXT,
    mac_prefix      TEXT,          -- OUI prefix for manufacturer override
    hostname_regex  TEXT,          -- regex pattern for hostname matching
    device_name     TEXT          NOT NULL,
    device_class    TEXT          NOT NULL,
    manufacturer    TEXT,
    os_name         TEXT,
    version         TEXT,
    score           SMALLINT      NOT NULL DEFAULT 100,
    notes           TEXT,
    enabled         BOOLEAN       NOT NULL DEFAULT true,
    CONSTRAINT manual_sig_score CHECK (score >= 0 AND score <= 100)
);

CREATE UNIQUE INDEX idx_manual_sig_fp_vendor
    ON profiler.manual_signatures (dhcp_fingerprint, dhcp_vendor)
    WHERE dhcp_fingerprint IS NOT NULL;
```

### 5. REST API

All endpoints under `/api/v1/`:

#### Device Profiling
| Method | Path | Description |
|--------|------|-------------|
| POST   | `/profile` | Profile a device (submit signals, get classification) |
| GET    | `/profile/:mac` | Get latest device profile for a MAC |

#### Profiling History (Timeline)
| Method | Path | Description |
|--------|------|-------------|
| GET    | `/endpoints` | List all known endpoints (paginated) |
| GET    | `/endpoints/:mac` | Get endpoint details |
| GET    | `/endpoints/:mac/history` | Get profiling timeline for a MAC |

#### Manual Signatures
| Method | Path | Description |
|--------|------|-------------|
| GET    | `/signatures` | List all manual signatures |
| POST   | `/signatures` | Create a manual signature |
| GET    | `/signatures/:id` | Get a signature |
| PUT    | `/signatures/:id` | Update a signature |
| DELETE | `/signatures/:id` | Delete a signature |
| POST   | `/signatures/import` | Bulk import signatures (JSON/CSV) |
| GET    | `/signatures/export` | Bulk export signatures |

#### Manual Profiling
| Method | Path | Description |
|--------|------|-------------|
| PUT    | `/endpoints/:mac/classify` | Manually classify a device |

#### Database Management
| Method | Path | Description |
|--------|------|-------------|
| POST   | `/db/sync` | Trigger upstream DB sync |
| GET    | `/db/status` | Get DB sync status and stats |

#### System
| Method | Path | Description |
|--------|------|-------------|
| GET    | `/healthz` | Health check |
| PUT    | `/log-level` | Dynamic log level |

### 6. Manual Signature Precedence

The key requirement: manual signatures must **survive upstream DB upgrades** and **take precedence**.

**Implementation:**
1. Manual signatures stored in both PostgreSQL (`manual_signatures` table) and BadgerDB (manual namespace).
2. On startup, manual signatures are loaded from PostgreSQL into the manual BadgerDB namespace.
3. On upstream DB sync, **only the upstream BadgerDB namespace is replaced**. The manual namespace is untouched.
4. Lookup order: manual BadgerDB → upstream BadgerDB → cloud API (auto-enabled when API key is configured).
5. Manual signatures can be exported/imported for backup and migration.

---

## Configuration

```env
# DHCP Listener
URSA_PROFILER_DHCP_ENABLED=true
URSA_PROFILER_DHCP_LISTEN=:6767

# Fingerbank
URSA_PROFILER_FB_API_KEY=                    # Fingerbank API key — enables both SQLite sync and cloud API fallback
URSA_PROFILER_FB_CLOUD_ENABLED=auto          # auto = enabled when API key is set; true = always (requires key); false = never
URSA_PROFILER_FB_SYNC_CRON=0 3 * * *         # Daily at 3 AM
URSA_PROFILER_FB_DB_PATH=./data/fingerbank   # BadgerDB directory

# PostgreSQL
URSA_PG_DSN=postgres://ursa:ursa@localhost:5432/ursa?sslmode=disable&search_path=profiler

# HTTP
URSA_PROFILER_HTTP_PORT=8080
```

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `github.com/dgraph-io/badger/v4` | Embedded KV store for fingerprint DB |
| `github.com/insomniacslk/dhcp` | DHCP packet parsing |
| `github.com/jackc/pgx/v5` | PostgreSQL driver |
| `github.com/golang-migrate/migrate/v4` | Schema migrations |
| `github.com/robfig/cron/v3` | Scheduled tasks (DB sync) |
| `mattn/go-sqlite3` or `modernc.org/sqlite` | Parse upstream Fingerbank SQLite DB |
| `net/http` (stdlib) | REST API |

## Non-Goals (v1)

- Not a DHCP server — listen-only collector
- No RADIUS integration (separate service)
- No active probing / scanning
- No mDNS/UPnP collection (future enhancement)
- No clustering / multi-instance (single-instance with shared PG)
