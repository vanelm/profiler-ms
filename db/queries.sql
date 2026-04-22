-- === Profile Events (sparse log) ===

-- name: InsertProfileEvent :one
INSERT INTO profiler.profile_events (
    mac, event_type, source, snapshot_id, notes
) VALUES ($1, $2, $3, $4, $5)
RETURNING id, occurred_at;

-- name: ListProfileEvents :many
SELECT * FROM profiler.profile_events
WHERE mac = $1
ORDER BY occurred_at DESC
LIMIT $2 OFFSET $3;

-- name: CountProfileEventsByMAC :one
SELECT count(*) FROM profiler.profile_events WHERE mac = $1;

-- === Profile Snapshots (immutable states) ===

-- name: InsertProfileSnapshot :one
INSERT INTO profiler.profile_snapshots (
    mac, dhcp_fingerprint, dhcp_vendor, fp_hash, source,
    device_id, device_name, device_class, manufacturer, os_name, version, score,
    raw_cloud_response
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
RETURNING id, first_seen_at;

-- name: CloseCurrentSnapshot :exec
UPDATE profiler.profile_snapshots
SET is_current = false, last_seen_at = $2
WHERE mac = $1 AND is_current = true;

-- name: TouchCurrentSnapshot :exec
UPDATE profiler.profile_snapshots
SET last_seen_at = now()
WHERE mac = $1 AND is_current = true;

-- name: GetCurrentSnapshot :one
SELECT * FROM profiler.profile_snapshots
WHERE mac = $1 AND is_current = true
LIMIT 1;

-- name: GetCachedCloudResponse :one
SELECT id, raw_cloud_response FROM profiler.profile_snapshots
WHERE fp_hash = $1 AND raw_cloud_response IS NOT NULL
LIMIT 1;

-- name: UpdateSnapshotCloudResponse :exec
UPDATE profiler.profile_snapshots
SET raw_cloud_response = $2
WHERE id = $1;

-- name: ListProfileSnapshots :many
SELECT * FROM profiler.profile_snapshots
WHERE mac = $1
ORDER BY first_seen_at DESC
LIMIT $2 OFFSET $3;

-- name: CountProfileSnapshots :one
SELECT count(*) FROM profiler.profile_snapshots WHERE mac = $1;

-- === Endpoints ===

-- name: UpsertEndpoint :exec
INSERT INTO profiler.endpoints (
    mac, device_id, device_name, device_class, manufacturer, os_name,
    version, score, dhcp_fingerprint, dhcp_vendor, fp_hash, hostname, event_count, is_manual
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,1,$13)
ON CONFLICT (mac) DO UPDATE SET
    last_seen        = now(),
    device_id        = EXCLUDED.device_id,
    device_name      = EXCLUDED.device_name,
    device_class     = EXCLUDED.device_class,
    manufacturer     = EXCLUDED.manufacturer,
    os_name          = EXCLUDED.os_name,
    version          = EXCLUDED.version,
    score            = EXCLUDED.score,
    dhcp_fingerprint = EXCLUDED.dhcp_fingerprint,
    dhcp_vendor      = EXCLUDED.dhcp_vendor,
    fp_hash          = EXCLUDED.fp_hash,
    hostname         = EXCLUDED.hostname,
    event_count      = profiler.endpoints.event_count + 1,
    is_manual        = EXCLUDED.is_manual;

-- name: TouchEndpoint :exec
UPDATE profiler.endpoints SET last_seen = now(), event_count = event_count + 1
WHERE mac = $1;

-- name: GetEndpoint :one
SELECT * FROM profiler.endpoints WHERE mac = $1;

-- name: ListEndpoints :many
SELECT * FROM profiler.endpoints
ORDER BY last_seen DESC
LIMIT $1 OFFSET $2;

-- name: CountEndpoints :one
SELECT count(*) FROM profiler.endpoints;

-- name: ClassifyEndpoint :exec
UPDATE profiler.endpoints SET
    device_name = $2, device_class = $3, manufacturer = $4,
    os_name = $5, version = $6, score = $7, is_manual = true,
    last_seen = now(), notes = $8
WHERE mac = $1;

-- name: DeleteEndpointSnapshots :exec
DELETE FROM profiler.profile_snapshots WHERE mac = $1;

-- name: DeleteEndpointEvents :exec
DELETE FROM profiler.profile_events WHERE mac = $1;

-- name: DeleteEndpoint :exec
DELETE FROM profiler.endpoints WHERE mac = $1;

-- === Manual Signatures ===

-- name: InsertManualSignature :one
INSERT INTO profiler.manual_signatures (
    dhcp_fingerprint, dhcp_vendor, mac_prefix, hostname_regex,
    device_name, device_class, manufacturer, os_name, version, score, notes, enabled
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
RETURNING id, created_at;

-- name: UpdateManualSignature :exec
UPDATE profiler.manual_signatures SET
    dhcp_fingerprint = $2, dhcp_vendor = $3, mac_prefix = $4, hostname_regex = $5,
    device_name = $6, device_class = $7, manufacturer = $8, os_name = $9,
    version = $10, score = $11, notes = $12, enabled = $13, updated_at = now()
WHERE id = $1;

-- name: DeleteManualSignature :exec
DELETE FROM profiler.manual_signatures WHERE id = $1;

-- name: GetManualSignature :one
SELECT * FROM profiler.manual_signatures WHERE id = $1;

-- name: ListManualSignatures :many
SELECT * FROM profiler.manual_signatures ORDER BY id;

-- name: ListEnabledManualSignatures :many
SELECT * FROM profiler.manual_signatures WHERE enabled = true ORDER BY id;

-- === Statistics ===

-- name: CountManualSignatures :one
SELECT count(*) FROM profiler.manual_signatures;

-- name: CountEnabledManualSignatures :one
SELECT count(*) FROM profiler.manual_signatures WHERE enabled = true;

-- name: CountProfileEvents :one
SELECT count(*) FROM profiler.profile_events;

-- name: LatestProfileEventTime :one
SELECT COALESCE(max(occurred_at), '1970-01-01'::timestamptz) FROM profiler.profile_events;

-- name: LatestEndpointSeen :one
SELECT COALESCE(max(last_seen), '1970-01-01'::timestamptz) FROM profiler.endpoints;

-- name: LatestSignatureUpdate :one
SELECT COALESCE(max(updated_at), max(created_at), '1970-01-01'::timestamptz) FROM profiler.manual_signatures;

