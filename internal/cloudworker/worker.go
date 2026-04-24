// Package cloudworker implements the background Redis Streams consumer that
// performs Fingerbank cloud API lookups and persists results to PostgreSQL and
// Redis.  It replaces the ad-hoc goroutine-based backgroundLookup that previously
// ran directly inside the gRPC server.
package cloudworker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"log/slog"

	"github.com/sqlc-dev/pqtype"
	"google.golang.org/protobuf/types/known/timestamppb"

	sqlcdb "profiler/internal/db"
	"profiler/internal/engine"
	"profiler/internal/fingerbank"
	contextv1 "profiler/internal/shared/proto/context/v1"
	"profiler/internal/store"
)

const (
	// consumeBatch is the max number of messages to fetch per XREADGROUP call.
	consumeBatch = 5
	// consumeBlock is how long to block waiting for new messages.
	consumeBlock = 5 * time.Second
	// reclaimIdle is the idle threshold before a PEL entry is reclaimed on restart.
	reclaimIdle = 2 * time.Minute
	// maxRetries is the max number of transient-error retries before dead-lettering.
	maxRetries = 3
)

// Notifier is the subset of grpcapi.Notifier used by the worker.
type Notifier interface {
	Publish(event interface{ ProtoMessage() })
}

// Publisher is the concrete interface the notifier must satisfy.
type Publisher interface {
	Publish(event *contextv1.ContextChange)
}

// Worker consumes CloudLookupJob messages from the Redis Streams queue,
// calls the Fingerbank cloud API, and persists results.
type Worker struct {
	queue    *store.RedisCloudQueue
	pg       *store.PostgresStore
	fbAPI    *fingerbank.APIClient
	eng      *engine.Engine
	notifier Publisher
	redis    *store.RedisStore
}

// New creates a cloud lookup Worker.  All fields are optional except queue and fbAPI.
func New(
	queue *store.RedisCloudQueue,
	pg *store.PostgresStore,
	fbAPI *fingerbank.APIClient,
	eng *engine.Engine,
	notifier Publisher,
	redis *store.RedisStore,
) *Worker {
	return &Worker{
		queue:    queue,
		pg:       pg,
		fbAPI:    fbAPI,
		eng:      eng,
		notifier: notifier,
		redis:    redis,
	}
}

// Start runs the consumer loop until ctx is cancelled.  Call it in a goroutine.
func (w *Worker) Start(ctx context.Context) {
	slog.Info("cloud worker: starting")

	// On startup, reclaim messages that were in-flight before the last crash.
	w.reclaimStuck(ctx)

	for {
		select {
		case <-ctx.Done():
			slog.Info("cloud worker: stopping")
			return
		default:
		}

		// Honour backoff (e.g. after 429 from Fingerbank).
		if remaining := w.queue.BackoffRemaining(ctx); remaining > 0 {
			slog.Debug("cloud worker: backing off", "remaining", remaining.Round(time.Second))
			select {
			case <-ctx.Done():
				return
			case <-time.After(remaining):
				continue
			}
		}

		msgs, err := w.queue.ConsumeCloudLookups(ctx, consumeBatch, consumeBlock)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Warn("cloud worker: consume error", "error", err)
			time.Sleep(2 * time.Second)
			continue
		}

		for _, msg := range msgs {
			if ctx.Err() != nil {
				return
			}
			w.processMessage(ctx, msg)
		}
	}
}

// reclaimStuck re-delivers messages that stalled before the previous shutdown.
func (w *Worker) reclaimStuck(ctx context.Context) {
	msgs, err := w.queue.ReclaimStuckMessages(ctx, reclaimIdle)
	if err != nil {
		slog.Warn("cloud worker: reclaim error", "error", err)
		return
	}
	if len(msgs) > 0 {
		slog.Info("cloud worker: reclaimed stuck messages", "count", len(msgs))
		for _, m := range msgs {
			w.processMessage(ctx, m)
		}
	}
}

// processMessage handles a single stream message.
func (w *Worker) processMessage(ctx context.Context, msg store.CloudQueueMessage) {
	job := msg.Job
	msgCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	// Wait briefly for a concurrent DHCP packet that might arrive with fingerprint data,
	// making the cloud lookup more accurate (or making it redundant entirely).
	if job.RetryCount == 0 {
		select {
		case <-time.After(5 * time.Second):
		case <-msgCtx.Done():
			return
		}
	}

	// If cloud was done already (DHCP listener ran first), skip and ACK.
	if w.redis != nil {
		if cached, err := w.redis.GetProfile(msgCtx, job.MAC); err == nil && cached != nil && cached.CloudLookupStatus == "done" {
			slog.Debug("cloud worker: already done, skipping", "mac", job.MAC)
			w.queue.DeleteDedupKey(msgCtx, job.MAC, job.FPHash)
			_ = w.queue.AckCloudLookup(msgCtx, msg.ID)
			return
		}
	}

	// Enrich with latest DHCP signals from PG, if available.
	ireq := fingerbank.InterrogateRequest{MAC: job.MAC}
	pqMac := parseMACToPQ(job.MAC)
	var existingFpHash sql.NullInt32
	if w.pg != nil && pqMac.Valid {
		if ep, err := w.pg.Queries.GetEndpoint(msgCtx, pqMac); err == nil {
			ireq.DHCPFingerprint = ep.DhcpFingerprint.String
			ireq.DHCPVendor = ep.DhcpVendor.String
			ireq.Hostname = ep.Hostname.String
			existingFpHash = ep.FpHash

			// Fingerprint cache hit — we already stored a cloud result for this hash.
			if ep.FpHash.Valid {
				if cached, err := w.pg.Queries.GetCachedCloudResponse(msgCtx, ep.FpHash.Int32); err == nil && cached.RawCloudResponse.Valid {
					slog.Debug("cloud worker: fp_hash cache hit, skipping API call", "mac", job.MAC, "fp_hash", ep.FpHash.Int32)
					w.applyStoredCloudResult(msgCtx, ep, job)
					_ = w.queue.AckCloudLookup(msgCtx, msg.ID)
					return
				}
			}
		}
	} else {
		// No PG — fall back to what was queued.
		ireq.DHCPFingerprint = job.DHCPFingerprint
		ireq.DHCPVendor = job.DHCPVendor
		ireq.Hostname = job.Hostname
	}

	resp, err := w.fbAPI.Interrogate(ireq)

	// --- Error handling -------------------------------------------------------
	if err != nil {
		switch {
		case errors.Is(err, fingerbank.ErrRateLimit):
			slog.Warn("cloud worker: rate limited, backing off", "mac", job.MAC)
			_ = w.queue.MarkBackoff(msgCtx, 75*time.Second)
			// Do NOT ACK — message stays in PEL for redelivery after backoff.
			return

		case errors.Is(err, fingerbank.ErrNotFound):
			slog.Debug("cloud worker: device not found (404)", "mac", job.MAC)
			w.writeNotFound(msgCtx, job, pqMac)
			w.queue.DeleteDedupKey(msgCtx, job.MAC, job.FPHash)
			_ = w.queue.AckCloudLookup(msgCtx, msg.ID)
			return

		case errors.Is(err, fingerbank.ErrForbidden):
			slog.Error("cloud worker: API key forbidden/invalid — disabling cloud lookups", "error", err)
			w.queue.DeleteDedupKey(msgCtx, job.MAC, job.FPHash)
			_ = w.queue.AckCloudLookup(msgCtx, msg.ID)
			return

		case errors.Is(err, fingerbank.ErrServerError):
			if job.RetryCount < maxRetries {
				slog.Warn("cloud worker: server error, re-queuing", "mac", job.MAC, "retry", job.RetryCount+1)
				job.RetryCount++
				_ = w.queue.RequeueJob(msgCtx, job, msg.ID)
				// RequeueJob already ACKs
				return
			}
			slog.Error("cloud worker: server error after max retries, dead-lettering", "mac", job.MAC)

		default:
			// Network/timeout errors
			if job.RetryCount < maxRetries {
				slog.Warn("cloud worker: transient error, re-queuing", "mac", job.MAC, "retry", job.RetryCount+1, "error", err)
				job.RetryCount++
				_ = w.queue.RequeueJob(msgCtx, job, msg.ID)
				return
			}
			slog.Error("cloud worker: transient error after max retries, dead-lettering", "mac", job.MAC, "error", err)
		}

		// Dead-letter: mark failed and ACK so the message is not stuck.
		w.writeFailed(msgCtx, job, pqMac)
		w.queue.DeleteDedupKey(msgCtx, job.MAC, job.FPHash)
		_ = w.queue.AckCloudLookup(msgCtx, msg.ID)
		return
	}

	// --- Success path ---------------------------------------------------------
	w.persistResult(msgCtx, resp, job, pqMac, existingFpHash)
	w.queue.DeleteDedupKey(msgCtx, job.MAC, job.FPHash)
	_ = w.queue.AckCloudLookup(msgCtx, msg.ID)
}

// persistResult writes a successful cloud response to Redis, PG, and notifies subscribers.
func (w *Worker) persistResult(ctx context.Context, resp *fingerbank.InterrogateResponse, job store.CloudLookupJob, pqMac pqtype.Macaddr, existingFpHash sql.NullInt32) {
	profile := &store.CachedProfile{
		MAC:               job.MAC,
		DeviceName:        resp.DeviceName,
		Score:             fmt.Sprintf("%d", resp.Score),
		Version:           resp.Version,
		DHCPFingerprint:   job.DHCPFingerprint,
		DHCPVendor:        job.DHCPVendor,
		Hostname:          job.Hostname,
		ProfileSource:     "cloud",
		CloudLookupStatus: "done",
		LastSeen:          time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	if len(resp.Device.Parents) > 0 {
		profile.DeviceClass = resp.Device.Parents[len(resp.Device.Parents)-1].Name
	}
	if resp.Manufacturer != nil {
		profile.Manufacturer = resp.Manufacturer.Name
	}
	if resp.OperatingSystem != nil {
		profile.OSName = resp.OperatingSystem.Name
	}
	if w.eng != nil {
		if vendor, e := w.eng.Store().GetOUI(normalizeOUI(job.MAC)); e == nil {
			if profile.Manufacturer == "" {
				profile.Manufacturer = vendor.Name
			}
			profile.OUI = vendor.MAC
		}
	}

	if w.redis != nil {
		_ = w.redis.SetProfile(ctx, job.MAC, profile, w.redis.TTL)
	}

	if w.pg != nil && pqMac.Valid {
		epParams := sqlcdb.UpsertEndpointParams{
			Mac:          pqMac,
			DeviceName:   nullStr(profile.DeviceName),
			DeviceClass:  nullStr(profile.DeviceClass),
			Manufacturer: nullStr(profile.Manufacturer),
			OsName:       nullStr(profile.OSName),
			Version:      nullStr(profile.Version),
			Score:        sql.NullInt16{Int16: int16(resp.Score), Valid: true},
			DeviceID:     sql.NullInt32{Int32: int32(resp.Device.ID), Valid: resp.Device.ID != 0},
			FpHash:       existingFpHash,
		}
		if err := w.pg.Queries.UpsertEndpoint(ctx, epParams); err != nil {
			slog.Warn("cloud worker: upsert endpoint failed", "error", err)
		}

		_ = w.pg.Queries.CloseCurrentSnapshot(ctx, sqlcdb.CloseCurrentSnapshotParams{
			Mac:        pqMac,
			LastSeenAt: time.Now().UTC(),
		})

		snapParams := sqlcdb.InsertProfileSnapshotParams{
			Mac:          pqMac,
			DeviceName:   nullStr(profile.DeviceName),
			DeviceClass:  nullStr(profile.DeviceClass),
			Manufacturer: nullStr(profile.Manufacturer),
			OsName:       nullStr(profile.OSName),
			Version:      nullStr(profile.Version),
			Score:        sql.NullInt16{Int16: int16(resp.Score), Valid: true},
			DeviceID:     sql.NullInt32{Int32: int32(resp.Device.ID), Valid: resp.Device.ID != 0},
			Source:       "cloud",
			FpHash:       existingFpHash,
		}
		if snapRow, err := w.pg.Queries.InsertProfileSnapshot(ctx, snapParams); err != nil {
			slog.Warn("cloud worker: insert snapshot failed", "error", err)
		} else if len(resp.RawJSON) > 0 {
			_ = w.pg.Queries.UpdateSnapshotCloudResponse(ctx, sqlcdb.UpdateSnapshotCloudResponseParams{
				ID:               snapRow.ID,
				RawCloudResponse: pqtype.NullRawMessage{RawMessage: resp.RawJSON, Valid: true},
			})
		}

		_, _ = w.pg.Queries.InsertProfileEvent(ctx, sqlcdb.InsertProfileEventParams{
			Mac:       pqMac,
			EventType: "background_lookup",
			Source:    "cloud",
		})
	}

	if w.notifier != nil {
		w.notifier.Publish(&contextv1.ContextChange{
			Mac:       job.MAC,
			Source:    "profiler",
			Type:      contextv1.ChangeType_CHANGE_TYPE_UPDATED,
			ChangedAt: timestamppb.Now(),
		})
	}

	slog.Info("cloud worker: lookup complete", "mac", job.MAC, "device", profile.DeviceName, "score", profile.Score)
}

// applyStoredCloudResult writes the existing PG cloud result back to Redis
// when we hit the fp_hash cache and skip the API call.
func (w *Worker) applyStoredCloudResult(ctx context.Context, ep sqlcdb.ProfilerEndpoint, job store.CloudLookupJob) {
	if w.redis == nil {
		return
	}
	profile := &store.CachedProfile{
		MAC:               job.MAC,
		CloudLookupStatus: "done",
		ProfileSource:     "cloud_cache",
	}
	if ep.DeviceName.Valid {
		profile.DeviceName = ep.DeviceName.String
	}
	if ep.DeviceClass.Valid {
		profile.DeviceClass = ep.DeviceClass.String
	}
	if ep.Manufacturer.Valid {
		profile.Manufacturer = ep.Manufacturer.String
	}
	if ep.OsName.Valid {
		profile.OSName = ep.OsName.String
	}
	if ep.Version.Valid {
		profile.Version = ep.Version.String
	}
	_ = w.redis.SetProfile(ctx, job.MAC, profile, w.redis.TTL)
}

// writeNotFound records a "not_found" cloud status for a device.
func (w *Worker) writeNotFound(ctx context.Context, job store.CloudLookupJob, pqMac pqtype.Macaddr) {
	if w.redis != nil {
		_ = w.redis.SetProfile(ctx, job.MAC, &store.CachedProfile{
			MAC:               job.MAC,
			CloudLookupStatus: "not_found",
			ProfileSource:     "cloud",
			LastSeen:          time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		}, 24*time.Hour)
	}
	if w.pg != nil && pqMac.Valid {
		_, _ = w.pg.Queries.InsertProfileEvent(ctx, sqlcdb.InsertProfileEventParams{
			Mac:       pqMac,
			EventType: "cloud_not_found",
			Source:    "cloud",
		})
	}
}

// writeFailed records a "failed" cloud status (dead-letter path).
func (w *Worker) writeFailed(ctx context.Context, job store.CloudLookupJob, pqMac pqtype.Macaddr) {
	if w.redis != nil {
		_ = w.redis.SetProfile(ctx, job.MAC, &store.CachedProfile{
			MAC:               job.MAC,
			CloudLookupStatus: "failed",
			ProfileSource:     "cloud",
			LastSeen:          time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		}, 1*time.Hour)
	}
	if w.pg != nil && pqMac.Valid {
		_, _ = w.pg.Queries.InsertProfileEvent(ctx, sqlcdb.InsertProfileEventParams{
			Mac:       pqMac,
			EventType: "cloud_failed",
			Source:    "cloud",
		})
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func parseMACToPQ(mac string) pqtype.Macaddr {
	mac = strings.ReplaceAll(mac, "-", ":")
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return pqtype.Macaddr{}
	}
	return pqtype.Macaddr{Addr: hw, Valid: true}
}

func normalizeOUI(mac string) string {
	mac = strings.ToUpper(mac)
	mac = strings.ReplaceAll(mac, "-", ":")
	parts := strings.SplitN(mac, ":", 4)
	if len(parts) >= 3 {
		return parts[0] + ":" + parts[1] + ":" + parts[2]
	}
	clean := strings.NewReplacer(":", "", "-", "", ".", "").Replace(mac)
	if len(clean) >= 6 {
		return clean[:2] + ":" + clean[2:4] + ":" + clean[4:6]
	}
	return mac
}

func nullStr(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

// jsonMarshal is a thin wrapper used only for type deduction in the snapshot path.
func jsonMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}
