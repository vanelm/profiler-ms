package dhcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/sqlc-dev/pqtype"
	"google.golang.org/protobuf/types/known/timestamppb"

	sqlcdb "profiler/internal/db"
	"profiler/internal/engine"
	"profiler/internal/fingerbank"
	"profiler/internal/grpcapi"
	contextv1 "profiler/internal/shared/proto/context/v1"
	"profiler/internal/store"
)

// Listener captures relayed DHCP packets and profiles devices.
type Listener struct {
	addr     string
	conn     *net.UDPConn
	eng      *engine.Engine
	queries  *sqlcdb.Queries // nil if PG unavailable
	fbAPI    *fingerbank.APIClient
	notifier *grpcapi.Notifier
	redis    *store.RedisStore // nil if Redis unavailable
	mode     string            // "proactive" or "conservative"
}

// NewListener creates a passive DHCP listener.
// mode is "proactive" (default) or "conservative" — see URSA_PROFILER_DHCP_MODE.
// queries, fbAPI, notifier, and redis may be nil.
func NewListener(addr string, eng *engine.Engine, queries *sqlcdb.Queries, fbAPI *fingerbank.APIClient, notifier *grpcapi.Notifier, redis *store.RedisStore, mode string) *Listener {
	if mode == "" {
		mode = "proactive"
	}
	return &Listener{
		addr:     addr,
		eng:      eng,
		queries:  queries,
		fbAPI:    fbAPI,
		notifier: notifier,
		redis:    redis,
		mode:     mode,
	}
}

// Start begins listening for DHCP packets. Blocks until ctx is cancelled.
func (l *Listener) Start(ctx context.Context) error {
	udpAddr, err := net.ResolveUDPAddr("udp4", l.addr)
	if err != nil {
		return fmt.Errorf("resolve addr: %w", err)
	}

	conn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return fmt.Errorf("listen udp: %w", err)
	}
	l.conn = conn

	logDHCP().Info("listener started", "addr", l.addr)

	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	buf := make([]byte, 4096)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				logDHCP().Info("listener stopped")
				return nil
			default:
				logDHCP().Error("read error", "error", err)
				continue
			}
		}

		go l.handlePacket(ctx, buf[:n], remoteAddr)
	}
}

func (l *Listener) handlePacket(ctx context.Context, data []byte, src *net.UDPAddr) {
	pkt, err := dhcpv4.FromBytes(data)
	if err != nil {
		logDHCP().Debug("invalid packet", "error", err, "src", src)
		return
	}

	// Only process DISCOVER and REQUEST (the interesting ones for fingerprinting)
	msgType := pkt.MessageType()
	if msgType != dhcpv4.MessageTypeDiscover && msgType != dhcpv4.MessageTypeRequest {
		return
	}

	req := extractSignals(pkt, src)
	if req.DHCPFingerprint == "" {
		logDHCP().Debug("no fingerprint in packet", "mac", req.MACStr)
		return
	}

	// Compute FNV-32a hash of this fingerprint combination.
	newHash := store.FingerprintHash(req.DHCPFingerprint, req.DHCPVendor)

	// Check Redis cache (determines whether RADIUS has ever seen this MAC).
	var cachedProfile *store.CachedProfile
	if l.redis != nil {
		cachedProfile, _ = l.redis.GetProfile(ctx, req.MACStr)
	}

	// Redis miss — check PG to reconstruct cache from persisted state.
	// This handles TTL expiry without treating known devices as "first seen" again.
	if cachedProfile == nil && l.queries != nil {
		pqMac := pqtype.Macaddr{Addr: req.MAC, Valid: true}
		if ep, err := l.queries.GetEndpoint(ctx, pqMac); err == nil {
			// Rebuild minimal CachedProfile from PG endpoint.
			cloudStatus := ""
			if ep.DeviceID.Valid {
				cloudStatus = "done"
			}
			cachedProfile = &store.CachedProfile{
				MAC:               req.MACStr,
				DeviceName:        ep.DeviceName.String,
				DeviceClass:       ep.DeviceClass.String,
				FPHash:            ep.FpHash.Int32,
				ProfileSource:     "dhcp",
				CloudLookupStatus: cloudStatus,
			}
			// Re-populate Redis so subsequent packets get early-return.
			if l.redis != nil {
				ttl := 4 * time.Hour
				if cloudStatus == "done" {
					ttl = l.redis.TTL
				}
				_ = l.redis.SetProfile(ctx, req.MACStr, cachedProfile, ttl)
			}
			logDHCP().Debug("redis miss: restored from pg", "mac", req.MACStr, "fp_hash", ep.FpHash.Int32)
		}
	}

	inCache := cachedProfile != nil

	// conservative: ignore MACs RADIUS hasn't queried yet.
	if !inCache && l.mode == "conservative" {
		logDHCP().Debug("conservative: skipping unknown mac", "mac", req.MACStr)
		return
	}

	// FP-hash early-return: if fingerprint hasn't changed, only bump last_seen.
	// Works for any MAC in Redis (RADIUS-known or proactive-cached).
	if cachedProfile != nil && cachedProfile.FPHash != 0 && cachedProfile.FPHash == newHash {
		logDHCP().Debug("fp unchanged, touching last_seen", "mac", req.MACStr)
		if l.queries != nil {
			pqMac := pqtype.Macaddr{Addr: req.MAC, Valid: true}
			_ = l.queries.TouchCurrentSnapshot(ctx, pqMac)
			_ = l.queries.TouchEndpoint(ctx, pqMac)
		}
		return
	}

	logDHCP().Debug("captured",
		"mac", req.MACStr,
		"fp", req.DHCPFingerprint,
		"vendor", req.DHCPVendor,
		"hostname", req.Hostname,
		"src", src,
		"in_cache", inCache,
	)

	// Profile via local engine.
	result, err := l.eng.Match(req)
	if err != nil {
		// Cloud fallback only when RADIUS has seen this MAC (inCache=true).
		// Unknown MACs stay local-only — RADIUS will trigger cloud if it ever queries them.
		if inCache && l.fbAPI != nil {
			result = l.cloudFallback(ctx, req, newHash)
		}
		if result == nil {
			logDHCP().Debug("no match", "mac", req.MACStr, "fp", req.DHCPFingerprint)
			l.recordEvent(ctx, req, newHash, nil, pkt, cachedProfile)
			return
		}
	}

	logDHCP().Info("profiled",
		"mac", req.MACStr,
		"device", result.DeviceName,
		"class", result.DeviceClass,
		"score", result.Score,
		"source", result.Source,
	)

	l.recordEvent(ctx, req, newHash, result, pkt, cachedProfile)
}

// recordEvent persists a profiling event: creates a new snapshot when fp_hash
// changes (or is new), logs a profile_event, updates the endpoint, and notifies
// gRPC subscribers when the cached profile changes.
func (l *Listener) recordEvent(ctx context.Context, req engine.ProfileRequest, newHash int32, result *engine.MatchResult, pkt *dhcpv4.DHCPv4, cachedProfile *store.CachedProfile) {
	inCache := cachedProfile != nil
	pqMac := pqtype.Macaddr{Addr: req.MAC, Valid: true}

	var snapshotID sql.NullInt64

	// Determine event type.
	eventType := "dhcp_first_seen"
	if inCache {
		if cachedProfile.FPHash != 0 && cachedProfile.FPHash != newHash {
			eventType = "dhcp_fp_changed"
		} else {
			eventType = "dhcp_first_seen"
		}
	}

	// Detect device class anomaly (potential MAC spoofing / device replacement).
	// Only emit anomaly for DHCP→DHCP transitions; cloud-by-MAC → cloud-by-fingerprint
	// is a normal refinement, not an anomaly.
	var anomalyMeta map[string]string
	if inCache && result != nil && cachedProfile.DeviceClass != "" &&
		result.DeviceClass != "" && cachedProfile.DeviceClass != result.DeviceClass &&
		cachedProfile.ProfileSource == "dhcp" {
		anomalyMeta = map[string]string{
			"reason":      "device_class_changed",
			"old_class":   cachedProfile.DeviceClass,
			"new_class":   result.DeviceClass,
			"old_device":  cachedProfile.DeviceName,
			"new_device":  result.DeviceName,
			"old_fp_hash": fmt.Sprintf("%d", cachedProfile.FPHash),
			"new_fp_hash": fmt.Sprintf("%d", newHash),
		}
		eventType = "device_class_anomaly"
		logDHCP().Warn("device class anomaly",
			"mac", req.MACStr,
			"old_class", cachedProfile.DeviceClass,
			"new_class", result.DeviceClass,
		)
	}

	if l.queries != nil {
		// Close current snapshot before opening a new one.
		_ = l.queries.CloseCurrentSnapshot(ctx, sqlcdb.CloseCurrentSnapshotParams{
			Mac:        pqMac,
			LastSeenAt: time.Now().UTC(),
		})

		// Insert immutable snapshot — only when we have result data or fp changed.
		snapParams := sqlcdb.InsertProfileSnapshotParams{
			Mac:             pqMac,
			DhcpFingerprint: nullStr(req.DHCPFingerprint),
			DhcpVendor:      nullStr(req.DHCPVendor),
			FpHash:          sql.NullInt32{Int32: newHash, Valid: newHash != 0},
			Source:          "dhcp",
		}
		if result != nil {
			snapParams.Source = result.Source
			snapParams.DeviceID = sql.NullInt32{Int32: int32(result.DeviceID), Valid: result.DeviceID != 0}
			snapParams.DeviceName = nullStr(result.DeviceName)
			snapParams.DeviceClass = nullStr(result.DeviceClass)
			snapParams.Manufacturer = nullStr(result.Manufacturer)
			snapParams.OsName = nullStr(result.OSName)
			snapParams.Version = nullStr(result.Version)
			snapParams.Score = sql.NullInt16{Int16: int16(result.Score), Valid: result.Score != 0}
		}
		if snap, err := l.queries.InsertProfileSnapshot(ctx, snapParams); err != nil {
			logDHCP().Warn("insert snapshot failed", "error", err)
		} else {
			snapshotID = sql.NullInt64{Int64: snap.ID, Valid: true}
		}

		// Log sparse event.
		_, _ = l.queries.InsertProfileEvent(ctx, sqlcdb.InsertProfileEventParams{
			Mac:        pqMac,
			EventType:  eventType,
			Source:     "dhcp",
			SnapshotID: snapshotID,
		})

		// Upsert endpoint summary.
		epParams := sqlcdb.UpsertEndpointParams{
			Mac:             pqMac,
			DhcpFingerprint: nullStr(req.DHCPFingerprint),
			DhcpVendor:      nullStr(req.DHCPVendor),
			FpHash:          sql.NullInt32{Int32: newHash, Valid: newHash != 0},
			Hostname:        nullStr(req.Hostname),
		}
		if result != nil {
			epParams.DeviceID = sql.NullInt32{Int32: int32(result.DeviceID), Valid: result.DeviceID != 0}
			epParams.DeviceName = nullStr(result.DeviceName)
			epParams.DeviceClass = nullStr(result.DeviceClass)
			epParams.Manufacturer = nullStr(result.Manufacturer)
			epParams.OsName = nullStr(result.OSName)
			epParams.Version = nullStr(result.Version)
			epParams.Score = sql.NullInt16{Int16: int16(result.Score), Valid: result.Score != 0}
		}
		if err := l.queries.UpsertEndpoint(ctx, epParams); err != nil {
			logDHCP().Error("upsert endpoint failed", "error", err, "mac", req.MACStr)
		}
	}

	// Always update Redis with fp_hash so the early-return fires on the next packet.
	// Use a shorter TTL for non-RADIUS MACs (proactive cache) to avoid unbounded growth.
	if l.redis != nil && newHash != 0 {
		profile := resultToProfile(req, result, newHash, snapshotID.Int64)
		ttl := l.redis.TTL
		if !inCache {
			ttl = 4 * time.Hour // proactive cache: shorter TTL
		}
		if e := l.redis.SetProfile(ctx, req.MACStr, profile, ttl); e != nil {
			logDHCP().Warn("redis set failed", "error", e, "mac", req.MACStr)
		}
	}

	// gRPC notification — only when RADIUS knows this MAC.
	if !inCache {
		return
	}

	if l.notifier == nil || result == nil {
		return
	}

	if !profileChanged(cachedProfile, result) && anomalyMeta == nil {
		return
	}

	changeType := contextv1.ChangeType_CHANGE_TYPE_UPDATED
	if anomalyMeta != nil {
		changeType = contextv1.ChangeType_CHANGE_TYPE_PROFILE_ANOMALY
	}

	l.notifier.Publish(&contextv1.ContextChange{
		Mac:       req.MACStr,
		Source:    "profiler",
		Type:      changeType,
		ChangedAt: timestamppb.Now(),
		Metadata:  anomalyMeta,
	})

	logDHCP().Info("context changed, notified grpc subscribers",
		"mac", req.MACStr,
		"change_type", changeType,
		"device", result.DeviceName,
		"class", result.DeviceClass,
	)
}

// cloudFallback calls Fingerbank, checking the DB cloud-response cache first.
func (l *Listener) cloudFallback(ctx context.Context, req engine.ProfileRequest, fpHash int32) *engine.MatchResult {
	// Check if we already have a cached cloud response for this fingerprint hash.
	if l.queries != nil && fpHash != 0 {
		if cached, err := l.queries.GetCachedCloudResponse(ctx, fpHash); err == nil && cached.RawCloudResponse.Valid {
			logDHCP().Debug("cloud response cache hit", "fp_hash", fpHash)
			// Parse cached response — fall through to live call if parse fails.
			if result := parseCachedCloudResponse(cached.RawCloudResponse.RawMessage); result != nil {
				result.Source = "cloud_cache"
				return result
			}
		}
	}

	resp, err := l.fbAPI.Interrogate(fingerbank.InterrogateRequest{
		DHCPFingerprint: req.DHCPFingerprint,
		DHCPVendor:      req.DHCPVendor,
		MAC:             req.MACStr,
		Hostname:        req.Hostname,
	})
	if err != nil {
		logDHCP().Debug("cloud API fallback failed", "error", err)
		return nil
	}

	result := &engine.MatchResult{
		DeviceID:   resp.Device.ID,
		DeviceName: resp.DeviceName,
		Score:      resp.Score,
		Version:    resp.Version,
		Source:     "cloud",
	}
	if len(resp.Device.Parents) > 0 {
		result.DeviceClass = resp.Device.Parents[len(resp.Device.Parents)-1].Name
	}
	if resp.Manufacturer != nil {
		result.Manufacturer = resp.Manufacturer.Name
	}
	if resp.OperatingSystem != nil {
		result.OSName = resp.OperatingSystem.Name
	}
	return result
}

// parseCachedCloudResponse attempts to extract a MatchResult from a stored JSON cloud response.
func parseCachedCloudResponse(raw []byte) *engine.MatchResult {
	var v struct {
		DeviceName string `json:"device_name"`
		Score      int    `json:"score"`
		Version    string `json:"version"`
		Device     struct {
			ID      int `json:"id"`
			Parents []struct {
				Name string `json:"name"`
			} `json:"parents"`
		} `json:"device"`
		Manufacturer *struct {
			Name string `json:"name"`
		} `json:"manufacturer"`
		OperatingSystem *struct {
			Name string `json:"name"`
		} `json:"operating_system"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil
	}
	r := &engine.MatchResult{
		DeviceID:   v.Device.ID,
		DeviceName: v.DeviceName,
		Score:      v.Score,
		Version:    v.Version,
	}
	if len(v.Device.Parents) > 0 {
		r.DeviceClass = v.Device.Parents[len(v.Device.Parents)-1].Name
	}
	if v.Manufacturer != nil {
		r.Manufacturer = v.Manufacturer.Name
	}
	if v.OperatingSystem != nil {
		r.OSName = v.OperatingSystem.Name
	}
	return r
}

// extractSignals pulls fingerprinting signals from a DHCP packet.
func extractSignals(pkt *dhcpv4.DHCPv4, src *net.UDPAddr) engine.ProfileRequest {
	mac := pkt.ClientHWAddr

	req := engine.ProfileRequest{
		MAC:    net.HardwareAddr(mac),
		MACStr: store.CanonicalMAC(mac.String()), // canonical: AA-BB-CC-DD-EE-FF
	}

	// Option 55: Parameter Request List → DHCP fingerprint
	if paramList := pkt.ParameterRequestList(); len(paramList) > 0 {
		codes := make([]string, len(paramList))
		for i, code := range paramList {
			codes[i] = strconv.Itoa(int(code.Code()))
		}
		req.DHCPFingerprint = strings.Join(codes, ",")
	}

	// Option 60: Vendor Class Identifier
	if vc := pkt.Options.Get(dhcpv4.OptionClassIdentifier); vc != nil {
		req.DHCPVendor = string(vc)
	}

	// Option 12: Hostname
	if hn := pkt.Options.Get(dhcpv4.OptionHostName); hn != nil {
		req.Hostname = string(hn)
	}

	// Source IP (relay agent / giaddr or UDP source)
	if !pkt.GatewayIPAddr.IsUnspecified() {
		req.SourceIP = pkt.GatewayIPAddr.String()
	} else if src != nil {
		req.SourceIP = src.IP.String()
	}

	return req
}

// resultToProfile builds a CachedProfile from a DHCP capture + match result.
func resultToProfile(req engine.ProfileRequest, result *engine.MatchResult, fpHash int32, snapshotID int64) *store.CachedProfile {
	p := &store.CachedProfile{
		MAC:             req.MACStr,
		DHCPFingerprint: req.DHCPFingerprint,
		DHCPVendor:      req.DHCPVendor,
		Hostname:        req.Hostname,
		ProfileSource:   "dhcp",
		FPHash:          fpHash,
		SnapshotID:      snapshotID,
	}
	if result != nil {
		p.DeviceName = result.DeviceName
		p.DeviceClass = result.DeviceClass
		p.Manufacturer = result.Manufacturer
		p.OSName = result.OSName
		p.Version = result.Version
		if result.Score != 0 {
			p.Score = fmt.Sprintf("%d", result.Score)
		}
	}
	return p
}

func buildRawOptions(pkt *dhcpv4.DHCPv4) json.RawMessage {
	opts := make(map[string]string)
	for code, val := range pkt.Options {
		opts[fmt.Sprintf("%d", code)] = fmt.Sprintf("%x", val)
	}
	if len(opts) == 0 {
		return nil
	}
	data, _ := json.Marshal(opts)
	return data
}

func nullStr(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

// profileChanged reports whether the new match result represents a meaningful
// context change compared to the previously cached profile.
func profileChanged(cached *store.CachedProfile, result *engine.MatchResult) bool {
	if cached == nil || result == nil {
		return result != nil
	}
	return (result.DeviceName != "" && result.DeviceName != cached.DeviceName) ||
		(result.DeviceClass != "" && result.DeviceClass != cached.DeviceClass) ||
		(result.OSName != "" && result.OSName != cached.OSName)
}
