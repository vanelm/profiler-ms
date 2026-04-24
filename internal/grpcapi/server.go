package grpcapi

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/sqlc-dev/pqtype"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	sqlcdb "profiler/internal/db"
	"profiler/internal/engine"
	"profiler/internal/fingerbank"
	contextv1 "profiler/internal/shared/proto/context/v1"
	"profiler/internal/store"
)

// Server implements the ContextProvider gRPC service for the profiler.
type Server struct {
	contextv1.UnimplementedContextProviderServer
	eng        *engine.Engine
	pg         *store.PostgresStore    // may be nil
	redis      *store.RedisStore       // may be nil
	fbAPI      *fingerbank.APIClient   // may be nil
	notifier   *Notifier
	grpcSrv    *grpc.Server
	cloudQueue *store.RedisCloudQueue  // may be nil
}

// NewServer creates a gRPC context provider server.
func NewServer(eng *engine.Engine, pg *store.PostgresStore, notifier *Notifier, redis *store.RedisStore, fbAPI *fingerbank.APIClient, cloudQueue *store.RedisCloudQueue) *Server {
	gs := grpc.NewServer(
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             5 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    15 * time.Second,
			Timeout: 5 * time.Second,
		}),
	)
	s := &Server{
		eng:        eng,
		pg:         pg,
		redis:      redis,
		fbAPI:      fbAPI,
		notifier:   notifier,
		grpcSrv:    gs,
		cloudQueue: cloudQueue,
	}
	contextv1.RegisterContextProviderServer(gs, s)

	hsrv := health.NewServer()
	hsrv.SetServingStatus("profiler", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(gs, hsrv)

	reflection.Register(gs)
	return s
}

// GRPCServer returns the underlying *grpc.Server for use with cmux.
func (s *Server) GRPCServer() *grpc.Server {
	return s.grpcSrv
}

// GracefulStop gracefully stops the gRPC server.
func (s *Server) GracefulStop() {
	if s.grpcSrv != nil {
		s.grpcSrv.GracefulStop()
	}
}

// GetDeviceContext returns profiling context for a device identified by MAC.
//
// Flow:
//  1. Redis cache hit → return immediately
//  2. PG endpoints hit → populate Redis + return
//  3. Total miss → enrich with local OUI, trigger async cloud lookup, return partial/empty
func (s *Server) GetDeviceContext(ctx context.Context, req *contextv1.DeviceContextRequest) (*contextv1.DeviceContextResponse, error) {
	mac := strings.TrimSpace(req.GetMac())
	if mac == "" {
		return nil, status.Error(codes.InvalidArgument, "mac is required")
	}

	canonical := canonicalizeMAC(mac)

	// 1. Redis cache hit — fast path
	if s.redis != nil {
		if profile, err := s.redis.GetProfile(ctx, canonical); err == nil && profile != nil {
			// If RADIUS is seeing this MAC and cloud hasn't run yet, enrich via queue.
			if s.fbAPI != nil && profile.CloudLookupStatus != "done" {
				s.enqueueCloudLookup(ctx, canonical)
			}
			logGRPC().Debug("GetDeviceContext: cache hit", "mac", canonical)
			return &contextv1.DeviceContextResponse{
				Source: "profiler",
				Status: "ready",
				Data:   profile.ToContextData(),
			}, nil
		}
	}

	// 2. PostgreSQL endpoint lookup
	if s.pg != nil {
		pqMac := parseMACToPQ(canonical)
		if pqMac.Valid {
			ep, err := s.pg.Queries.GetEndpoint(ctx, pqMac)
			if err == nil {
				profile := endpointToProfile(ep, canonical)
				// Enrich with local OUI lookup (fast, no IO)
				if vendor, e := s.eng.Store().GetOUI(normalizeOUI(canonical)); e == nil {
					if profile.Manufacturer == "" {
						profile.Manufacturer = vendor.Name
					}
					profile.OUI = vendor.MAC
				}
				// Cache in Redis
				if s.redis != nil {
					if e := s.redis.SetProfile(ctx, canonical, profile, s.redis.TTL); e != nil {
						logGRPC().Warn("redis set failed", "error", e)
					}
				}
			// If RADIUS is seeing this MAC and cloud hasn't run yet, enrich via queue.
			if s.fbAPI != nil && profile.CloudLookupStatus != "done" {
				s.enqueueCloudLookup(ctx, canonical)
			}
			logGRPC().Debug("GetDeviceContext: pg hit", "mac", canonical)
				return &contextv1.DeviceContextResponse{
					Source: "profiler",
					Status: "ready",
					Data:   profile.ToContextData(),
				}, nil
			}
		}
	}

	// 3. Total miss — return minimal data, write Redis placeholder, trigger async cloud lookup.
	// Placeholder tells DHCP listener that RADIUS cares about this MAC → triggers fuller profiling.
	data := map[string]string{"mac": mac}
	if vendor, err := s.eng.Store().GetOUI(normalizeOUI(canonical)); err == nil {
		data["manufacturer"] = vendor.Name
		data["oui"] = vendor.MAC
	}

	// Write "pending" placeholder so DHCP listener knows RADIUS is tracking this MAC.
	if s.redis != nil {
		placeholder := &store.CachedProfile{
			MAC:               canonical,
			CloudLookupStatus: "pending",
			ProfileSource:     "radius_miss",
		}
		if vendor, ok := data["manufacturer"]; ok {
			placeholder.Manufacturer = vendor
		}
		if oui, ok := data["oui"]; ok {
			placeholder.OUI = oui
		}
		_ = s.redis.SetProfile(ctx, canonical, placeholder, 7*24*time.Hour)
	}

	// Log radius_query event in PG async (best-effort).
	if s.pg != nil {
		pqMac := parseMACToPQ(canonical)
		if pqMac.Valid {
			go func() {
				bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_, _ = s.pg.Queries.InsertProfileEvent(bgCtx, sqlcdb.InsertProfileEventParams{
					Mac:       pqMac,
					EventType: "radius_query",
					Source:    "radius",
				})
			}()
		}
	}

	if s.fbAPI != nil {
		s.enqueueCloudLookup(ctx, canonical)
	}

	logGRPC().Debug("GetDeviceContext: miss, triggering async lookup", "mac", canonical)
	return &contextv1.DeviceContextResponse{
		Source: "profiler",
		Status: "pending",
		Data:   data,
	}, nil
}

// enqueueCloudLookup enqueues the MAC for background lookup via the Redis Streams queue.
// If no cloud queue is configured (Redis unavailable at startup), it is a no-op.
func (s *Server) enqueueCloudLookup(ctx context.Context, mac string) {
	if s.cloudQueue == nil {
		return
	}
	job := store.CloudLookupJob{MAC: mac}
	// Best-effort; errors are logged but not returned to the caller.
	if _, err := s.cloudQueue.EnqueueCloudLookup(ctx, job); err != nil {
		logGRPC().Warn("enqueueCloudLookup failed", "mac", mac, "error", err)
	}
}

// GetNASContext returns context for a NAS/AP device.
func (s *Server) GetNASContext(ctx context.Context, req *contextv1.DeviceContextRequest) (*contextv1.DeviceContextResponse, error) {
	return s.GetDeviceContext(ctx, req)
}

// WatchContextChanges streams context change notifications to subscribers.
func (s *Server) WatchContextChanges(req *contextv1.WatchRequest, stream grpc.ServerStreamingServer[contextv1.ContextChange]) error {
	ch, unsub := s.notifier.Subscribe(req.GetMacs())
	defer unsub()

	ctx := stream.Context()
	for {
		select {
		case <-ctx.Done():
			return nil
		case event, ok := <-ch:
			if !ok {
				return nil
			}
			if err := stream.Send(event); err != nil {
				return err
			}
		}
	}
}

func (s *Server) DescribeFields(_ context.Context, _ *contextv1.DescribeFieldsRequest) (*contextv1.DescribeFieldsResponse, error) {
	return &contextv1.DescribeFieldsResponse{
		Source: "profiler",
		Fields: []*contextv1.FieldDescriptor{
			{Name: "mac", Type: "string", Description: "Device MAC address"},
			{Name: "manufacturer", Type: "string", Description: "Manufacturer name (from OUI or endpoint DB)"},
			{Name: "oui", Type: "string", Description: "OUI prefix"},
			{Name: "device_name", Type: "string", Description: "Profiled device name"},
			{Name: "device_class", Type: "string", Description: "Device classification"},
			{Name: "os_name", Type: "string", Description: "Operating system"},
			{Name: "version", Type: "string", Description: "OS or firmware version"},
			{Name: "dhcp_fingerprint", Type: "string", Description: "DHCP fingerprint string"},
			{Name: "dhcp_vendor", Type: "string", Description: "DHCP vendor class"},
			{Name: "hostname", Type: "string", Description: "Hostname from DHCP/DNS"},
			{Name: "score", Type: "number", Description: "Profiling confidence score"},
			{Name: "last_seen", Type: "string", Description: "Last seen timestamp (RFC 3339)"},
		},
	}, nil
}

// EmitChange is a convenience wrapper around the notifier for external callers.
func (s *Server) EmitChange(mac, changeType string) {
	ct := contextv1.ChangeType_CHANGE_TYPE_UPDATED
	switch changeType {
	case "created":
		ct = contextv1.ChangeType_CHANGE_TYPE_CREATED
	case "deleted":
		ct = contextv1.ChangeType_CHANGE_TYPE_DELETED
	case "expired":
		ct = contextv1.ChangeType_CHANGE_TYPE_EXPIRED
	}

	s.notifier.Publish(&contextv1.ContextChange{
		Mac:       mac,
		Source:    "profiler",
		Type:      ct,
		ChangedAt: timestamppb.Now(),
	})
}

// endpointToProfile converts a PG endpoint record to a CachedProfile.
func endpointToProfile(ep sqlcdb.ProfilerEndpoint, mac string) *store.CachedProfile {
	p := &store.CachedProfile{
		MAC:           mac,
		ProfileSource: "endpoint",
		LastSeen:      ep.LastSeen.UTC().Format("2006-01-02T15:04:05Z"),
	}
	if ep.DeviceName.Valid {
		p.DeviceName = ep.DeviceName.String
	}
	if ep.DeviceClass.Valid {
		p.DeviceClass = ep.DeviceClass.String
	}
	if ep.Manufacturer.Valid {
		p.Manufacturer = ep.Manufacturer.String
	}
	if ep.OsName.Valid {
		p.OSName = ep.OsName.String
	}
	if ep.Version.Valid {
		p.Version = ep.Version.String
	}
	if ep.DhcpFingerprint.Valid {
		p.DHCPFingerprint = ep.DhcpFingerprint.String
	}
	if ep.DhcpVendor.Valid {
		p.DHCPVendor = ep.DhcpVendor.String
	}
	if ep.Hostname.Valid {
		p.Hostname = ep.Hostname.String
	}
	if ep.Score.Valid {
		p.Score = fmt.Sprintf("%d", ep.Score.Int16)
	}
	return p
}

// canonicalizeMAC normalizes a MAC address to the project-wide canonical form: "AA-BB-CC-DD-EE-FF".
// See store.CanonicalMAC for details.
func canonicalizeMAC(mac string) string {
	return store.CanonicalMAC(mac)
}

// normalizeOUI extracts a 6-char uppercase OUI prefix from a MAC string.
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

// parseMACToPQ converts a MAC string to pqtype.Macaddr.
func parseMACToPQ(mac string) pqtype.Macaddr {
	mac = strings.ReplaceAll(mac, "-", ":")
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return pqtype.Macaddr{}
	}
	return pqtype.Macaddr{Addr: hw, Valid: true}
}

func nullStr(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

// Server implements the ContextProvider gRPC service for the profiler.
