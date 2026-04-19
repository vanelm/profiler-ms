package grpcapi

import (
	"context"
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

	"profiler/internal/engine"
	contextv1 "profiler/internal/shared/proto/context/v1"
	"profiler/internal/store"
)

// Server implements the ContextProvider gRPC service for the profiler.
type Server struct {
	contextv1.UnimplementedContextProviderServer
	eng      *engine.Engine
	pg       *store.PostgresStore // may be nil
	notifier *Notifier
	grpcSrv  *grpc.Server
}

// NewServer creates a gRPC context provider server.
func NewServer(eng *engine.Engine, pg *store.PostgresStore, notifier *Notifier) *Server {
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
		eng:      eng,
		pg:       pg,
		notifier: notifier,
		grpcSrv:  gs,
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
func (s *Server) GetDeviceContext(ctx context.Context, req *contextv1.DeviceContextRequest) (*contextv1.DeviceContextResponse, error) {
	mac := strings.TrimSpace(req.GetMac())
	if mac == "" {
		return nil, status.Error(codes.InvalidArgument, "mac is required")
	}

	data := make(map[string]string)
	data["mac"] = mac

	// Try OUI lookup from BadgerDB
	if len(mac) >= 8 {
		ouiPrefix := normalizeOUI(mac)
		if vendor, err := s.eng.Store().GetOUI(ouiPrefix); err == nil {
			data["manufacturer"] = vendor.Name
			data["oui"] = vendor.MAC
		}
	}

	// Try full endpoint record from PG
	if s.pg != nil {
		pqMac := parseMACToPQ(mac)
		if pqMac.Valid {
			ep, err := s.pg.Queries.GetEndpoint(ctx, pqMac)
			if err == nil {
				if ep.DeviceName.Valid {
					data["device_name"] = ep.DeviceName.String
				}
				if ep.DeviceClass.Valid {
					data["device_class"] = ep.DeviceClass.String
				}
				if ep.Manufacturer.Valid && data["manufacturer"] == "" {
					data["manufacturer"] = ep.Manufacturer.String
				}
				if ep.OsName.Valid {
					data["os_name"] = ep.OsName.String
				}
				if ep.Version.Valid {
					data["version"] = ep.Version.String
				}
				if ep.DhcpFingerprint.Valid {
					data["dhcp_fingerprint"] = ep.DhcpFingerprint.String
				}
				if ep.DhcpVendor.Valid {
					data["dhcp_vendor"] = ep.DhcpVendor.String
				}
				if ep.Hostname.Valid {
					data["hostname"] = ep.Hostname.String
				}
				if ep.Score.Valid {
					data["score"] = fmt.Sprintf("%d", ep.Score.Int16)
				}
				data["last_seen"] = ep.LastSeen.UTC().Format("2006-01-02T15:04:05Z")
			}
		}
	}

	resp := &contextv1.DeviceContextResponse{
		Source: "profiler",
		Status: "ready",
		Data:   data,
	}

	// If we only have the MAC (nothing found), still return ready with minimal data
	logGRPC().Debug("GetDeviceContext", "mac", mac, "fields", len(data))
	return resp, nil
}

// GetNASContext returns context for a NAS/AP device.
// For the profiler, this is the same as GetDeviceContext — we profile
// infrastructure devices the same way as endpoint devices.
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

// normalizeOUI extracts a 6-char uppercase OUI prefix from a MAC string.
func normalizeOUI(mac string) string {
	mac = strings.ToUpper(mac)
	mac = strings.ReplaceAll(mac, "-", ":")
	parts := strings.SplitN(mac, ":", 4)
	if len(parts) >= 3 {
		return parts[0] + ":" + parts[1] + ":" + parts[2]
	}
	// Bare hex format like "001A2B"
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
