package dhcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/sqlc-dev/pqtype"
	"google.golang.org/protobuf/types/known/timestamppb"

	sqlcdb "profiler/internal/db"
	"profiler/internal/engine"
	"profiler/internal/fingerbank"
	"profiler/internal/grpcapi"
	contextv1 "profiler/internal/shared/proto/context/v1"
)

// Listener captures relayed DHCP packets and profiles devices.
type Listener struct {
	addr     string
	conn     *net.UDPConn
	eng      *engine.Engine
	queries  *sqlcdb.Queries // nil if PG unavailable
	fbAPI    *fingerbank.APIClient
	notifier *grpcapi.Notifier
}

// NewListener creates a passive DHCP listener.
// queries, fbAPI, and notifier may be nil.
func NewListener(addr string, eng *engine.Engine, queries *sqlcdb.Queries, fbAPI *fingerbank.APIClient, notifier *grpcapi.Notifier) *Listener {
	return &Listener{
		addr:     addr,
		eng:      eng,
		queries:  queries,
		fbAPI:    fbAPI,
		notifier: notifier,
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

	logDHCP().Debug("captured",
		"mac", req.MACStr,
		"fp", req.DHCPFingerprint,
		"vendor", req.DHCPVendor,
		"hostname", req.Hostname,
		"src", src,
	)

	// Profile via local engine
	result, err := l.eng.Match(req)
	if err != nil {
		// Try cloud API fallback
		if l.fbAPI != nil {
			result = l.cloudFallback(req)
		}
		if result == nil {
			logDHCP().Debug("no match", "mac", req.MACStr, "fp", req.DHCPFingerprint)
			// Still record the event even without a match
			l.recordEvent(ctx, req, nil, pkt)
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

	// Device class change detection
	if l.queries != nil {
		l.detectClassChange(ctx, req, result)
	}

	l.recordEvent(ctx, req, result, pkt)
}

func (l *Listener) detectClassChange(ctx context.Context, req engine.ProfileRequest, result *engine.MatchResult) {
	hw, err := net.ParseMAC(req.MACStr)
	if err != nil {
		return
	}
	ep, err := l.queries.GetEndpoint(ctx, pqtype.Macaddr{Addr: hw, Valid: true})
	if err != nil {
		return // not seen before, no change to detect
	}

	prevClass := ep.DeviceClass.String
	newClass := result.DeviceClass
	if prevClass != "" && newClass != "" && prevClass != newClass {
		logDHCP().Warn("device class change detected",
			"mac", req.MACStr,
			"previous_class", prevClass,
			"new_class", newClass,
			"previous_device", ep.DeviceName.String,
			"new_device", result.DeviceName,
			"new_score", result.Score,
		)
	}
}

// extractSignals pulls fingerprinting signals from a DHCP packet.
func extractSignals(pkt *dhcpv4.DHCPv4, src *net.UDPAddr) engine.ProfileRequest {
	mac := pkt.ClientHWAddr

	req := engine.ProfileRequest{
		MAC:    net.HardwareAddr(mac),
		MACStr: mac.String(),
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

func (l *Listener) cloudFallback(req engine.ProfileRequest) *engine.MatchResult {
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

func (l *Listener) recordEvent(ctx context.Context, req engine.ProfileRequest, result *engine.MatchResult, pkt *dhcpv4.DHCPv4) {
	if l.queries == nil {
		return
	}

	// Build raw options JSON
	rawOpts := buildRawOptions(pkt)

	params := sqlcdb.InsertProfileEventParams{
		Mac: pqtype.Macaddr{
			Addr:  req.MAC,
			Valid: true,
		},
		Source:          "dhcp",
		DhcpFingerprint: nullStr(req.DHCPFingerprint),
		DhcpVendor:      nullStr(req.DHCPVendor),
		Hostname:        nullStr(req.Hostname),
	}

	if req.SourceIP != "" {
		ip := net.ParseIP(req.SourceIP)
		if ip != nil {
			ipNet := net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}
			if ip.To4() == nil {
				ipNet.Mask = net.CIDRMask(128, 128)
			}
			params.SourceIp = pqtype.Inet{IPNet: ipNet, Valid: true}
		}
	}

	if rawOpts != nil {
		params.RawOptions = pqtype.NullRawMessage{RawMessage: rawOpts, Valid: true}
	}

	if result != nil {
		params.DeviceID = sql.NullInt32{Int32: int32(result.DeviceID), Valid: true}
		params.DeviceName = nullStr(result.DeviceName)
		params.DeviceClass = nullStr(result.DeviceClass)
		params.Manufacturer = nullStr(result.Manufacturer)
		params.OsName = nullStr(result.OSName)
		params.Version = nullStr(result.Version)
		params.Score = sql.NullInt16{Int16: int16(result.Score), Valid: true}
	}

	if _, err := l.queries.InsertProfileEvent(ctx, params); err != nil {
		logDHCP().Error("insert profile event failed", "error", err, "mac", req.MACStr)
		return
	}

	// Upsert endpoint summary
	epParams := sqlcdb.UpsertEndpointParams{
		Mac: params.Mac,
		DhcpFingerprint: params.DhcpFingerprint,
		DhcpVendor:      params.DhcpVendor,
		Hostname:        params.Hostname,
	}
	if result != nil {
		epParams.DeviceID = params.DeviceID
		epParams.DeviceName = params.DeviceName
		epParams.DeviceClass = params.DeviceClass
		epParams.Manufacturer = params.Manufacturer
		epParams.OsName = params.OsName
		epParams.Version = params.Version
		epParams.Score = params.Score
	}
	if err := l.queries.UpsertEndpoint(ctx, epParams); err != nil {
		logDHCP().Error("upsert endpoint failed", "error", err, "mac", req.MACStr)
	}

	// Notify gRPC subscribers about the context change
	if l.notifier != nil {
		l.notifier.Publish(&contextv1.ContextChange{
			Mac:       req.MACStr,
			Source:    "profiler",
			Type:      contextv1.ChangeType_CHANGE_TYPE_UPDATED,
			ChangedAt: timestamppb.Now(),
		})
	}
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
