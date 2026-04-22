package httpapi

import (
	"time"

	sqlcdb "profiler/internal/db"
	"profiler/internal/store"
)

// endpointResponse is the JSON-serializable view of a ProfilerEndpoint.
type endpointResponse struct {
	MAC             string     `json:"mac"`
	FirstSeen       time.Time  `json:"first_seen"`
	LastSeen        time.Time  `json:"last_seen"`
	DeviceID        *int32     `json:"device_id,omitempty"`
	DeviceName      *string    `json:"device_name,omitempty"`
	DeviceClass     *string    `json:"device_class,omitempty"`
	Manufacturer    *string    `json:"manufacturer,omitempty"`
	OSName          *string    `json:"os_name,omitempty"`
	Version         *string    `json:"version,omitempty"`
	Score           *int16     `json:"score,omitempty"`
	DHCPFingerprint *string    `json:"dhcp_fingerprint,omitempty"`
	DHCPVendor      *string    `json:"dhcp_vendor,omitempty"`
	FPHash          *int32     `json:"fp_hash,omitempty"`
	Hostname        *string    `json:"hostname,omitempty"`
	EventCount      int32      `json:"event_count"`
	IsManual        bool       `json:"is_manual"`
	Notes           *string    `json:"notes,omitempty"`
}

// profileEventResponse is the JSON-serializable view of a ProfilerProfileEvent.
type profileEventResponse struct {
	ID         int64      `json:"id"`
	MAC        string     `json:"mac"`
	OccurredAt time.Time  `json:"occurred_at"`
	EventType  string     `json:"event_type"`
	Source     string     `json:"source"`
	SnapshotID *int64     `json:"snapshot_id,omitempty"`
	Notes      *string    `json:"notes,omitempty"`
}

// profileSnapshotResponse is the JSON-serializable view of a ProfilerProfileSnapshot.
type profileSnapshotResponse struct {
	ID              int64      `json:"id"`
	MAC             string     `json:"mac"`
	FirstSeenAt     time.Time  `json:"first_seen_at"`
	LastSeenAt      time.Time  `json:"last_seen_at"`
	DHCPFingerprint *string    `json:"dhcp_fingerprint,omitempty"`
	DHCPVendor      *string    `json:"dhcp_vendor,omitempty"`
	FPHash          *int32     `json:"fp_hash,omitempty"`
	Source          string     `json:"source"`
	DeviceID        *int32     `json:"device_id,omitempty"`
	DeviceName      *string    `json:"device_name,omitempty"`
	DeviceClass     *string    `json:"device_class,omitempty"`
	Manufacturer    *string    `json:"manufacturer,omitempty"`
	OSName          *string    `json:"os_name,omitempty"`
	Version         *string    `json:"version,omitempty"`
	Score           *int16     `json:"score,omitempty"`
	IsCurrent       bool       `json:"is_current"`
}

func endpointToResponse(ep sqlcdb.ProfilerEndpoint) endpointResponse {
	mac := store.CanonicalMAC(ep.Mac.Addr.String())
	r := endpointResponse{
		MAC:        mac,
		FirstSeen:  ep.FirstSeen,
		LastSeen:   ep.LastSeen,
		EventCount: ep.EventCount,
		IsManual:   ep.IsManual,
	}
	if ep.DeviceID.Valid    { r.DeviceID = &ep.DeviceID.Int32 }
	if ep.DeviceName.Valid  { r.DeviceName = &ep.DeviceName.String }
	if ep.DeviceClass.Valid { r.DeviceClass = &ep.DeviceClass.String }
	if ep.Manufacturer.Valid { r.Manufacturer = &ep.Manufacturer.String }
	if ep.OsName.Valid      { r.OSName = &ep.OsName.String }
	if ep.Version.Valid     { r.Version = &ep.Version.String }
	if ep.Score.Valid       { r.Score = &ep.Score.Int16 }
	if ep.DhcpFingerprint.Valid { r.DHCPFingerprint = &ep.DhcpFingerprint.String }
	if ep.DhcpVendor.Valid  { r.DHCPVendor = &ep.DhcpVendor.String }
	if ep.FpHash.Valid      { r.FPHash = &ep.FpHash.Int32 }
	if ep.Hostname.Valid    { r.Hostname = &ep.Hostname.String }
	if ep.Notes.Valid       { r.Notes = &ep.Notes.String }
	return r
}

func eventToResponse(ev sqlcdb.ProfilerProfileEvent) profileEventResponse {
	r := profileEventResponse{
		ID:         ev.ID,
		MAC:        store.CanonicalMAC(ev.Mac.Addr.String()),
		OccurredAt: ev.OccurredAt,
		EventType:  ev.EventType,
		Source:     ev.Source,
	}
	if ev.SnapshotID.Valid { r.SnapshotID = &ev.SnapshotID.Int64 }
	if ev.Notes.Valid      { r.Notes = &ev.Notes.String }
	return r
}

func snapshotToResponse(s sqlcdb.ProfilerProfileSnapshot) profileSnapshotResponse {
	r := profileSnapshotResponse{
		ID:          s.ID,
		MAC:         store.CanonicalMAC(s.Mac.Addr.String()),
		FirstSeenAt: s.FirstSeenAt,
		LastSeenAt:  s.LastSeenAt,
		Source:      s.Source,
		IsCurrent:   s.IsCurrent,
	}
	if s.DhcpFingerprint.Valid { r.DHCPFingerprint = &s.DhcpFingerprint.String }
	if s.DhcpVendor.Valid      { r.DHCPVendor = &s.DhcpVendor.String }
	if s.FpHash.Valid          { r.FPHash = &s.FpHash.Int32 }
	if s.DeviceID.Valid        { r.DeviceID = &s.DeviceID.Int32 }
	if s.DeviceName.Valid      { r.DeviceName = &s.DeviceName.String }
	if s.DeviceClass.Valid     { r.DeviceClass = &s.DeviceClass.String }
	if s.Manufacturer.Valid    { r.Manufacturer = &s.Manufacturer.String }
	if s.OsName.Valid          { r.OSName = &s.OsName.String }
	if s.Version.Valid         { r.Version = &s.Version.String }
	if s.Score.Valid           { r.Score = &s.Score.Int16 }
	return r
}
