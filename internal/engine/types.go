package engine

import "net"

// Device represents a node in the Fingerbank device hierarchy tree.
// Example path: "Galaxy S6 → Samsung Android → Generic Android → Phone, Tablet or Wearable"
type Device struct {
	ID              int    `json:"id"`
	Name            string `json:"name"`
	ParentID        int    `json:"parent_id,omitempty"`
	VirtualParentID int    `json:"virtual_parent_id,omitempty"`
}

// DHCPFingerprint is an ordered, comma-separated list of DHCP option codes
// from the Parameter Request List (option 55).
// Example: "1,15,3,6,44,46,47,31,33,121,249,43"
type DHCPFingerprint struct {
	ID    int    `json:"id"`
	Value string `json:"value"`
}

// DHCPVendor is the Vendor Class Identifier from DHCP option 60.
// Example: "MSFT 5.0"
type DHCPVendor struct {
	ID    int    `json:"id"`
	Value string `json:"value"`
}

// MACVendor maps an OUI prefix (first 3 bytes of a MAC) to a manufacturer name.
type MACVendor struct {
	ID   int    `json:"id"`
	MAC  string `json:"mac"`  // first 6 hex chars, e.g. "00:1A:2B"
	Name string `json:"name"` // e.g. "Apple, Inc."
}

// Combination is the core matching record that maps a set of fingerprinting
// signals to a device. This is the primary lookup unit in the fingerprint DB.
type Combination struct {
	ID                int    `json:"id"`
	DHCPFingerprintID int    `json:"dhcp_fingerprint_id,omitempty"`
	DHCPVendorID      int    `json:"dhcp_vendor_id,omitempty"`
	UserAgentID       int    `json:"user_agent_id,omitempty"`
	MACVendorID       int    `json:"mac_vendor_id,omitempty"`
	DeviceID          int    `json:"device_id"`
	Score             int    `json:"score"`
	Version           string `json:"version,omitempty"`
}

// ProfileRequest contains the signals collected for a single device to be profiled.
type ProfileRequest struct {
	MAC net.HardwareAddr `json:"-"`
	// MACStr MUST always be in canonical form "AA-BB-CC-DD-EE-FF" (uppercase, hyphen-separated).
	// Use store.CanonicalMAC() to normalize any input before setting this field.
	MACStr          string `json:"mac"`
	DHCPFingerprint string `json:"dhcp_fingerprint"` // comma-separated option codes
	DHCPVendor      string `json:"dhcp_vendor"`
	Hostname        string `json:"hostname,omitempty"`
	UserAgent       string `json:"user_agent,omitempty"`
	SourceIP        string `json:"source_ip,omitempty"` // relay agent / giaddr
}

// MatchResult is the output of the profiling engine for a single device.
type MatchResult struct {
	DeviceID     int    `json:"device_id"`
	DeviceName   string `json:"device_name"`
	DeviceClass  string `json:"device_class"`
	Manufacturer string `json:"manufacturer,omitempty"`
	OSName       string `json:"os_name,omitempty"`
	Version      string `json:"version,omitempty"`
	Score        int    `json:"score"`  // 0-100 confidence
	Source       string `json:"source"` // "manual", "upstream", "api"
}

// ManualSignature is an admin-defined override that takes precedence over upstream DB entries.
type ManualSignature struct {
	ID              int    `json:"id"`
	DHCPFingerprint string `json:"dhcp_fingerprint,omitempty"`
	DHCPVendor      string `json:"dhcp_vendor,omitempty"`
	MACPrefix       string `json:"mac_prefix,omitempty"` // OUI prefix
	HostnameRegex   string `json:"hostname_regex,omitempty"`
	DeviceName      string `json:"device_name"`
	DeviceClass     string `json:"device_class"`
	Manufacturer    string `json:"manufacturer,omitempty"`
	OSName          string `json:"os_name,omitempty"`
	Version         string `json:"version,omitempty"`
	Score           int    `json:"score"`
	Enabled         bool   `json:"enabled"`
}
