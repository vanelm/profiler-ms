package engine

import (
	"fmt"
	"strings"
)

// Engine is the profiling engine that matches signals against the fingerprint store.
type Engine struct {
	store *FingerprintStore
}

// NewEngine creates a profiling engine backed by the given store.
func NewEngine(store *FingerprintStore) *Engine {
	return &Engine{store: store}
}

// Store returns the underlying fingerprint store.
func (e *Engine) Store() *FingerprintStore { return e.store }

// Match profiles a device based on collected signals.
// Returns the best MatchResult or an error if nothing matches locally.
func (e *Engine) Match(req ProfileRequest) (*MatchResult, error) {
	if req.DHCPFingerprint == "" {
		return nil, fmt.Errorf("dhcp_fingerprint is required")
	}

	// Normalize: trim spaces around each option code
	fp := normalizeFP(req.DHCPFingerprint)

	entries, source, err := e.store.LookupFP(fp)
	if err != nil {
		return nil, err
	}

	best := selectBest(entries, req.DHCPVendor)

	// Resolve device details
	result := &MatchResult{
		DeviceID:    best.DeviceID,
		DeviceName:  best.DeviceName,
		DeviceClass: best.DeviceClass,
		Version:     best.Version,
		Score:       best.Score,
		Source:      source,
	}

	// Enrich with device tree if name/class not in combination entry
	if result.DeviceName == "" || result.DeviceClass == "" {
		if dev, err := e.store.GetDevice(best.DeviceID); err == nil {
			if result.DeviceName == "" {
				result.DeviceName = dev.Name
			}
			// Walk up to get top-level class
			if result.DeviceClass == "" {
				result.DeviceClass = e.resolveClass(dev)
			}
		}
	}

	// Enrich with OUI manufacturer
	if req.MACStr != "" && len(req.MACStr) >= 8 {
		ouiPrefix := normalizeOUI(req.MACStr)
		if vendor, err := e.store.GetOUI(ouiPrefix); err == nil {
			result.Manufacturer = vendor.Name
		}
	}

	logEngine().Debug("match result",
		"mac", req.MACStr,
		"fp", fp,
		"device", result.DeviceName,
		"class", result.DeviceClass,
		"score", result.Score,
		"source", result.Source,
	)

	return result, nil
}

// selectBest picks the best combination entry, preferring vendor match.
func selectBest(entries []CombinationEntry, dhcpVendor string) CombinationEntry {
	if len(entries) == 1 {
		return entries[0]
	}

	var best CombinationEntry
	bestScore := -1

	for _, e := range entries {
		score := e.Score
		// Boost score if DHCP vendor matches
		if dhcpVendor != "" && e.DHCPVendor != "" &&
			strings.EqualFold(e.DHCPVendor, dhcpVendor) {
			score += 10
		}
		if score > bestScore {
			bestScore = score
			best = e
		}
	}
	return best
}

// resolveClass walks up the device tree to find the top-level class name.
func (e *Engine) resolveClass(dev *Device) string {
	seen := make(map[int]bool)
	current := dev
	for current.ParentID != 0 && !seen[current.ID] {
		seen[current.ID] = true
		parent, err := e.store.GetDevice(current.ParentID)
		if err != nil {
			break
		}
		current = parent
	}
	return current.Name
}

// normalizeFP trims whitespace around each option code in a DHCP fingerprint.
func normalizeFP(fp string) string {
	parts := strings.Split(fp, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return strings.Join(parts, ",")
}

// normalizeOUI extracts the first 8 chars of a MAC (e.g., "00:1A:2B") for OUI lookup.
func normalizeOUI(mac string) string {
	mac = strings.ToUpper(strings.ReplaceAll(mac, "-", ":"))
	if len(mac) >= 8 {
		return mac[:8]
	}
	return mac
}
