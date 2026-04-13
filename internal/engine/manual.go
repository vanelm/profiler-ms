package engine

import (
	"context"
)

// ManualSignatureEntry holds the data needed to write a manual sig into BadgerDB.
type ManualSignatureEntry struct {
	DHCPFingerprint string
	DHCPVendor      string
	DeviceName      string
	DeviceClass     string
	Manufacturer    string
	OSName          string
	Version         string
	Score           int
}

// LoadManualSignatures loads manual fingerprint entries into the manual BadgerDB namespace.
// Called on startup to hydrate BadgerDB from PG.
func (e *Engine) LoadManualSignatures(sigs []ManualSignatureEntry) (int, error) {
	loaded := 0
	for _, sig := range sigs {
		if sig.DHCPFingerprint == "" {
			continue
		}

		entry := CombinationEntry{
			DeviceName:  sig.DeviceName,
			DeviceClass: sig.DeviceClass,
			DHCPVendor:  sig.DHCPVendor,
			Score:       sig.Score,
			Version:     sig.Version,
		}

		// Merge with existing entries for this fingerprint (multiple sigs can share a FP)
		existing, _ := e.store.getFP(nsManual, sig.DHCPFingerprint)
		existing = append(existing, entry)

		if err := e.store.PutManualFP(sig.DHCPFingerprint, existing); err != nil {
			return loaded, err
		}
		loaded++
	}
	logEngine().Info("manual signatures loaded into BadgerDB", "count", loaded)
	return loaded, nil
}

// SyncManualSignature writes a single manual signature to the manual BadgerDB namespace.
// Called after PG insert/update.
func (e *Engine) SyncManualSignature(sig ManualSignatureEntry) error {
	if sig.DHCPFingerprint == "" {
		return nil
	}

	entry := CombinationEntry{
		DeviceName:  sig.DeviceName,
		DeviceClass: sig.DeviceClass,
		DHCPVendor:  sig.DHCPVendor,
		Score:       sig.Score,
		Version:     sig.Version,
	}

	return e.store.PutManualFP(sig.DHCPFingerprint, []CombinationEntry{entry})
}

// ReloadManualSignatures clears the manual namespace and reloads from the given entries.
// Called after import or bulk changes.
func (e *Engine) ReloadManualSignatures(sigs []ManualSignatureEntry) (int, error) {
	if err := e.store.ClearManual(); err != nil {
		return 0, err
	}
	return e.LoadManualSignatures(sigs)
}

// ManualSignatureLoader is an interface for loading sigs from PG.
// Implemented by the store or HTTP handler layer.
type ManualSignatureLoader interface {
	ListEnabledManualSignatures(ctx context.Context) ([]ManualSignatureEntry, error)
}
