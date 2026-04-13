package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	badger "github.com/dgraph-io/badger/v4"
)

// Namespace prefixes for BadgerDB keys.
const (
	nsManual   = "m:" // manual signature namespace (highest precedence)
	nsUpstream = "u:" // upstream fingerbank namespace

	prefixFP  = "fp:"  // dhcp fingerprint → []CombinationEntry
	prefixDev = "dev:" // device_id → Device
	prefixOUI = "oui:" // mac prefix → MACVendor
	prefixDV  = "dv:"  // dhcp vendor hash → DHCPVendor
)

// FingerprintStore is the embedded key-value store for fingerprint lookups.
// It maintains two namespaces: manual (admin overrides) and upstream (Fingerbank DB).
type FingerprintStore struct {
	db   *badger.DB
	path string
}

// CombinationEntry is the value stored for each fingerprint key.
type CombinationEntry struct {
	DeviceID    int    `json:"d"`
	DHCPVendor  string `json:"v,omitempty"`
	Score       int    `json:"s"`
	Version     string `json:"ver,omitempty"`
	DeviceName  string `json:"dn,omitempty"`
	DeviceClass string `json:"dc,omitempty"`
}

// OpenStore opens or creates a BadgerDB at the given directory path.
func OpenStore(dir string) (*FingerprintStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}

	opts := badger.DefaultOptions(dir).
		WithLogger(nil). // silence badger internal logging
		WithValueLogFileSize(64 << 20)

	db, err := badger.Open(opts)
	if err != nil {
		return nil, fmt.Errorf("open badger: %w", err)
	}

	logEngine().Info("fingerprint store opened", "path", dir)
	return &FingerprintStore{db: db, path: dir}, nil
}

// OpenInMemory creates a BadgerDB backed by memory only (for tests).
func OpenInMemory() (*FingerprintStore, error) {
	opts := badger.DefaultOptions("").
		WithInMemory(true).
		WithLogger(nil)
	db, err := badger.Open(opts)
	if err != nil {
		return nil, err
	}
	return &FingerprintStore{db: db}, nil
}

// Close cleanly shuts down the store.
func (s *FingerprintStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Path returns the directory path of the store.
func (s *FingerprintStore) Path() string { return s.path }

// --- Write Operations ---

// PutManualFP writes a fingerprint entry into the manual namespace.
func (s *FingerprintStore) PutManualFP(dhcpFP string, entries []CombinationEntry) error {
	return s.putFP(nsManual, dhcpFP, entries)
}

// PutUpstreamFP writes a fingerprint entry into the upstream namespace.
func (s *FingerprintStore) PutUpstreamFP(dhcpFP string, entries []CombinationEntry) error {
	return s.putFP(nsUpstream, dhcpFP, entries)
}

// PutDevice writes a device record (used for both namespaces).
func (s *FingerprintStore) PutDevice(ns string, dev Device) error {
	key := fmt.Sprintf("%s%s%d", ns, prefixDev, dev.ID)
	return s.putJSON(key, dev)
}

// PutOUI writes an OUI → manufacturer mapping.
func (s *FingerprintStore) PutOUI(ns string, v MACVendor) error {
	key := fmt.Sprintf("%s%s%s", ns, prefixOUI, v.MAC)
	return s.putJSON(key, v)
}

func (s *FingerprintStore) putFP(ns, dhcpFP string, entries []CombinationEntry) error {
	key := fmt.Sprintf("%s%s%s", ns, prefixFP, dhcpFP)
	return s.putJSON(key, entries)
}

func (s *FingerprintStore) putJSON(key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", key, err)
	}
	return s.db.Update(func(txn *badger.Txn) error {
		return txn.Set([]byte(key), data)
	})
}

// --- Read Operations ---

// LookupFP tries manual namespace first, then upstream. Returns best matching entries.
func (s *FingerprintStore) LookupFP(dhcpFP string) ([]CombinationEntry, string, error) {
	// Manual first (highest precedence)
	entries, err := s.getFP(nsManual, dhcpFP)
	if err == nil && len(entries) > 0 {
		return entries, "manual", nil
	}

	// Upstream second
	entries, err = s.getFP(nsUpstream, dhcpFP)
	if err == nil && len(entries) > 0 {
		return entries, "upstream", nil
	}

	return nil, "", fmt.Errorf("no match for fingerprint %q", dhcpFP)
}

// GetDevice retrieves a device by ID, checking manual first then upstream.
func (s *FingerprintStore) GetDevice(id int) (*Device, error) {
	for _, ns := range []string{nsManual, nsUpstream} {
		key := fmt.Sprintf("%s%s%d", ns, prefixDev, id)
		var dev Device
		if err := s.getJSON(key, &dev); err == nil {
			return &dev, nil
		}
	}
	return nil, fmt.Errorf("device %d not found", id)
}

// GetOUI retrieves a manufacturer by MAC OUI prefix, checking manual first then upstream.
func (s *FingerprintStore) GetOUI(macPrefix string) (*MACVendor, error) {
	for _, ns := range []string{nsManual, nsUpstream} {
		key := fmt.Sprintf("%s%s%s", ns, prefixOUI, macPrefix)
		var v MACVendor
		if err := s.getJSON(key, &v); err == nil {
			return &v, nil
		}
	}
	return nil, fmt.Errorf("OUI %q not found", macPrefix)
}

func (s *FingerprintStore) getFP(ns, dhcpFP string) ([]CombinationEntry, error) {
	key := fmt.Sprintf("%s%s%s", ns, prefixFP, dhcpFP)
	var entries []CombinationEntry
	if err := s.getJSON(key, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *FingerprintStore) getJSON(key string, dst any) error {
	return s.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get([]byte(key))
		if err != nil {
			return err
		}
		return item.Value(func(val []byte) error {
			return json.Unmarshal(val, dst)
		})
	})
}

// --- Batch Writer ---

// BatchWriter accumulates writes and flushes them to BadgerDB using WriteBatch,
// which is orders of magnitude faster than individual Update() transactions.
type BatchWriter struct {
	wb *badger.WriteBatch
}

// NewBatchWriter creates a new batch writer backed by BadgerDB's WriteBatch.
// Call Flush() when done writing to commit all pending entries.
// Call Cancel() on error to discard pending writes.
func (s *FingerprintStore) NewBatchWriter() *BatchWriter {
	return &BatchWriter{wb: s.db.NewWriteBatch()}
}

// PutDevice writes a device record via the batch.
func (bw *BatchWriter) PutDevice(ns string, dev Device) error {
	key := fmt.Sprintf("%s%s%d", ns, prefixDev, dev.ID)
	return bw.putJSON(key, dev)
}

// PutOUI writes an OUI → manufacturer mapping via the batch.
func (bw *BatchWriter) PutOUI(ns string, v MACVendor) error {
	key := fmt.Sprintf("%s%s%s", ns, prefixOUI, v.MAC)
	return bw.putJSON(key, v)
}

// PutUpstreamFP writes a fingerprint entry into the upstream namespace via the batch.
func (bw *BatchWriter) PutUpstreamFP(dhcpFP string, entries []CombinationEntry) error {
	key := fmt.Sprintf("%s%s%s", nsUpstream, prefixFP, dhcpFP)
	return bw.putJSON(key, entries)
}

func (bw *BatchWriter) putJSON(key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", key, err)
	}
	return bw.wb.Set([]byte(key), data)
}

// Flush commits all pending writes. Must be called to persist data.
func (bw *BatchWriter) Flush() error {
	return bw.wb.Flush()
}

// Cancel discards all pending writes.
func (bw *BatchWriter) Cancel() {
	bw.wb.Cancel()
}

// --- Bulk Operations ---

// ClearUpstream removes all entries in the upstream namespace.
// Used before re-ingesting a new upstream database.
func (s *FingerprintStore) ClearUpstream() error {
	return s.clearNamespace(nsUpstream)
}

// ClearManual removes all entries in the manual namespace.
func (s *FingerprintStore) ClearManual() error {
	return s.clearNamespace(nsManual)
}

func (s *FingerprintStore) clearNamespace(ns string) error {
	prefix := []byte(ns)
	return s.db.DropPrefix(prefix)
}

// UpstreamDir returns the path for storing downloaded upstream SQLite files.
func (s *FingerprintStore) UpstreamDir() string {
	return filepath.Join(s.path, "upstream")
}

// KeyCount returns the number of keys matching each namespace prefix.
func (s *FingerprintStore) KeyCount() map[string]int {
	counts := map[string]int{
		"upstream_fingerprints": 0,
		"manual_fingerprints":  0,
		"upstream_devices":     0,
		"upstream_oui":         0,
	}
	_ = s.db.View(func(txn *badger.Txn) error {
		for label, prefix := range map[string]string{
			"upstream_fingerprints": nsUpstream + prefixFP,
			"manual_fingerprints":  nsManual + prefixFP,
			"upstream_devices":     nsUpstream + prefixDev,
			"upstream_oui":         nsUpstream + prefixOUI,
		} {
			opts := badger.DefaultIteratorOptions
			opts.PrefetchValues = false
			opts.Prefix = []byte(prefix)
			it := txn.NewIterator(opts)
			for it.Seek([]byte(prefix)); it.Valid(); it.Next() {
				counts[label]++
			}
			it.Close()
		}
		return nil
	})
	return counts
}
