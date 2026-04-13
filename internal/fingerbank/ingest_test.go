package fingerbank

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"profiler/internal/engine"
)

// createTestSQLiteDB creates a minimal Fingerbank-format SQLite DB for testing.
func createTestSQLiteDB(t *testing.T, dir string) string {
	t.Helper()
	dbPath := filepath.Join(dir, "test_fingerbank.sqlite3")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	stmts := []string{
		`CREATE TABLE dhcp_fingerprint (id INTEGER PRIMARY KEY, value TEXT)`,
		`CREATE TABLE dhcp_vendor (id INTEGER PRIMARY KEY, value TEXT)`,
		`CREATE TABLE device (id INTEGER PRIMARY KEY, name TEXT, parent_id INTEGER, virtual_parent_id INTEGER)`,
		`CREATE TABLE mac_vendor (id INTEGER PRIMARY KEY, mac TEXT, name TEXT)`,
		`CREATE TABLE combination (id INTEGER PRIMARY KEY, dhcp_fingerprint_id INTEGER, dhcp_vendor_id INTEGER, user_agent_id INTEGER, mac_vendor_id INTEGER, device_id INTEGER, score INTEGER, version TEXT)`,

		// Devices: hierarchy Windows > Windows 10
		`INSERT INTO device VALUES (1, 'Operating System', 0, 0)`,
		`INSERT INTO device VALUES (10, 'Windows', 1, 0)`,
		`INSERT INTO device VALUES (100, 'Windows 10', 10, 0)`,
		`INSERT INTO device VALUES (200, 'Apple iPhone', 1, 0)`,

		// DHCP Fingerprints
		`INSERT INTO dhcp_fingerprint VALUES (1, '1,15,3,6,44,46,47,31,33,121,249,43')`,
		`INSERT INTO dhcp_fingerprint VALUES (2, '1,3,6,15,119,252')`,

		// DHCP Vendors
		`INSERT INTO dhcp_vendor VALUES (1, 'MSFT 5.0')`,

		// MAC Vendors
		`INSERT INTO mac_vendor VALUES (1, '00:1A:2B', 'Apple, Inc.')`,
		`INSERT INTO mac_vendor VALUES (2, 'D4:F5:47', 'Microsoft Corporation')`,

		// Combinations
		`INSERT INTO combination VALUES (1, 1, 1, NULL, NULL, 100, 80, '10')`,
		`INSERT INTO combination VALUES (2, 2, NULL, NULL, NULL, 200, 75, '')`,
	}

	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}

	return dbPath
}

func TestIngestAndMatch(t *testing.T) {
	dir := t.TempDir()
	dbPath := createTestSQLiteDB(t, dir)

	store, err := engine.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Ingest
	if err := Ingest(dbPath, store, nil); err != nil {
		t.Fatal(err)
	}

	eng := engine.NewEngine(store)

	// Test 1: Windows fingerprint with vendor
	result, err := eng.Match(engine.ProfileRequest{
		DHCPFingerprint: "1,15,3,6,44,46,47,31,33,121,249,43",
		DHCPVendor:      "MSFT 5.0",
		MACStr:          "D4:F5:47:AA:BB:CC",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.DeviceName != "Windows 10" {
		t.Errorf("expected Windows 10, got %q", result.DeviceName)
	}
	if result.Score != 80 {
		t.Errorf("expected score=80, got %d", result.Score)
	}
	if result.Manufacturer != "Microsoft Corporation" {
		t.Errorf("expected manufacturer=Microsoft Corporation, got %q", result.Manufacturer)
	}

	// Test 2: iPhone fingerprint
	result2, err := eng.Match(engine.ProfileRequest{
		DHCPFingerprint: "1,3,6,15,119,252",
		MACStr:          "00:1A:2B:DD:EE:FF",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result2.DeviceName != "Apple iPhone" {
		t.Errorf("expected Apple iPhone, got %q", result2.DeviceName)
	}
	if result2.Manufacturer != "Apple, Inc." {
		t.Errorf("expected Apple, Inc., got %q", result2.Manufacturer)
	}
}

func TestIngestMissingTable(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "bad.sqlite3")

	// Create empty SQLite DB (no tables)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	store, err := engine.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	err = Ingest(dbPath, store, nil)
	if err == nil {
		t.Error("expected error for missing tables")
	}
}

func TestIngestFileNotFound(t *testing.T) {
	store, err := engine.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	err = Ingest("/nonexistent/path/db.sqlite3", store, nil)
	if err == nil {
		t.Error("expected error for missing file")
	}
}

func TestDownloadNoKey(t *testing.T) {
	_, err := Download("", os.TempDir(), false, nil)
	if err == nil {
		t.Error("expected error when API key is empty")
	}
}
