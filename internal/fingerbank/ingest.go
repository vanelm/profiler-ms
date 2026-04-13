package fingerbank

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite"

	"profiler/internal/engine"
)

// Ingest reads a Fingerbank upstream SQLite database and writes all entries
// into the upstream namespace of the given FingerprintStore.
// It clears the upstream namespace first, then bulk-loads everything using
// BadgerDB's WriteBatch for dramatically faster writes.
// If prog is non-nil, ingestion progress is reported to it.
func Ingest(dbPath string, store *engine.FingerprintStore, prog *Progress) error {
	logFingerbank().Info("ingesting upstream DB", "path", dbPath)

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	defer db.Close()

	// Verify tables exist
	tables := []string{"dhcp_fingerprint", "combination", "device", "mac_vendor"}
	for _, t := range tables {
		var name string
		err := db.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", t).Scan(&name)
		if err != nil {
			return fmt.Errorf("required table %q not found: %w", t, err)
		}
	}

	// Clear upstream before re-ingesting
	if err := store.ClearUpstream(); err != nil {
		return fmt.Errorf("clear upstream: %w", err)
	}

	// Query totals for progress reporting
	var devTotal, ouiTotal, fpTotal int64
	if prog != nil {
		_ = db.QueryRow("SELECT COUNT(*) FROM device").Scan(&devTotal)
		_ = db.QueryRow("SELECT COUNT(*) FROM mac_vendor").Scan(&ouiTotal)
		_ = db.QueryRow(`SELECT COUNT(DISTINCT f.id) FROM combination c JOIN dhcp_fingerprint f ON c.dhcp_fingerprint_id = f.id WHERE f.value IS NOT NULL AND f.value != ''`).Scan(&fpTotal)
	}

	// Use WriteBatch for all phases — orders of magnitude faster than individual txns
	bw := store.NewBatchWriter()
	defer bw.Cancel() // no-op after successful Flush

	// 1. Load devices
	if prog != nil {
		prog.begin("ingesting:devices", devTotal)
	}
	devCount, err := ingestDevices(db, bw, prog)
	if err != nil {
		return fmt.Errorf("ingest devices: %w", err)
	}

	// 2. Load OUI / MAC vendors
	if prog != nil {
		prog.begin("ingesting:oui", ouiTotal)
	}
	ouiCount, err := ingestOUI(db, bw, prog)
	if err != nil {
		return fmt.Errorf("ingest OUI: %w", err)
	}

	// 3. Load combinations keyed by DHCP fingerprint
	if prog != nil {
		prog.begin("ingesting:fingerprints", fpTotal)
	}
	fpCount, err := ingestCombinations(db, bw, prog)
	if err != nil {
		return fmt.Errorf("ingest combinations: %w", err)
	}

	// Commit all batched writes
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("flush batch: %w", err)
	}

	logFingerbank().Info("ingestion complete",
		"devices", devCount, "oui_entries", ouiCount, "fingerprints", fpCount)
	return nil
}

func ingestDevices(db *sql.DB, bw *engine.BatchWriter, prog *Progress) (int, error) {
	rows, err := db.Query("SELECT id, COALESCE(name,''), COALESCE(parent_id,0), COALESCE(virtual_parent_id,0) FROM device")
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	count := 0
	for rows.Next() {
		var d engine.Device
		if err := rows.Scan(&d.ID, &d.Name, &d.ParentID, &d.VirtualParentID); err != nil {
			return count, err
		}
		if err := bw.PutDevice("u:", d); err != nil {
			return count, err
		}
		count++
		if prog != nil && count%5000 == 0 {
			prog.set(int64(count))
		}
	}
	if prog != nil {
		prog.set(int64(count))
	}
	return count, rows.Err()
}

func ingestOUI(db *sql.DB, bw *engine.BatchWriter, prog *Progress) (int, error) {
	rows, err := db.Query("SELECT id, COALESCE(mac,''), COALESCE(name,'') FROM mac_vendor")
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	count := 0
	for rows.Next() {
		var v engine.MACVendor
		if err := rows.Scan(&v.ID, &v.MAC, &v.Name); err != nil {
			return count, err
		}
		if err := bw.PutOUI("u:", v); err != nil {
			return count, err
		}
		count++
		if prog != nil && count%10000 == 0 {
			prog.set(int64(count))
		}
	}
	if prog != nil {
		prog.set(int64(count))
	}
	return count, rows.Err()
}

func ingestCombinations(db *sql.DB, bw *engine.BatchWriter, prog *Progress) (int, error) {
	// Group combinations by DHCP fingerprint value
	query := `
		SELECT
			f.value AS fp_value,
			c.device_id,
			COALESCE(c.score, 0) AS score,
			COALESCE(c.version, '') AS version,
			COALESCE(d.name, '') AS device_name,
			COALESCE(dv.value, '') AS dhcp_vendor
		FROM combination c
		JOIN dhcp_fingerprint f ON c.dhcp_fingerprint_id = f.id
		LEFT JOIN device d ON c.device_id = d.id
		LEFT JOIN dhcp_vendor dv ON c.dhcp_vendor_id = dv.id
		WHERE f.value IS NOT NULL AND f.value != ''
		ORDER BY f.value, c.score DESC
	`
	rows, err := db.Query(query)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	fpMap := make(map[string][]engine.CombinationEntry)
	for rows.Next() {
		var fpVal, devName, dhcpVendor, version string
		var deviceID, score int
		if err := rows.Scan(&fpVal, &deviceID, &score, &version, &devName, &dhcpVendor); err != nil {
			return 0, err
		}
		fpMap[fpVal] = append(fpMap[fpVal], engine.CombinationEntry{
			DeviceID:   deviceID,
			Score:      score,
			Version:    version,
			DeviceName: devName,
			DHCPVendor: dhcpVendor,
		})
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	count := 0
	for fp, entries := range fpMap {
		if err := bw.PutUpstreamFP(fp, entries); err != nil {
			return 0, err
		}
		count++
		if prog != nil && count%1000 == 0 {
			prog.set(int64(count))
		}
	}
	if prog != nil {
		prog.set(int64(count))
	}

	return len(fpMap), nil
}
