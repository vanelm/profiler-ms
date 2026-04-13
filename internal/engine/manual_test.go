package engine

import (
	"testing"
)

func TestManualSignatureLoadAndOverride(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	eng := NewEngine(store)

	// Add upstream fingerprint
	err = store.PutUpstreamFP("1,3,6,15", []CombinationEntry{
		{DeviceID: 10, Score: 80, DeviceName: "Generic Windows"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Match before manual sig — should return upstream
	result, err := eng.Match(ProfileRequest{DHCPFingerprint: "1,3,6,15"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Source != "upstream" {
		t.Errorf("expected upstream, got %q", result.Source)
	}

	// Load manual signature
	_, err = eng.LoadManualSignatures([]ManualSignatureEntry{
		{
			DHCPFingerprint: "1,3,6,15",
			DeviceName:      "Custom Printer",
			DeviceClass:     "Printer",
			Score:           95,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Match after manual sig — should return manual
	result, err = eng.Match(ProfileRequest{DHCPFingerprint: "1,3,6,15"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Source != "manual" {
		t.Errorf("expected manual, got %q", result.Source)
	}
	if result.DeviceName != "Custom Printer" {
		t.Errorf("expected Custom Printer, got %q", result.DeviceName)
	}

	// Reload with empty — manual should be gone, upstream should work again
	_, err = eng.ReloadManualSignatures(nil)
	if err != nil {
		t.Fatal(err)
	}

	result, err = eng.Match(ProfileRequest{DHCPFingerprint: "1,3,6,15"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Source != "upstream" {
		t.Errorf("expected upstream after reload, got %q", result.Source)
	}
}

func TestSyncManualSignature(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	eng := NewEngine(store)

	err = eng.SyncManualSignature(ManualSignatureEntry{
		DHCPFingerprint: "99,98,97",
		DeviceName:      "Custom IoT",
		DeviceClass:     "IoT",
		Score:           100,
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := eng.Match(ProfileRequest{DHCPFingerprint: "99,98,97"})
	if err != nil {
		t.Fatal(err)
	}
	if result.DeviceName != "Custom IoT" {
		t.Errorf("expected Custom IoT, got %q", result.DeviceName)
	}
	if result.Source != "manual" {
		t.Errorf("expected manual, got %q", result.Source)
	}
}
