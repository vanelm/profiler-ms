package engine

import (
	"testing"
)

func TestMatchManualOverridesUpstream(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	fp := "1,15,3,6,44,46,47,31,33,121,249,43"

	// Upstream entry
	if err := store.PutUpstreamFP(fp, []CombinationEntry{
		{DeviceID: 100, Score: 70, DeviceName: "Windows 10", DeviceClass: "Windows"},
	}); err != nil {
		t.Fatal(err)
	}

	// Manual override
	if err := store.PutManualFP(fp, []CombinationEntry{
		{DeviceID: 999, Score: 100, DeviceName: "Corporate Laptop", DeviceClass: "Managed Device"},
	}); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(store)
	result, err := eng.Match(ProfileRequest{
		DHCPFingerprint: fp,
		MACStr:          "AA:BB:CC:DD:EE:FF",
	})
	if err != nil {
		t.Fatal(err)
	}

	if result.Source != "manual" {
		t.Errorf("expected source=manual, got %q", result.Source)
	}
	if result.DeviceName != "Corporate Laptop" {
		t.Errorf("expected DeviceName=Corporate Laptop, got %q", result.DeviceName)
	}
	if result.Score != 100 {
		t.Errorf("expected Score=100, got %d", result.Score)
	}
}

func TestMatchUpstreamFallback(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	fp := "1,3,6,15,119,252"

	if err := store.PutUpstreamFP(fp, []CombinationEntry{
		{DeviceID: 200, Score: 80, DeviceName: "iPhone", DeviceClass: "Phone"},
	}); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(store)
	result, err := eng.Match(ProfileRequest{
		DHCPFingerprint: fp,
		MACStr:          "00:1A:2B:CC:DD:EE",
	})
	if err != nil {
		t.Fatal(err)
	}

	if result.Source != "upstream" {
		t.Errorf("expected source=upstream, got %q", result.Source)
	}
	if result.DeviceName != "iPhone" {
		t.Errorf("expected DeviceName=iPhone, got %q", result.DeviceName)
	}
}

func TestMatchNoResult(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	eng := NewEngine(store)
	_, err = eng.Match(ProfileRequest{DHCPFingerprint: "99,98,97"})
	if err == nil {
		t.Error("expected error for unknown fingerprint")
	}
}

func TestMatchVendorBoost(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	fp := "1,28,2,3,15,6,12"

	if err := store.PutUpstreamFP(fp, []CombinationEntry{
		{DeviceID: 1, Score: 60, DHCPVendor: "MSFT 5.0", DeviceName: "Windows", DeviceClass: "Windows"},
		{DeviceID: 2, Score: 65, DHCPVendor: "Linux", DeviceName: "Debian", DeviceClass: "Linux"},
	}); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(store)

	// With matching vendor → should pick Windows despite lower base score
	result, err := eng.Match(ProfileRequest{
		DHCPFingerprint: fp,
		DHCPVendor:      "MSFT 5.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.DeviceName != "Windows" {
		t.Errorf("expected Windows with vendor boost, got %q", result.DeviceName)
	}
}

func TestMatchOUIEnrichment(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	fp := "1,3,6,15"
	if err := store.PutUpstreamFP(fp, []CombinationEntry{
		{DeviceID: 300, Score: 50, DeviceName: "Generic", DeviceClass: "Unknown"},
	}); err != nil {
		t.Fatal(err)
	}

	if err := store.PutOUI(nsUpstream, MACVendor{ID: 1, MAC: "00:1A:2B", Name: "Apple, Inc."}); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(store)
	result, err := eng.Match(ProfileRequest{
		DHCPFingerprint: fp,
		MACStr:          "00:1A:2B:CC:DD:EE",
	})
	if err != nil {
		t.Fatal(err)
	}

	if result.Manufacturer != "Apple, Inc." {
		t.Errorf("expected Manufacturer=Apple, Inc., got %q", result.Manufacturer)
	}
}

func TestClearUpstreamPreservesManual(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	fp := "1,15,3,6"

	if err := store.PutManualFP(fp, []CombinationEntry{
		{DeviceID: 1, Score: 100, DeviceName: "Manual", DeviceClass: "Override"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutUpstreamFP(fp, []CombinationEntry{
		{DeviceID: 2, Score: 50, DeviceName: "Upstream", DeviceClass: "Auto"},
	}); err != nil {
		t.Fatal(err)
	}

	// Clear upstream
	if err := store.ClearUpstream(); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(store)
	result, err := eng.Match(ProfileRequest{DHCPFingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}

	if result.Source != "manual" {
		t.Errorf("expected manual to survive ClearUpstream, got source=%q", result.Source)
	}
	if result.DeviceName != "Manual" {
		t.Errorf("expected DeviceName=Manual, got %q", result.DeviceName)
	}
}
