package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"profiler/internal/engine"
)

func setupTestAPI(t *testing.T) (*API, *engine.Engine) {
	t.Helper()
	fpStore, err := engine.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fpStore.Close() })

	eng := engine.NewEngine(fpStore)

	api := &API{
		eng:    eng,
		appEnv: "test",
	}
	return api, eng
}

func TestProfileEndpoint(t *testing.T) {
	api, eng := setupTestAPI(t)

	// Seed a known fingerprint
	err := eng.Store().PutUpstreamFP("1,3,6,15", []engine.CombinationEntry{
		{DeviceID: 10, Score: 90, DeviceName: "Windows 10", DHCPVendor: "MSFT 5.0"},
	})
	if err != nil {
		t.Fatal(err)
	}

	body := `{"mac":"AA:BB:CC:DD:EE:FF","dhcp_fingerprint":"1,3,6,15","dhcp_vendor":"MSFT 5.0"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/profile", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	api.handleProfile(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: %d, body: %s", rec.Code, rec.Body.String())
	}

	var result engine.MatchResult
	if err := json.NewDecoder(rec.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.DeviceName != "Windows 10" {
		t.Errorf("device: got %q", result.DeviceName)
	}
	if result.Score != 90 {
		t.Errorf("score: got %d", result.Score)
	}
}

func TestProfileEndpointNoFP(t *testing.T) {
	api, _ := setupTestAPI(t)

	body := `{"mac":"AA:BB:CC:DD:EE:FF"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/profile", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	api.handleProfile(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rec.Code)
	}
}

func TestProfileEndpointNoMatch(t *testing.T) {
	api, _ := setupTestAPI(t)

	body := `{"dhcp_fingerprint":"99,98,97"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/profile", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	api.handleProfile(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", rec.Code)
	}
}

func TestDBStatus(t *testing.T) {
	api, _ := setupTestAPI(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/db/status", nil)
	rec := httptest.NewRecorder()

	api.handleDBStatus(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: %d", rec.Code)
	}

	var result map[string]any
	json.NewDecoder(rec.Body).Decode(&result)

	if result["engine_available"] != true {
		t.Error("expected engine_available=true")
	}
	if result["db_available"] != false {
		t.Error("expected db_available=false (no PG in test)")
	}
}

func TestEndpointsNoDB(t *testing.T) {
	api, _ := setupTestAPI(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/endpoints", nil)
	rec := httptest.NewRecorder()

	api.handleEndpoints(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503, got %d", rec.Code)
	}
}
