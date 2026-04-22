package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sqlc-dev/pqtype"
	"google.golang.org/protobuf/types/known/timestamppb"

	sqlcdb "profiler/internal/db"
	"profiler/internal/engine"
	"profiler/internal/fingerbank"
	contextv1 "profiler/internal/shared/proto/context/v1"
	"profiler/internal/store"
)

// --- Profile ---

// profileRequest is the JSON body for POST /api/v1/profile.
type profileRequest struct {
	MAC             string `json:"mac"`
	DHCPFingerprint string `json:"dhcp_fingerprint"`
	DHCPVendor      string `json:"dhcp_vendor,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	UserAgent       string `json:"user_agent,omitempty"`
}

// @Summary Profile a device
// @Description Identify a device from its DHCP fingerprint and optional attributes. Falls back to Fingerbank cloud API when configured.
// @Tags Profiling
// @Accept json
// @Produce json
// @Param body body profileRequest true "Device attributes"
// @Success 200 {object} engine.MatchResult
// @Failure 400 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 503 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/profile [post]
func (api *API) handleProfile(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		api.handleProfilePost(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (api *API) handleProfilePost(w http.ResponseWriter, r *http.Request) {
	if api.eng == nil {
		writeError(w, http.StatusServiceUnavailable, "profiling engine not available")
		return
	}

	var req profileRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.DHCPFingerprint == "" {
		writeError(w, http.StatusBadRequest, "dhcp_fingerprint is required")
		return
	}

	pr := engine.ProfileRequest{
		MACStr:          store.CanonicalMAC(req.MAC), // normalize to canonical AA-BB-CC-DD-EE-FF
		DHCPFingerprint: req.DHCPFingerprint,
		DHCPVendor:      req.DHCPVendor,
		Hostname:        req.Hostname,
		UserAgent:       req.UserAgent,
	}
	if req.MAC != "" {
		if hw, err := net.ParseMAC(req.MAC); err == nil {
			pr.MAC = hw
		}
	}

	result, err := api.eng.Match(pr)
	if err != nil {
		// Try cloud fallback
		if api.fbAPI != nil {
			result = api.cloudFallback(pr)
		}
		if result == nil {
			writeError(w, http.StatusNotFound, "no match found")
			return
		}
	}

	// Record event in PG if available
	if api.db != nil && req.MAC != "" {
		go api.recordProfileEvent(pr, result, r)
	}

	writeJSON(w, http.StatusOK, result)
}

func (api *API) cloudFallback(req engine.ProfileRequest) *engine.MatchResult {
	resp, err := api.fbAPI.Interrogate(fingerbank.InterrogateRequest{
		DHCPFingerprint: req.DHCPFingerprint,
		DHCPVendor:      req.DHCPVendor,
		MAC:             req.MACStr,
		Hostname:        req.Hostname,
	})
	if err != nil {
		logHTTP().Debug("cloud API fallback failed", "error", err)
		return nil
	}

	result := &engine.MatchResult{
		DeviceID:   resp.Device.ID,
		DeviceName: resp.DeviceName,
		Score:      resp.Score,
		Version:    resp.Version,
		Source:     "cloud",
	}
	if len(resp.Device.Parents) > 0 {
		result.DeviceClass = resp.Device.Parents[len(resp.Device.Parents)-1].Name
	}
	if resp.Manufacturer != nil {
		result.Manufacturer = resp.Manufacturer.Name
	}
	if resp.OperatingSystem != nil {
		result.OSName = resp.OperatingSystem.Name
	}
	return result
}

func (api *API) recordProfileEvent(req engine.ProfileRequest, result *engine.MatchResult, r *http.Request) {
	ctx := r.Context()

	mac, err := net.ParseMAC(req.MACStr)
	if err != nil {
		return
	}

	pqMac := pqtype.Macaddr{Addr: mac, Valid: true}

	// Create immutable snapshot first (so we can link the event to it).
	var snapshotID sql.NullInt64
	_ = api.db.Queries.CloseCurrentSnapshot(ctx, sqlcdb.CloseCurrentSnapshotParams{
		Mac:        pqMac,
		LastSeenAt: time.Now().UTC(),
	})
	snapParams := sqlcdb.InsertProfileSnapshotParams{
		Mac:             pqMac,
		DhcpFingerprint: nullStr(req.DHCPFingerprint),
		DhcpVendor:      nullStr(req.DHCPVendor),
		Source:          "api",
	}
	if result != nil {
		snapParams.DeviceID = sql.NullInt32{Int32: int32(result.DeviceID), Valid: result.DeviceID != 0}
		snapParams.DeviceName = nullStr(result.DeviceName)
		snapParams.DeviceClass = nullStr(result.DeviceClass)
		snapParams.Manufacturer = nullStr(result.Manufacturer)
		snapParams.OsName = nullStr(result.OSName)
		snapParams.Version = nullStr(result.Version)
		snapParams.Score = sql.NullInt16{Int16: int16(result.Score), Valid: result.Score != 0}
	}
	if snap, err := api.db.Queries.InsertProfileSnapshot(ctx, snapParams); err != nil {
		logHTTP().Warn("insert snapshot failed", "error", err)
	} else {
		snapshotID = sql.NullInt64{Int64: snap.ID, Valid: true}
	}

	// Log sparse profile event.
	if _, err := api.db.Queries.InsertProfileEvent(ctx, sqlcdb.InsertProfileEventParams{
		Mac:        pqMac,
		EventType:  "dhcp_learn",
		Source:     "api",
		SnapshotID: snapshotID,
	}); err != nil {
		logHTTP().Error("insert profile event failed", "error", err)
		return
	}

	epParams := sqlcdb.UpsertEndpointParams{
		Mac:             pqMac,
		DhcpFingerprint: nullStr(req.DHCPFingerprint),
		DhcpVendor:      nullStr(req.DHCPVendor),
		Hostname:        nullStr(req.Hostname),
	}
	if result != nil {
		epParams.DeviceID = sql.NullInt32{Int32: int32(result.DeviceID), Valid: result.DeviceID != 0}
		epParams.DeviceName = nullStr(result.DeviceName)
		epParams.DeviceClass = nullStr(result.DeviceClass)
		epParams.Manufacturer = nullStr(result.Manufacturer)
		epParams.OsName = nullStr(result.OSName)
		epParams.Version = nullStr(result.Version)
		epParams.Score = sql.NullInt16{Int16: int16(result.Score), Valid: result.Score != 0}
	}
	if err := api.db.Queries.UpsertEndpoint(ctx, epParams); err != nil {
		logHTTP().Error("upsert endpoint failed", "error", err)
	}

	// Update Redis cache
	if api.redis != nil {
		profile := buildCachedProfile(req.MACStr, req, result)
		if e := api.redis.SetProfile(ctx, req.MACStr, profile, api.redis.TTL); e != nil {
			logHTTP().Warn("redis set failed", "error", e)
		}
	}

	// Notify gRPC subscribers about the context change
	if api.notifier != nil {
		api.notifier.Publish(&contextv1.ContextChange{
			Mac:       req.MACStr,
			Source:    "profiler",
			Type:      contextv1.ChangeType_CHANGE_TYPE_UPDATED,
			ChangedAt: timestamppb.Now(),
		})
	}
}

// --- Endpoints ---

// @Summary List endpoints
// @Description Returns a paginated list of known endpoints.
// @Tags Endpoints
// @Produce json
// @Param limit query int false "Max results (default 50, max 1000)"
// @Param offset query int false "Offset for pagination"
// @Success 200 {object} map[string]any
// @Failure 503 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/endpoints [get]
func (api *API) handleEndpoints(w http.ResponseWriter, r *http.Request) {
	if api.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database not available")
		return
	}
	switch r.Method {
	case http.MethodGet:
		api.handleEndpointsList(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (api *API) handleEndpointsList(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 || limit > 1000 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	endpoints, err := api.db.Queries.ListEndpoints(r.Context(), sqlcdb.ListEndpointsParams{
		Limit:  int32(limit),
		Offset: int32(offset),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		logHTTP().Error("list endpoints failed", "error", err)
		return
	}

	count, _ := api.db.Queries.CountEndpoints(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"endpoints": endpoints,
		"total":     count,
		"limit":     limit,
		"offset":    offset,
	})
}

// @Summary Get endpoint by MAC
// @Description Returns the current state of a single endpoint.
// @Tags Endpoints
// @Produce json
// @Param mac path string true "MAC address"
// @Success 200 {object} map[string]any
// @Failure 400 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 503 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/endpoints/{mac} [get]
func (api *API) handleEndpointByMAC(w http.ResponseWriter, r *http.Request) {
	if api.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database not available")
		return
	}

	mac := extractPathParam(r.URL.Path, "/endpoints/")
	if mac == "" {
		writeError(w, http.StatusBadRequest, "mac address required")
		return
	}

	// Check for /history suffix
	if strings.HasSuffix(mac, "/history") {
		mac = strings.TrimSuffix(mac, "/history")
		api.handleEndpointHistory(w, r, mac)
		return
	}

	// Check for /snapshots suffix
	if strings.HasSuffix(mac, "/snapshots") {
		mac = strings.TrimSuffix(mac, "/snapshots")
		api.handleEndpointSnapshots(w, r, mac)
		return
	}

	// Check for /classify suffix
	if strings.HasSuffix(mac, "/classify") {
		mac = strings.TrimSuffix(mac, "/classify")
		api.handleEndpointClassify(w, r, mac)
		return
	}

	// Check for /flush suffix
	if strings.HasSuffix(mac, "/flush") {
		mac = strings.TrimSuffix(mac, "/flush")
		api.handleEndpointFlush(w, r, mac)
		return
	}

	switch r.Method {
	case http.MethodGet:
		api.handleEndpointGet(w, r, mac)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (api *API) handleEndpointGet(w http.ResponseWriter, r *http.Request, macStr string) {
	hw, err := net.ParseMAC(macStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid mac address")
		return
	}

	ep, err := api.db.Queries.GetEndpoint(r.Context(), pqtype.Macaddr{Addr: hw, Valid: true})
	if err != nil {
		if err == sql.ErrNoRows {
			writeError(w, http.StatusNotFound, "endpoint not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		logHTTP().Error("get endpoint failed", "error", err)
		return
	}

	writeJSON(w, http.StatusOK, endpointToResponse(ep))
}

// @Summary Get endpoint profiling history
// @Description Returns a list of profile events for a given MAC address.
// @Tags Endpoints
// @Produce json
// @Param mac path string true "MAC address"
// @Param limit query int false "Max results (default 50, max 1000)"
// @Success 200 {object} map[string]any
// @Failure 400 {object} map[string]string
// @Failure 503 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/endpoints/{mac}/history [get]
func (api *API) handleEndpointHistory(w http.ResponseWriter, r *http.Request, macStr string) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	hw, err := net.ParseMAC(macStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid mac address")
		return
	}

	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 50
	}

	events, err := api.db.Queries.ListProfileEvents(r.Context(), sqlcdb.ListProfileEventsParams{
		Mac:   pqtype.Macaddr{Addr: hw, Valid: true},
		Limit: int32(limit),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		logHTTP().Error("get events failed", "error", err)
		return
	}

	count, _ := api.db.Queries.CountProfileEventsByMAC(r.Context(), pqtype.Macaddr{Addr: hw, Valid: true})
	evResp := make([]profileEventResponse, len(events))
	for i, ev := range events {
		evResp[i] = eventToResponse(ev)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mac":    store.CanonicalMAC(macStr),
		"events": evResp,
		"total":  count,
	})
}

// @Summary Manually classify an endpoint
// @Description Override the device classification for a specific endpoint.
// @Tags Endpoints
// @Accept json
// @Produce json
// @Param mac path string true "MAC address"
// @Param body body object true "Classification (device_name, device_class, notes)"
// @Success 200 {object} map[string]any
// @Failure 400 {object} map[string]string
// @Failure 503 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/endpoints/{mac}/classify [put]
func (api *API) handleEndpointClassify(w http.ResponseWriter, r *http.Request, macStr string) {
	if r.Method != http.MethodPut {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	hw, err := net.ParseMAC(macStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid mac address")
		return
	}

	var req struct {
		DeviceName  string `json:"device_name"`
		DeviceClass string `json:"device_class"`
		Notes       string `json:"notes,omitempty"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.DeviceName == "" || req.DeviceClass == "" {
		writeError(w, http.StatusBadRequest, "device_name and device_class required")
		return
	}

	err = api.db.Queries.ClassifyEndpoint(r.Context(), sqlcdb.ClassifyEndpointParams{
		Mac:         pqtype.Macaddr{Addr: hw, Valid: true},
		DeviceName:  sql.NullString{String: req.DeviceName, Valid: true},
		DeviceClass: sql.NullString{String: req.DeviceClass, Valid: true},
		Notes:       nullStr(req.Notes),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		logHTTP().Error("classify endpoint failed", "error", err)
		return
	}

	// Create snapshot for manual classification.
	pqMac := pqtype.Macaddr{Addr: hw, Valid: true}
	_ = api.db.Queries.CloseCurrentSnapshot(r.Context(), sqlcdb.CloseCurrentSnapshotParams{
		Mac:        pqMac,
		LastSeenAt: time.Now().UTC(),
	})
	var classifySnapID sql.NullInt64
	if snap, err2 := api.db.Queries.InsertProfileSnapshot(r.Context(), sqlcdb.InsertProfileSnapshotParams{
		Mac:         pqMac,
		DeviceName:  sql.NullString{String: req.DeviceName, Valid: true},
		DeviceClass: sql.NullString{String: req.DeviceClass, Valid: true},
		Source:      "manual_classify",
	}); err2 != nil {
		logHTTP().Warn("insert classify snapshot failed", "error", err2)
	} else {
		classifySnapID = sql.NullInt64{Int64: snap.ID, Valid: true}
	}
	_, _ = api.db.Queries.InsertProfileEvent(r.Context(), sqlcdb.InsertProfileEventParams{
		Mac:        pqMac,
		EventType:  "manual_classify",
		Source:     "api",
		SnapshotID: classifySnapID,
	})

	// Invalidate Redis cache so next GetDeviceContext reads fresh data from PG
	if api.redis != nil {
		_ = api.redis.DeleteProfile(r.Context(), macStr)
	}

	writeJSON(w, http.StatusOK, map[string]any{"message": "endpoint classified", "mac": macStr})
}

// handleEndpointFlush deletes all snapshots, events and the endpoint row for the given MAC,
// and removes it from Redis. Used for dev/testing to get a clean slate.
//
// @Summary Flush endpoint history
// @Description Deletes all profile snapshots, events and the endpoint record for a MAC. Also evicts Redis cache.
// @Tags Endpoints
// @Param mac path string true "MAC address"
// @Success 200 {object} map[string]any
// @Failure 400 {object} map[string]string
// @Failure 503 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/endpoints/{mac}/flush [delete]
func (api *API) handleEndpointFlush(w http.ResponseWriter, r *http.Request, macStr string) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if api.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database not available")
		return
	}

	hw, err := net.ParseMAC(macStr)
	if err != nil {
		// Try normalizing hyphens to colons for net.ParseMAC
		hw, err = net.ParseMAC(strings.ReplaceAll(macStr, "-", ":"))
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid mac address")
		return
	}
	pqMac := pqtype.Macaddr{Addr: hw, Valid: true}
	ctx := r.Context()

	_ = api.db.Queries.DeleteEndpointSnapshots(ctx, pqMac)
	_ = api.db.Queries.DeleteEndpointEvents(ctx, pqMac)
	_ = api.db.Queries.DeleteEndpoint(ctx, pqMac)

	if api.redis != nil {
		_ = api.redis.DeleteProfile(ctx, macStr)
	}

	canonical := store.CanonicalMAC(macStr)
	logHTTP().Info("endpoint flushed", "mac", canonical)
	writeJSON(w, http.StatusOK, map[string]any{"message": "flushed", "mac": canonical})
}

// --- Signatures CRUD ---

func (api *API) handleSignatures(w http.ResponseWriter, r *http.Request) {
	if api.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database not available")
		return
	}
	switch r.Method {
	case http.MethodGet:
		api.handleSignaturesList(w, r)
	case http.MethodPost:
		api.handleSignaturesCreate(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (api *API) handleSignatureByID(w http.ResponseWriter, r *http.Request) {
	if api.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database not available")
		return
	}

	idStr := extractPathParam(r.URL.Path, "/signatures/")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "valid signature id required")
		return
	}

	switch r.Method {
	case http.MethodGet:
		api.handleSignatureGet(w, r, int32(id))
	case http.MethodPut:
		api.handleSignatureUpdate(w, r, int32(id))
	case http.MethodDelete:
		api.handleSignatureDelete(w, r, int32(id))
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// @Summary List manual signatures
// @Description Returns all manual signature rules.
// @Tags Signatures
// @Produce json
// @Success 200 {object} map[string]any
// @Failure 500 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/signatures [get]
func (api *API) handleSignaturesList(w http.ResponseWriter, r *http.Request) {
	sigs, err := api.db.Queries.ListManualSignatures(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		logHTTP().Error("list signatures failed", "error", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"signatures": sigs})
}

type signaturePayload struct {
	DHCPFingerprint string `json:"dhcp_fingerprint,omitempty"`
	DHCPVendor      string `json:"dhcp_vendor,omitempty"`
	MACPrefix       string `json:"mac_prefix,omitempty"`
	HostnameRegex   string `json:"hostname_regex,omitempty"`
	DeviceName      string `json:"device_name"`
	DeviceClass     string `json:"device_class"`
	Manufacturer    string `json:"manufacturer,omitempty"`
	OSName          string `json:"os_name,omitempty"`
	Version         string `json:"version,omitempty"`
	Score           int16  `json:"score"`
	Notes           string `json:"notes,omitempty"`
	Enabled         bool   `json:"enabled"`
}

// @Summary Create a manual signature
// @Description Add a new manual signature rule for device matching.
// @Tags Signatures
// @Accept json
// @Produce json
// @Param body body signaturePayload true "Signature definition"
// @Success 201 {object} map[string]any
// @Failure 400 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/signatures [post]
func (api *API) handleSignaturesCreate(w http.ResponseWriter, r *http.Request) {
	var req signaturePayload
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.DeviceName == "" || req.DeviceClass == "" {
		writeError(w, http.StatusBadRequest, "device_name and device_class required")
		return
	}

	sig, err := api.db.Queries.InsertManualSignature(r.Context(), sqlcdb.InsertManualSignatureParams{
		DhcpFingerprint: nullStr(req.DHCPFingerprint),
		DhcpVendor:      nullStr(req.DHCPVendor),
		MacPrefix:       nullStr(req.MACPrefix),
		HostnameRegex:   nullStr(req.HostnameRegex),
		DeviceName:      req.DeviceName,
		DeviceClass:     req.DeviceClass,
		Manufacturer:    nullStr(req.Manufacturer),
		OsName:          nullStr(req.OSName),
		Version:         nullStr(req.Version),
		Score:           req.Score,
		Notes:           nullStr(req.Notes),
		Enabled:         req.Enabled,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		logHTTP().Error("insert signature failed", "error", err)
		return
	}

	// Dual-write: sync to BadgerDB
	if api.eng != nil && req.Enabled && req.DHCPFingerprint != "" {
		if err := api.eng.SyncManualSignature(engine.ManualSignatureEntry{
			DHCPFingerprint: req.DHCPFingerprint,
			DHCPVendor:      req.DHCPVendor,
			DeviceName:      req.DeviceName,
			DeviceClass:     req.DeviceClass,
			Manufacturer:    req.Manufacturer,
			OSName:          req.OSName,
			Version:         req.Version,
			Score:           int(req.Score),
		}); err != nil {
			logHTTP().Error("sync manual signature to BadgerDB failed", "error", err)
		}
	}

	writeJSON(w, http.StatusCreated, sig)
}

// @Summary Get signature by ID
// @Description Returns a single manual signature.
// @Tags Signatures
// @Produce json
// @Param id path int true "Signature ID"
// @Success 200 {object} map[string]any
// @Failure 404 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/signatures/{id} [get]
func (api *API) handleSignatureGet(w http.ResponseWriter, r *http.Request, id int32) {
	sig, err := api.db.Queries.GetManualSignature(r.Context(), id)
	if err != nil {
		if err == sql.ErrNoRows {
			writeError(w, http.StatusNotFound, "signature not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	writeJSON(w, http.StatusOK, sig)
}

// @Summary Update a signature
// @Description Update an existing manual signature rule.
// @Tags Signatures
// @Accept json
// @Produce json
// @Param id path int true "Signature ID"
// @Param body body signaturePayload true "Updated signature"
// @Success 200 {object} map[string]any
// @Failure 400 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/signatures/{id} [put]
func (api *API) handleSignatureUpdate(w http.ResponseWriter, r *http.Request, id int32) {
	var req signaturePayload
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.DeviceName == "" || req.DeviceClass == "" {
		writeError(w, http.StatusBadRequest, "device_name and device_class required")
		return
	}

	err := api.db.Queries.UpdateManualSignature(r.Context(), sqlcdb.UpdateManualSignatureParams{
		ID:              id,
		DhcpFingerprint: nullStr(req.DHCPFingerprint),
		DhcpVendor:      nullStr(req.DHCPVendor),
		MacPrefix:       nullStr(req.MACPrefix),
		HostnameRegex:   nullStr(req.HostnameRegex),
		DeviceName:      req.DeviceName,
		DeviceClass:     req.DeviceClass,
		Manufacturer:    nullStr(req.Manufacturer),
		OsName:          nullStr(req.OSName),
		Version:         nullStr(req.Version),
		Score:           req.Score,
		Notes:           nullStr(req.Notes),
		Enabled:         req.Enabled,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		logHTTP().Error("update signature failed", "error", err)
		return
	}

	// Reload all manual sigs into BadgerDB after update
	api.reloadManualSigs(r.Context())

	writeJSON(w, http.StatusOK, map[string]any{"message": "signature updated"})
}

// @Summary Delete a signature
// @Description Remove a manual signature rule.
// @Tags Signatures
// @Produce json
// @Param id path int true "Signature ID"
// @Success 200 {object} map[string]any
// @Failure 500 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/signatures/{id} [delete]
func (api *API) handleSignatureDelete(w http.ResponseWriter, r *http.Request, id int32) {
	err := api.db.Queries.DeleteManualSignature(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		logHTTP().Error("delete signature failed", "error", err)
		return
	}

	// Reload all manual sigs into BadgerDB after delete
	api.reloadManualSigs(r.Context())

	writeJSON(w, http.StatusOK, map[string]any{"message": "signature deleted"})
}

// --- DB Management ---

// @Summary Trigger upstream DB sync
// @Description Start a Fingerbank upstream database download and ingestion.
// @Tags Database
// @Produce json
// @Success 202 {object} map[string]any
// @Failure 503 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/db/sync [post]
func (api *API) handleDBSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if api.syncer == nil {
		writeError(w, http.StatusServiceUnavailable, "syncer not configured (no API key)")
		return
	}

	go func() {
		if err := api.syncer.RunSync(); err != nil {
			logHTTP().Error("manual db sync failed", "error", err)
		}
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"message": "sync started"})
}

// @Summary Get database status
// @Description Returns availability status of the profiling engine, database, cloud API, signature/endpoint counts, and sync state.
// @Tags Database
// @Produce json
// @Success 200 {object} map[string]any
// @Security BearerAuth
// @Router /api/v1/db/status [get]
func (api *API) handleDBStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	status := map[string]any{
		"engine_available": api.eng != nil,
		"db_available":     api.db != nil,
		"cloud_enabled":    api.fbAPI != nil,
	}

	if api.eng != nil {
		status["store_path"] = api.eng.Store().Path()
		status["store_keys"] = api.eng.Store().KeyCount()
	}

	if api.db != nil {
		ctx := r.Context()
		dbStats := map[string]any{}

		if v, err := api.db.Queries.CountEndpoints(ctx); err == nil {
			dbStats["endpoints"] = v
		}
		if v, err := api.db.Queries.CountManualSignatures(ctx); err == nil {
			dbStats["signatures_total"] = v
		}
		if v, err := api.db.Queries.CountEnabledManualSignatures(ctx); err == nil {
			dbStats["signatures_enabled"] = v
		}
		if v, err := api.db.Queries.CountProfileEvents(ctx); err == nil {
			dbStats["profile_events"] = v
		}
		if v, err := api.db.Queries.LatestEndpointSeen(ctx); err == nil {
			dbStats["latest_endpoint_seen"] = v
		}
		if v, err := api.db.Queries.LatestProfileEventTime(ctx); err == nil {
			dbStats["latest_profile_event"] = v
		}
		if v, err := api.db.Queries.LatestSignatureUpdate(ctx); err == nil {
			dbStats["latest_signature_update"] = v
		}

		status["db_stats"] = dbStats
	}

	if api.syncer != nil {
		lastSync, lastErr, schedule := api.syncer.SyncStatus()
		syncInfo := map[string]any{
			"schedule": schedule,
		}
		if !lastSync.IsZero() {
			syncInfo["last_sync"] = lastSync
		}
		if lastErr != "" {
			syncInfo["last_error"] = lastErr
		}
		prog := api.syncer.SyncProgress()
		if prog.Phase != "" && prog.Phase != "idle" {
			syncInfo["progress"] = prog
		}
		status["upstream_sync"] = syncInfo
	}

	writeJSON(w, http.StatusOK, status)
}

// @Summary Stream sync progress (SSE)
// @Description Streams real-time sync/ingestion progress via Server-Sent Events.
// @Description Falls back to a single JSON response when Accept header does not include text/event-stream.
// @Tags Database
// @Produce text/event-stream
// @Produce json
// @Success 200 {object} fingerbank.Snapshot "SSE stream or single JSON snapshot"
// @Security BearerAuth
// @Router /api/v1/db/progress [get]
func (api *API) handleDBProgress(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if api.syncer == nil {
		writeError(w, http.StatusServiceUnavailable, "syncer not configured")
		return
	}

	// Polling fallback: if client doesn't Accept SSE, return a single JSON snapshot
	if !strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		writeJSON(w, http.StatusOK, api.syncer.SyncProgress())
		return
	}

	// SSE mode
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming not supported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ctx := r.Context()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	var lastJSON []byte
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			snap := api.syncer.SyncProgress()
			data, err := json.Marshal(snap)
			if err != nil {
				continue
			}
			// Deduplicate: only send when state changes
			if string(data) == string(lastJSON) {
				continue
			}
			lastJSON = data
			fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()

			// Close stream when terminal state reached and client has received it
			if snap.Phase == "done" || snap.Phase == "error" || snap.Phase == "idle" || snap.Phase == "" {
				return
			}
		}
	}
}

// --- Helpers ---

func readJSON(r *http.Request, v any) error {
	if r.Body == nil {
		return fmt.Errorf("request body required")
	}
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func extractPathParam(path, prefix string) string {
	return strings.TrimPrefix(path, prefix)
}

func nullStr(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

// reloadManualSigs reloads all enabled manual sigs from PG into BadgerDB.
func (api *API) reloadManualSigs(ctx context.Context) {
	if api.eng == nil || api.db == nil {
		return
	}
	sigs, err := api.db.Queries.ListEnabledManualSignatures(ctx)
	if err != nil {
		logHTTP().Error("reload manual sigs: list failed", "error", err)
		return
	}
	entries := make([]engine.ManualSignatureEntry, 0, len(sigs))
	for _, s := range sigs {
		entries = append(entries, engine.ManualSignatureEntry{
			DHCPFingerprint: s.DhcpFingerprint.String,
			DHCPVendor:      s.DhcpVendor.String,
			DeviceName:      s.DeviceName,
			DeviceClass:     s.DeviceClass,
			Manufacturer:    s.Manufacturer.String,
			OSName:          s.OsName.String,
			Version:         s.Version.String,
			Score:           int(s.Score),
		})
	}
	if _, err := api.eng.ReloadManualSignatures(entries); err != nil {
		logHTTP().Error("reload manual sigs: BadgerDB write failed", "error", err)
	}
}

// --- Import / Export ---

// @Summary Import signatures
// @Description Bulk-import manual signature rules from a JSON array.
// @Tags Signatures
// @Accept json
// @Produce json
// @Param body body []signaturePayload true "Array of signatures"
// @Success 200 {object} map[string]any
// @Failure 400 {object} map[string]string
// @Failure 503 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/signatures/import [post]
func (api *API) handleSignaturesImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if api.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database not available")
		return
	}

	var sigs []signaturePayload
	if err := readJSON(r, &sigs); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	imported := 0
	for _, req := range sigs {
		if req.DeviceName == "" || req.DeviceClass == "" {
			continue
		}
		_, err := api.db.Queries.InsertManualSignature(r.Context(), sqlcdb.InsertManualSignatureParams{
			DhcpFingerprint: nullStr(req.DHCPFingerprint),
			DhcpVendor:      nullStr(req.DHCPVendor),
			MacPrefix:       nullStr(req.MACPrefix),
			HostnameRegex:   nullStr(req.HostnameRegex),
			DeviceName:      req.DeviceName,
			DeviceClass:     req.DeviceClass,
			Manufacturer:    nullStr(req.Manufacturer),
			OsName:          nullStr(req.OSName),
			Version:         nullStr(req.Version),
			Score:           req.Score,
			Notes:           nullStr(req.Notes),
			Enabled:         req.Enabled,
		})
		if err != nil {
			logHTTP().Error("import signature failed", "error", err, "device", req.DeviceName)
			continue
		}
		imported++
	}

	// Reload BadgerDB with all enabled sigs
	api.reloadManualSigs(r.Context())

	writeJSON(w, http.StatusOK, map[string]any{
		"message":  "import complete",
		"imported": imported,
		"total":    len(sigs),
	})
}

// @Summary Export signatures
// @Description Download all manual signatures as a JSON array.
// @Tags Signatures
// @Produce json
// @Success 200 {array} signaturePayload
// @Failure 503 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/signatures/export [get]
func (api *API) handleSignaturesExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if api.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database not available")
		return
	}

	sigs, err := api.db.Queries.ListManualSignatures(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		logHTTP().Error("export signatures failed", "error", err)
		return
	}

	// Convert to export format
	export := make([]signaturePayload, len(sigs))
	for i, s := range sigs {
		export[i] = signaturePayload{
			DHCPFingerprint: s.DhcpFingerprint.String,
			DHCPVendor:      s.DhcpVendor.String,
			MACPrefix:       s.MacPrefix.String,
			HostnameRegex:   s.HostnameRegex.String,
			DeviceName:      s.DeviceName,
			DeviceClass:     s.DeviceClass,
			Manufacturer:    s.Manufacturer.String,
			OSName:          s.OsName.String,
			Version:         s.Version.String,
			Score:           s.Score,
			Notes:           s.Notes.String,
			Enabled:         s.Enabled,
		}
	}

	w.Header().Set("Content-Disposition", "attachment; filename=manual_signatures.json")
	writeJSON(w, http.StatusOK, export)
}

// @Summary Get profile snapshot history
// @Description Returns a paginated list of profile state snapshots for a given MAC, ordered newest-first.
// @Tags Endpoints
// @Produce json
// @Param mac path string true "MAC address"
// @Param limit query int false "Max results (default 50, max 1000)"
// @Param offset query int false "Offset for pagination"
// @Success 200 {object} map[string]any
// @Failure 400 {object} map[string]string
// @Failure 503 {object} map[string]string
// @Security BearerAuth
// @Router /api/v1/endpoints/{mac}/snapshots [get]
func (api *API) handleEndpointSnapshots(w http.ResponseWriter, r *http.Request, macStr string) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if api.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database not available")
		return
	}

	hw, err := net.ParseMAC(macStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid mac address")
		return
	}

	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 || limit > 1000 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	pqMac := pqtype.Macaddr{Addr: hw, Valid: true}
	snapshots, err := api.db.Queries.ListProfileSnapshots(r.Context(), sqlcdb.ListProfileSnapshotsParams{
		Mac:    pqMac,
		Limit:  int32(limit),
		Offset: int32(offset),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		logHTTP().Error("list snapshots failed", "error", err)
		return
	}
	snResp := make([]profileSnapshotResponse, len(snapshots))
	for i, s := range snapshots {
		snResp[i] = snapshotToResponse(s)
	}

	count, _ := api.db.Queries.CountProfileSnapshots(r.Context(), pqMac)
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  snResp,
		"total":  count,
		"limit":  limit,
		"offset": offset,
	})
}

// --- Snapshot helpers ---

// buildCachedProfile constructs a store.CachedProfile from HTTP profile request + match result.
func buildCachedProfile(mac string, req engine.ProfileRequest, result *engine.MatchResult) *store.CachedProfile {
	p := &store.CachedProfile{
		MAC:             mac,
		DHCPFingerprint: req.DHCPFingerprint,
		DHCPVendor:      req.DHCPVendor,
		Hostname:        req.Hostname,
		ProfileSource:   "dhcp",
	}
	if result != nil {
		p.DeviceName = result.DeviceName
		p.DeviceClass = result.DeviceClass
		p.Manufacturer = result.Manufacturer
		p.OSName = result.OSName
		p.Version = result.Version
		if result.Score != 0 {
			p.Score = fmt.Sprintf("%d", result.Score)
		}
		if result.Source == "cloud" {
			p.ProfileSource = "cloud"
		}
	}
	return p
}
