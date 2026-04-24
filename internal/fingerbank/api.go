package fingerbank

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const interrogatePath = "/combinations/interrogate"

// Sentinel errors for caller classification — use errors.Is().
var (
	// ErrRateLimit is returned when the server responds with 429 or the
	// client-side token bucket is exhausted.  Back off for ~1 minute.
	ErrRateLimit = errors.New("fingerbank: rate limited (429)")

	// ErrNotFound is returned when the server responds with 404 — the
	// fingerprint is unknown.  Do NOT retry; mark as "not_found".
	ErrNotFound = errors.New("fingerbank: device not found (404)")

	// ErrForbidden is returned for 401/403.  Do NOT retry.
	ErrForbidden = errors.New("fingerbank: forbidden (401/403)")

	// ErrServerError is returned for 502/5xx — transient, retry later.
	ErrServerError = errors.New("fingerbank: server error (502/5xx)")
)

// APIClient queries the Fingerbank cloud API as a fallback for unresolved fingerprints.
type APIClient struct {
	apiKey  string
	baseURL string
	client  *http.Client

	// Client-side rate limiter: token bucket — 250 req/min (real API limit).
	mu        sync.Mutex
	tokens    float64
	maxTokens float64
	lastFill  time.Time
	fillRate  float64 // tokens per second
}

// NewAPIClient creates a Fingerbank API client.
func NewAPIClient(apiKey string, tlsSkipVerify bool) *APIClient {
	return &APIClient{
		apiKey:  apiKey,
		baseURL: defaultBaseURL,
		client: &http.Client{
			Timeout:   15 * time.Second,
			Transport: ProxyTransport(tlsSkipVerify),
		},
		tokens:    250,
		maxTokens: 250,
		lastFill:  time.Now(),
		fillRate:  250.0 / 60.0, // 250 per minute
	}
}

// InterrogateRequest is sent to POST /api/v2/combinations/interrogate.
type InterrogateRequest struct {
	DHCPFingerprint string   `json:"dhcp_fingerprint,omitempty"`
	DHCPVendor      string   `json:"dhcp_vendor,omitempty"`
	MAC             string   `json:"mac,omitempty"`
	Hostname        string   `json:"hostname,omitempty"`
	UserAgents      []string `json:"user_agents,omitempty"`
}

// InterrogateResponse is the parsed API response.
type InterrogateResponse struct {
	Device struct {
		ID      int    `json:"id"`
		Name    string `json:"name"`
		Parents []struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
		} `json:"parents"`
	} `json:"device"`
	DeviceName   string `json:"device_name"`
	Score        int    `json:"score"`
	Version      string `json:"version"`
	Manufacturer *struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
	} `json:"manufacturer"`
	OperatingSystem *struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
	} `json:"operating_system"`

	// RawJSON holds the original response bytes for storage in raw_cloud_response.
	// Populated by Interrogate; not sent to/from the API.
	RawJSON []byte `json:"-"`
}

// Interrogate queries the cloud API with the given fingerprint signals.
// Errors may be checked with errors.Is against ErrRateLimit, ErrNotFound,
// ErrForbidden, and ErrServerError.
func (c *APIClient) Interrogate(req InterrogateRequest) (*InterrogateResponse, error) {
	if c.apiKey == "" {
		return nil, fmt.Errorf("fingerbank API key not configured")
	}

	if !c.allowRequest() {
		return nil, fmt.Errorf("%w: client-side token bucket exhausted", ErrRateLimit)
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	url := fmt.Sprintf("%s%s?key=%s", c.baseURL, interrogatePath, c.apiKey)
	httpReq, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	logFingerbank().Debug("cloud API query", "fp", req.DHCPFingerprint, "mac", req.MAC)

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("API request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		// handled below
	case http.StatusNotFound:
		return nil, fmt.Errorf("%w", ErrNotFound)
	case http.StatusTooManyRequests:
		return nil, fmt.Errorf("%w: server responded 429", ErrRateLimit)
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, fmt.Errorf("%w: HTTP %d", ErrForbidden, resp.StatusCode)
	default:
		if resp.StatusCode >= 500 {
			return nil, fmt.Errorf("%w: HTTP %d: %s", ErrServerError, resp.StatusCode, string(respBody))
		}
		return nil, fmt.Errorf("API error: HTTP %d: %s", resp.StatusCode, string(respBody))
	}

	var result InterrogateResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	result.RawJSON = respBody

	return &result, nil
}

// allowRequest implements a token bucket rate limiter.
func (c *APIClient) allowRequest() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(c.lastFill).Seconds()
	c.tokens += elapsed * c.fillRate
	if c.tokens > c.maxTokens {
		c.tokens = c.maxTokens
	}
	c.lastFill = now

	if c.tokens < 1 {
		logFingerbank().Warn("client-side rate limit reached (250/min)")
		return false
	}
	c.tokens--
	return true
}
