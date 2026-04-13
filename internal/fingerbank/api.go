package fingerbank

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const interrogatePath = "/combinations/interrogate"

// APIClient queries the Fingerbank cloud API as a fallback for unresolved fingerprints.
type APIClient struct {
	apiKey  string
	baseURL string
	client  *http.Client

	// Rate limiter: token bucket (600 req/hr = 10 req/min)
	mu        sync.Mutex
	tokens    int
	maxTokens int
	lastFill  time.Time
	fillRate  float64 // tokens per second
}

// NewAPIClient creates a Fingerbank API client.
func NewAPIClient(apiKey string, tlsSkipVerify bool) *APIClient {
	return &APIClient{
		apiKey:    apiKey,
		baseURL:   defaultBaseURL,
		client: &http.Client{
			Timeout:   10 * time.Second,
			Transport: ProxyTransport(tlsSkipVerify),
		},
		tokens:    600,
		maxTokens: 600,
		lastFill:  time.Now(),
		fillRate:  600.0 / 3600.0, // 600 per hour
	}
}

// InterrogateRequest is sent to POST /api/v2/combinations/interrogate.
type InterrogateRequest struct {
	DHCPFingerprint string `json:"dhcp_fingerprint,omitempty"`
	DHCPVendor      string `json:"dhcp_vendor,omitempty"`
	MAC             string `json:"mac,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	UserAgents      []string `json:"user_agents,omitempty"`
}

// InterrogateResponse is the API response.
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
}

// Interrogate queries the cloud API with the given fingerprint signals.
func (c *APIClient) Interrogate(req InterrogateRequest) (*InterrogateResponse, error) {
	if c.apiKey == "" {
		return nil, fmt.Errorf("fingerbank API key not configured")
	}

	if !c.allowRequest() {
		return nil, fmt.Errorf("fingerbank API rate limit exceeded (600/hr)")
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

	logFingerbank().Debug("cloud API query", "fp", req.DHCPFingerprint)

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("API request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API error: HTTP %d: %s", resp.StatusCode, string(respBody))
	}

	var result InterrogateResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}

	return &result, nil
}

// allowRequest implements a token bucket rate limiter.
func (c *APIClient) allowRequest() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(c.lastFill).Seconds()
	c.tokens += int(elapsed * c.fillRate)
	if c.tokens > c.maxTokens {
		c.tokens = c.maxTokens
	}
	c.lastFill = now

	if c.tokens <= 0 {
		logFingerbank().Warn("API rate limit reached")
		return false
	}
	c.tokens--
	return true
}
