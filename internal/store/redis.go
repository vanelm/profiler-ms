package store

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// CachedProfile is the JSON-serializable device profile stored in Redis.
// IMPORTANT: MAC MUST always be in canonical form "AA-BB-CC-DD-EE-FF" (uppercase, hyphen-separated).
// Use CanonicalMAC() to normalize before storing.
type CachedProfile struct {
	MAC               string `json:"mac"` // canonical: AA-BB-CC-DD-EE-FF
	Manufacturer      string `json:"manufacturer,omitempty"`
	OUI               string `json:"oui,omitempty"`
	DeviceName        string `json:"device_name,omitempty"`
	DeviceClass       string `json:"device_class,omitempty"`
	OSName            string `json:"os_name,omitempty"`
	Version           string `json:"version,omitempty"`
	DHCPFingerprint   string `json:"dhcp_fingerprint,omitempty"`
	DHCPVendor        string `json:"dhcp_vendor,omitempty"`
	Hostname          string `json:"hostname,omitempty"`
	Score             string `json:"score,omitempty"`
	LastSeen          string `json:"last_seen,omitempty"`
	ProfileSource     string `json:"profile_source,omitempty"`      // dhcp | cloud | manual | endpoint
	CloudLookupStatus string `json:"cloud_lookup_status,omitempty"` // done | failed | not_found
	// FPHash is the FNV-32a hash of DHCPFingerprint+"|"+DHCPVendor.
	// Used for O(1) fingerprint change detection without string comparison.
	FPHash int32 `json:"fp_hash,omitempty"`
	// SnapshotID is the PG profile_snapshots.id for the snapshot that produced this cache entry.
	SnapshotID int64 `json:"snapshot_id,omitempty"`
}

// FingerprintHash computes a FNV-32a hash of the DHCP fingerprint and vendor class.
// The hash is cast to int32 (may be negative) to fit a PG INTEGER column.
// Same inputs always produce the same output; used for O(1) fingerprint change detection.
func FingerprintHash(fp, vendor string) int32 {
	h := fnv.New32a()
	h.Write([]byte(fp + "|" + vendor))
	return int32(h.Sum32())
}

// ToContextData converts a CachedProfile to the gRPC ContextProvider map format.
func (p *CachedProfile) ToContextData() map[string]string {
	data := make(map[string]string)
	data["mac"] = p.MAC
	if p.Manufacturer != "" {
		data["manufacturer"] = p.Manufacturer
	}
	if p.OUI != "" {
		data["oui"] = p.OUI
	}
	if p.DeviceName != "" {
		data["device_name"] = p.DeviceName
	}
	if p.DeviceClass != "" {
		data["device_class"] = p.DeviceClass
	}
	if p.OSName != "" {
		data["os_name"] = p.OSName
	}
	if p.Version != "" {
		data["version"] = p.Version
	}
	if p.DHCPFingerprint != "" {
		data["dhcp_fingerprint"] = p.DHCPFingerprint
	}
	if p.DHCPVendor != "" {
		data["dhcp_vendor"] = p.DHCPVendor
	}
	if p.Hostname != "" {
		data["hostname"] = p.Hostname
	}
	if p.Score != "" {
		data["score"] = p.Score
	}
	if p.LastSeen != "" {
		data["last_seen"] = p.LastSeen
	}
	return data
}

// RedisStore manages device profile caching in Redis.
type RedisStore struct {
	client *redis.Client
	TTL    time.Duration
}

// NewRedisStore connects to Redis and verifies the connection with a PING.
func NewRedisStore(host, port, password string, db int, ttl time.Duration) (*RedisStore, error) {
	client := redis.NewClient(&redis.Options{
		Addr:     host + ":" + port,
		Password: password,
		DB:       db,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("redis ping: %w", err)
	}

	logRedis().Info("redis connected", "addr", host+":"+port, "db", db, "ttl", ttl)
	return &RedisStore{client: client, TTL: ttl}, nil
}

// Close closes the Redis client.
func (r *RedisStore) Close() error {
	return r.client.Close()
}

// Client returns the underlying *redis.Client for use in sub-systems that need
// direct Redis access (e.g. RedisCloudQueue).
func (r *RedisStore) Client() *redis.Client {
	return r.client
}

// GetProfile fetches a cached device profile by MAC address.
// Returns (nil, nil) when the key does not exist.
func (r *RedisStore) GetProfile(ctx context.Context, mac string) (*CachedProfile, error) {
	data, err := r.client.Get(ctx, profileKey(mac)).Bytes()
	if err == redis.Nil {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("redis get: %w", err)
	}
	var p CachedProfile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("unmarshal profile: %w", err)
	}
	return &p, nil
}

// SetProfile writes a device profile to Redis with the given TTL.
func (r *RedisStore) SetProfile(ctx context.Context, mac string, p *CachedProfile, ttl time.Duration) error {
	data, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("marshal profile: %w", err)
	}
	return r.client.Set(ctx, profileKey(mac), data, ttl).Err()
}

// DeleteProfile removes the cached profile for the given MAC.
func (r *RedisStore) DeleteProfile(ctx context.Context, mac string) error {
	return r.client.Del(ctx, profileKey(mac)).Err()
}

// Exists reports whether a profile is cached for the given MAC (cheap O(1) check).
func (r *RedisStore) Exists(ctx context.Context, mac string) bool {
	n, err := r.client.Exists(ctx, profileKey(mac)).Result()
	return err == nil && n > 0
}

// CanonicalMAC normalizes any MAC address representation to the project-wide canonical form:
// "AA-BB-CC-DD-EE-FF" — uppercase letters, hyphen-separated.
//
// ALL MAC addresses in the profiler service MUST be stored, logged, displayed and transmitted
// in this form. Never use colon form (aa:bb:cc:dd:ee:ff) in API responses, Redis or gRPC.
func CanonicalMAC(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		// Best-effort normalization for unexpected formats
		s := strings.ToUpper(mac)
		s = strings.ReplaceAll(s, ":", "-")
		s = strings.ReplaceAll(s, ".", "-")
		return s
	}
	return strings.ToUpper(strings.ReplaceAll(hw.String(), ":", "-"))
}

// profileKey returns the canonical Redis key for a MAC address.
// Format: profiler:AA-BB-CC-DD-EE-FF
func profileKey(mac string) string {
	return "profiler:" + CanonicalMAC(mac)
}
