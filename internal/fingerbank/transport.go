package fingerbank

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// ProxyTransport returns an http.Transport that respects HTTP_PROXY/HTTPS_PROXY
// environment variables. When tlsSkipVerify is true it also skips server
// certificate verification (needed behind MITM proxies like Netskope).
func ProxyTransport(tlsSkipVerify bool) *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 15 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: tlsSkipVerify, //nolint:gosec // controlled by URSA_PROFILER_TLS_SKIP_VERIFY
		},
	}
}
