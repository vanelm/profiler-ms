package dhcp

import "log/slog"

// Component loggers — always use the current default slog handler.
// See internal/httpapi/log.go for the full convention.

func logDHCP() *slog.Logger { return slog.With("component", "dhcp") }
