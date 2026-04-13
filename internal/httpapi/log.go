package httpapi

import "log/slog"

// Component loggers — always use the current default slog handler.
// Define one function per logical component as you add them.
// Example: func logThings() *slog.Logger { return slog.With("component", "things") }
//
// Convention:
//   - slog.Debug  — normal flow details, hot path (only visible in development)
//   - slog.Warn   — recoverable error, service continues
//   - slog.Error  — unrecoverable or unexpected error, should alert
//   - key style   — snake_case, e.g. "client_mac", "target_nas", "policy"
//
// Do NOT use package-level var loggers (var log = slog.With(...)) — they
// capture the default handler at init time, before main() calls slog.SetDefault.

func logHTTP() *slog.Logger { return slog.With("component", "http") }
