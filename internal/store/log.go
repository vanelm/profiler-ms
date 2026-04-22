package store

import "log/slog"

// Component loggers — always use the current default slog handler.
// See internal/httpapi/log.go for the full convention.

func logPostgres() *slog.Logger { return slog.With("component", "postgres") }
func logRedis() *slog.Logger    { return slog.With("component", "redis") }
