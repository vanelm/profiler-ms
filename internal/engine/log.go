package engine

import "log/slog"

// Component loggers — always use the current default slog handler.
// See internal/httpapi/log.go for the full convention.

func logEngine() *slog.Logger { return slog.With("component", "engine") }
