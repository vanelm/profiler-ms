package fingerbank

import "log/slog"

// Component loggers — always use the current default slog handler.
// See internal/httpapi/log.go for the full convention.

func logFingerbank() *slog.Logger { return slog.With("component", "fingerbank") }
