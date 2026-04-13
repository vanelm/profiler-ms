package grpcapi

import "log/slog"

func logGRPC() *slog.Logger {
	return slog.Default().With("component", "grpc")
}
