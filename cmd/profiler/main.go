// @title profiler API
// @version 1.0.0
// @description profiler microservice.
// @contact.name Engineering
// @host 127.0.0.1:8080
// @BasePath /
// @schemes http
// @tag.name System
// @tag.description Service status and health endpoints.
package main

import (
	"context"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/joho/godotenv"

	"profiler/internal/httpapi"
	"profiler/internal/store"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	_ = godotenv.Load()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	httpPort := getenvPortDefault("PROFILER_HTTP_PORT", "8080")
	httpAddr := ":" + httpPort
	appEnv := getenvAppEnv("APP_ENV", "development")
	enableDocs := appEnv != "production"
	if appEnv != "production" {
		enableDocs = getenvBoolDefault("URSA_ENABLE_DOCS", true)
	}

	// Configure slog with dynamic level control
	level := &slog.LevelVar{}
	if appEnv == "development" {
		level.Set(slog.LevelDebug)
	} else {
		level.Set(slog.LevelInfo)
	}
	opts := &slog.HandlerOptions{Level: level}
	slogger := slog.New(slog.NewJSONHandler(os.Stdout, opts))
	slog.SetDefault(slogger)

	// Legacy logger for components still using log.Logger
	logger := log.New(os.Stdout, "profiler ", log.LstdFlags|log.LUTC)
	slogger.Info("service starting", "env", appEnv, "http_port", httpPort)

	// PostgreSQL — optional. Service starts without it; DB-dependent routes return 503.
	var pgStore *store.PostgresStore
	if pgDSN := strings.TrimSpace(os.Getenv("URSA_PG_DSN")); pgDSN != "" {
		s, err := store.NewPostgresStore(pgDSN)
		if err != nil {
			logger.Printf("postgres unavailable: %v", err)
		} else {
			if err := s.Init(ctx); err != nil {
				logger.Printf("postgres migration failed: %v", err)
			} else {
				pgStore = s
				defer pgStore.Close()
				logger.Printf("postgres connected and migrations applied")
			}
		}
	}

	httpServer := &http.Server{
		Addr:              httpAddr,
		Handler:           httpapi.New(pgStore, logger, enableDocs, appEnv, level),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slogger.Info("http listening", "addr", httpAddr, "env", appEnv, "docs_enabled", enableDocs)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}
}

func getenvPortDefault(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	value = strings.TrimPrefix(value, ":")
	if _, err := strconv.Atoi(value); err != nil {
		return fallback
	}
	return value
}

func getenvBoolDefault(key string, fallback bool) bool {
	value := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if value == "" {
		return fallback
	}
	if value == "1" || value == "true" || value == "yes" || value == "on" {
		return true
	}
	if value == "0" || value == "false" || value == "no" || value == "off" {
		return false
	}
	return fallback
}

func getenvAppEnv(key, fallback string) string {
	value := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if value == "" {
		return fallback
	}
	switch value {
	case "development", "staging", "production":
		return value
	default:
		return fallback
	}
}
