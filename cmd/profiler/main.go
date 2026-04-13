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
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/joho/godotenv"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"profiler/internal/config"
	sqlcdb "profiler/internal/db"
	"profiler/internal/dhcp"
	"profiler/internal/engine"
	"profiler/internal/fingerbank"
	"profiler/internal/grpcapi"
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

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	httpAddr := ":" + cfg.HTTPPort

	// Configure slog with dynamic level control
	level := &slog.LevelVar{}
	if cfg.AppEnv == "development" {
		level.Set(slog.LevelDebug)
	} else {
		level.Set(slog.LevelInfo)
	}
	opts := &slog.HandlerOptions{Level: level}
	slogger := slog.New(slog.NewJSONHandler(os.Stdout, opts))
	slog.SetDefault(slogger)

	// Legacy logger for components still using log.Logger
	logger := log.New(os.Stdout, "profiler ", log.LstdFlags|log.LUTC)
	slogger.Info("service starting",
		"env", cfg.AppEnv,
		"http_port", cfg.HTTPPort,
		"dhcp_enabled", cfg.DHCPEnabled,
		"dhcp_listen", cfg.DHCPListen,
		"fb_cloud_enabled", cfg.FBCloudEnabled,
		"fb_api_key_set", cfg.FBAPIKey != "",
		"fb_db_path", cfg.FBDBPath,
		"fb_sync_cron", cfg.FBSyncCron,
	)

	// PostgreSQL — optional. Service starts without it; DB-dependent routes return 503.
	var pgStore *store.PostgresStore
	if cfg.PGDSN != "" {
		s, err := store.NewPostgresStore(cfg.PGDSN)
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

	// BadgerDB fingerprint store
	fpStore, err := engine.OpenStore(cfg.FBDBPath)
	if err != nil {
		return fmt.Errorf("open fingerprint store: %w", err)
	}
	defer fpStore.Close()
	eng := engine.NewEngine(fpStore)

	// Load manual signatures from PG into BadgerDB on startup
	if pgStore != nil {
		sigs, err := pgStore.Queries.ListEnabledManualSignatures(ctx)
		if err != nil {
			slogger.Warn("failed to load manual signatures", "error", err)
		} else if len(sigs) > 0 {
			entries := make([]engine.ManualSignatureEntry, 0, len(sigs))
			for _, s := range sigs {
				entries = append(entries, engine.ManualSignatureEntry{
					DHCPFingerprint: s.DhcpFingerprint.String,
					DHCPVendor:      s.DhcpVendor.String,
					DeviceName:      s.DeviceName,
					DeviceClass:     s.DeviceClass,
					Manufacturer:    s.Manufacturer.String,
					OSName:          s.OsName.String,
					Version:         s.Version.String,
					Score:           int(s.Score),
				})
			}
			eng.LoadManualSignatures(entries)
		}
	}

	// Fingerbank upstream syncer (downloads + ingests upstream DB on schedule)
	syncer := fingerbank.NewSyncer(cfg.FBAPIKey, cfg.FBDBPath, cfg.FBSeedDB, cfg.FBSyncCron, fpStore, cfg.TLSSkipVerify)
	if err := syncer.Start(); err != nil {
		return fmt.Errorf("start fingerbank syncer: %w", err)
	}
	defer syncer.Stop()

	// Fingerbank cloud API client (fallback for unknown fingerprints)
	var fbAPI *fingerbank.APIClient
	if cfg.FBCloudEnabled {
		fbAPI = fingerbank.NewAPIClient(cfg.FBAPIKey, cfg.TLSSkipVerify)
		slogger.Info("fingerbank cloud API enabled")
	}

	// Context change notifier (pub/sub hub for gRPC WatchContextChanges)
	notifier := grpcapi.NewNotifier()

	// gRPC ContextProvider server
	grpcSrv := grpcapi.NewServer(eng, pgStore, notifier)

	// DHCP listener (passive collector)
	if cfg.DHCPEnabled {
		var queries *sqlcdb.Queries
		if pgStore != nil {
			queries = pgStore.Queries
		}
		listener := dhcp.NewListener(cfg.DHCPListen, eng, queries, fbAPI, notifier)
		go func() {
			if err := listener.Start(ctx); err != nil {
				slogger.Error("dhcp listener error", "error", err)
			}
		}()
	}

	// Single port serves both HTTP/1.1 and gRPC (HTTP/2 h2c) via content-type routing.
	httpHandler := httpapi.New(pgStore, logger, cfg.EnableDocs, cfg.AppEnv, level, eng, fbAPI, syncer, notifier)
	muxHandler := grpcSrv.Handler(httpHandler)

	httpServer := &http.Server{
		Addr:              httpAddr,
		Handler:           h2c.NewHandler(muxHandler, &http2.Server{}),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slogger.Info("http+grpc listening", "addr", httpAddr, "env", cfg.AppEnv, "docs_enabled", cfg.EnableDocs)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		grpcSrv.GracefulStop()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}
}
