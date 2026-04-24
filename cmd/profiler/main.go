// @title profiler API
// @version 1.0.0
// @description profiler microservice.
// @contact.name Engineering
// @host 127.0.0.1:8080
// @BasePath /
// @schemes http
// @securityDefinitions.apikey BearerAuth
// @in header
// @name Authorization
// @description Paste the JWT token (without "Bearer " prefix)
// @tag.name Database
// @tag.description Fingerbank database sync and status.
// @tag.name Endpoints
// @tag.description Profiled endpoint records.
// @tag.name Profiling
// @tag.description On-demand device profiling.
// @tag.name Signatures
// @tag.description Manual DHCP fingerprint signature CRUD and import/export.
// @tag.name System
// @tag.description Service status and health endpoints.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/joho/godotenv"
	"github.com/soheilhy/cmux"

	"profiler/internal/config"
	sqlcdb "profiler/internal/db"
	"profiler/internal/dhcp"
	"profiler/internal/cloudworker"
	"profiler/internal/engine"
	"profiler/internal/fingerbank"
	"profiler/internal/grpcapi"
	"profiler/internal/httpapi"
	"profiler/internal/store"
	"profiler/internal/version"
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
		"version", version.Version,
		"commit", version.Commit,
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

	// Redis profile cache — optional
	var redisStore *store.RedisStore
	if cfg.RedisHost != "" {
		rs, err := store.NewRedisStore(cfg.RedisHost, cfg.RedisPort, cfg.RedisPassword, cfg.RedisDB, cfg.RedisTTL)
		if err != nil {
			slogger.Warn("redis unavailable, running without cache", "error", err)
		} else {
			redisStore = rs
			defer redisStore.Close()
		}
	} else {
		slogger.Info("redis not configured — profile caching disabled")
	}

	// Context change notifier (pub/sub hub for gRPC WatchContextChanges)
	notifier := grpcapi.NewNotifier()

	// Redis Streams cloud lookup queue — initialised only when Redis is available.
	var cloudQueue *store.RedisCloudQueue
	if redisStore != nil {
		cq, err := store.NewRedisCloudQueue(redisStore.Client())
		if err != nil {
			slogger.Warn("cloud queue init failed, cloud lookups disabled", "error", err)
		} else {
			cloudQueue = cq
		}
	}

	// gRPC ContextProvider server
	grpcSrv := grpcapi.NewServer(eng, pgStore, notifier, redisStore, fbAPI, cloudQueue)

	// Start cloud lookup worker if both Redis queue and Fingerbank API are available.
	if cloudQueue != nil && fbAPI != nil {
		worker := cloudworker.New(cloudQueue, pgStore, fbAPI, eng, notifier, redisStore)
		go worker.Start(ctx)
	}

	// DHCP listener (passive collector)
	if cfg.DHCPEnabled {
		var queries *sqlcdb.Queries
		if pgStore != nil {
			queries = pgStore.Queries
		}
		listener := dhcp.NewListener(cfg.DHCPListen, eng, queries, fbAPI, notifier, redisStore, cfg.DHCPMode)
		go func() {
			if err := listener.Start(ctx); err != nil {
				slogger.Error("dhcp listener error", "error", err)
			}
		}()
	}

	jwtSecret := strings.TrimSpace(os.Getenv("URSA_JWT_SECRET"))

	// Single port serves both HTTP/1.1 and gRPC via cmux.
	httpHandler := httpapi.New(pgStore, logger, cfg.EnableDocs, cfg.AppEnv, level, eng, fbAPI, syncer, notifier, jwtSecret, redisStore)

	// Create a shared TCP listener for HTTP + gRPC multiplexing.
	lis, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", httpAddr, err)
	}
	mux := cmux.New(lis)
	grpcLis := mux.MatchWithWriters(cmux.HTTP2MatchHeaderFieldSendSettings("content-type", "application/grpc"))
	httpLis := mux.Match(cmux.Any())

	httpServer := &http.Server{
		Handler:           httpHandler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 3)
	go func() {
		slogger.Info("grpc+http listening", "addr", httpAddr, "env", cfg.AppEnv, "docs_enabled", cfg.EnableDocs)
		if err := mux.Serve(); err != nil && !errors.Is(err, cmux.ErrListenerClosed) && !errors.Is(err, net.ErrClosed) {
			errCh <- err
		}
	}()
	go func() {
		if err := grpcSrv.GRPCServer().Serve(grpcLis); err != nil {
			errCh <- err
		}
	}()
	go func() {
		if err := httpServer.Serve(httpLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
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
