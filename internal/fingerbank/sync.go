package fingerbank

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"profiler/internal/engine"
)

// Syncer manages periodic download and ingestion of the Fingerbank upstream DB.
type Syncer struct {
	apiKey        string
	dbDir         string
	seedDB        string // optional path to a packaged SQLite seed file
	store         *engine.FingerprintStore
	cron          *cron.Cron
	schedule      string
	tlsSkipVerify bool

	mu        sync.RWMutex
	lastSync  time.Time
	lastError string
	progress  Progress
}

// NewSyncer creates a new syncer. Call Start() to begin scheduled syncs.
func NewSyncer(apiKey, dbDir, seedDB, schedule string, store *engine.FingerprintStore, tlsSkipVerify bool) *Syncer {
	return &Syncer{
		apiKey:        apiKey,
		dbDir:         dbDir,
		seedDB:        seedDB,
		store:         store,
		schedule:      schedule,
		tlsSkipVerify: tlsSkipVerify,
	}
}

// Start begins the cron-scheduled syncs. Also runs an initial sync if no DB exists.
func (s *Syncer) Start() error {
	// Try seed DB ingestion regardless of API key presence
	dbPath := filepath.Join(s.dbDir, dbFilename)
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		if s.seedDB != "" {
			if _, serr := os.Stat(s.seedDB); serr == nil {
				go func() {
					logFingerbank().Info("ingesting seed DB", "path", s.seedDB)
					if err := Ingest(s.seedDB, s.store, &s.progress); err != nil {
						s.progress.fail(err)
						logFingerbank().Error("seed DB ingestion failed", "error", err)
					} else {
						s.progress.finish("seed ingestion complete")
						s.mu.Lock()
						s.lastSync = time.Now()
						s.mu.Unlock()
					}
				}()
			} else {
				logFingerbank().Warn("seed DB not found", "path", s.seedDB)
			}
		}
	} else {
		// Ingest existing downloaded file on startup
		go func() {
			logFingerbank().Info("ingesting existing local DB")
			if err := Ingest(dbPath, s.store, &s.progress); err != nil {
				s.progress.fail(err)
				logFingerbank().Error("startup ingestion failed", "error", err)
			} else {
				s.progress.finish("startup ingestion complete")
			}
		}()
	}

	if s.apiKey == "" {
		logFingerbank().Info("syncer disabled (no API key)")
		return nil
	}

	s.cron = cron.New()
	_, err := s.cron.AddFunc(s.schedule, func() {
		if err := s.RunSync(); err != nil {
			logFingerbank().Error("scheduled sync failed", "error", err)
		}
	})
	if err != nil {
		return fmt.Errorf("add cron schedule: %w", err)
	}

	s.cron.Start()
	logFingerbank().Info("syncer started", "schedule", s.schedule)

	// If still no local DB after seed attempt, download in background
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		go func() {
			logFingerbank().Info("running initial sync (no local DB found)")
			if err := s.RunSync(); err != nil {
				logFingerbank().Error("initial sync failed", "error", err)
			}
		}()
	}

	return nil
}

// Stop halts the cron scheduler.
func (s *Syncer) Stop() {
	if s.cron != nil {
		s.cron.Stop()
	}
}

// RunSync downloads the latest upstream DB and ingests it into the store.
func (s *Syncer) RunSync() error {
	logFingerbank().Info("sync starting")
	s.progress.reset()

	dbPath, err := Download(s.apiKey, s.dbDir, s.tlsSkipVerify, &s.progress)
	if err != nil {
		s.progress.fail(err)
		s.recordError(err)
		return fmt.Errorf("download: %w", err)
	}

	if err := Ingest(dbPath, s.store, &s.progress); err != nil {
		s.progress.fail(err)
		s.recordError(err)
		return fmt.Errorf("ingest: %w", err)
	}

	s.progress.finish("sync complete")

	logFingerbank().Info("sync complete")

	s.mu.Lock()
	s.lastSync = time.Now()
	s.lastError = ""
	s.mu.Unlock()

	return nil
}

func (s *Syncer) recordError(err error) {
	s.mu.Lock()
	s.lastError = err.Error()
	s.mu.Unlock()
}

// SyncStatus returns the last successful sync time, last error, and cron schedule.
func (s *Syncer) SyncStatus() (lastSync time.Time, lastErr string, schedule string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastSync, s.lastError, s.schedule
}

// IngestLocalFile ingests a manually-placed SQLite file (for air-gapped environments).
func (s *Syncer) IngestLocalFile(path string) error {
	s.progress.reset()
	err := Ingest(path, s.store, &s.progress)
	if err != nil {
		s.progress.fail(err)
	} else {
		s.progress.finish("local file ingestion complete")
	}
	return err
}

// SyncProgress returns a point-in-time snapshot of the current sync/ingest operation.
func (s *Syncer) SyncProgress() Snapshot {
	return s.progress.Snapshot()
}
