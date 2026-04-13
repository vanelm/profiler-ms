package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/golang-migrate/migrate/v4"
	migratepg "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	_ "github.com/jackc/pgx/v5/stdlib"

	migrations "profiler/db"
)

// PostgresStore wraps a PostgreSQL connection pool.
// Add your sqlc Queries field and service-specific methods here.
type PostgresStore struct {
	db *sql.DB
	// queries *sqlcdb.Queries  // uncomment after running generate-sqlc.sh
}

func NewPostgresStore(dsn string) (*PostgresStore, error) {
	logPostgres().Debug("postgres connecting")
	d, err := sql.Open("pgx", dsn)
	if err != nil {
		logPostgres().Error("postgres connection failed", "error", err)
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	d.SetMaxOpenConns(25)
	d.SetMaxIdleConns(5)
	d.SetConnMaxLifetime(5 * time.Minute)
	logPostgres().Debug("postgres connection pool configured", "max_open_conns", 25, "max_idle_conns", 5)
	return &PostgresStore{db: d}, nil
}

func (s *PostgresStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Init applies all pending up-migrations from the shared submodule.
func (s *PostgresStore) Init(_ context.Context) error {
	logPostgres().Debug("postgres migrations starting")
	src, err := iofs.New(migrations.Migrations, ".")
	if err != nil {
		logPostgres().Error("postgres migration source failed", "error", err)
		return fmt.Errorf("migration source: %w", err)
	}
	driver, err := migratepg.WithInstance(s.db, &migratepg.Config{})
	if err != nil {
		logPostgres().Error("postgres migration driver failed", "error", err)
		return fmt.Errorf("migration driver: %w", err)
	}
	m, err := migrate.NewWithInstance("iofs", src, "postgres", driver)
	if err != nil {
		logPostgres().Error("postgres migrate instance failed", "error", err)
		return fmt.Errorf("migrate instance: %w", err)
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		logPostgres().Error("postgres migration up failed", "error", err)
		return fmt.Errorf("migrate up: %w", err)
	}
	logPostgres().Debug("postgres migrations completed")
	return nil
}

// TODO: Add your store methods here, e.g.:
// func (s *PostgresStore) ListThings(ctx context.Context, limit int) ([]sqlcdb.Thing, error) {
//     return s.queries.ListThings(ctx, int32(limit))
// }
