package db

import (
	"io/fs"
	"os"
)

// Migrations points to the service migration files from the shared submodule.
// Path is resolved at runtime relative to the service root.
// The folder name matches the service name used in sqlc.yaml.
var Migrations fs.FS = os.DirFS("./internal/shared/migrations/profiler")
