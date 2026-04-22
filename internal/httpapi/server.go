package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"profiler/internal/auth"
	"profiler/internal/engine"
	"profiler/internal/fingerbank"
	"profiler/internal/grpcapi"
	"profiler/internal/store"
	"profiler/internal/version"
)

// API is the HTTP handler for profiler.
// Add your service dependencies here and wire them in New().
type API struct {
	db       *store.PostgresStore
	redis    *store.RedisStore // may be nil
	eng      *engine.Engine
	fbAPI    *fingerbank.APIClient
	syncer   *fingerbank.Syncer
	notifier *grpcapi.Notifier
	logger   *log.Logger
	level    *slog.LevelVar
	appEnv   string
}

type setLogLevelRequest struct {
	Level string `json:"level"`
}

// New creates the root HTTP handler.
// pgStore may be nil; DB-dependent handlers should return 503 when it is.
//
// Logging convention: use logHTTP() (and similar per-component loggers from log.go)
// instead of calling slog directly, so every message carries a "component" label.
// Example:
//
//	logHTTP().Debug("request received", "method", r.Method, "path", r.URL.Path)
//	logHTTP().Warn("database unavailable", "error", err)
func New(pgStore *store.PostgresStore, logger *log.Logger, enableDocs bool, appEnv string, level *slog.LevelVar, eng *engine.Engine, fbAPI *fingerbank.APIClient, syncer *fingerbank.Syncer, notifier *grpcapi.Notifier, jwtSecret string, redis *store.RedisStore) http.Handler {
	api := &API{db: pgStore, redis: redis, eng: eng, fbAPI: fbAPI, syncer: syncer, notifier: notifier, logger: logger, level: level, appEnv: appEnv}

	authEnabled := jwtSecret != ""

	wrap := func(scope string, fn http.HandlerFunc) http.Handler {
		if !authEnabled {
			return fn
		}
		return auth.RequireScope(scope)(fn)
	}
	wrapByMethod := func(readScope, writeScope string, fn http.HandlerFunc) http.Handler {
		if !authEnabled {
			return fn
		}
		return methodScopeHandler(readScope, writeScope, fn)
	}

	apiV1 := http.NewServeMux()
	apiV1.HandleFunc("/token", api.handleTokenInfo)

	// Profiling
	apiV1.Handle("/profile", wrap("profiler:read", api.handleProfile))

	// Endpoints
	apiV1.Handle("/endpoints", wrapByMethod("endpoints:read", "endpoints:write", api.handleEndpoints))
	apiV1.Handle("/endpoints/", wrapByMethod("endpoints:read", "endpoints:write", api.handleEndpointByMAC))

	// Signatures
	apiV1.Handle("/signatures", wrapByMethod("signatures:read", "signatures:write", api.handleSignatures))
	apiV1.Handle("/signatures/import", wrap("signatures:write", api.handleSignaturesImport))
	apiV1.Handle("/signatures/export", wrap("signatures:read", api.handleSignaturesExport))
	apiV1.Handle("/signatures/", wrapByMethod("signatures:read", "signatures:write", api.handleSignatureByID))

	// DB management
	apiV1.Handle("/db/sync", wrap("db:write", api.handleDBSync))
	apiV1.Handle("/db/status", wrap("db:read", api.handleDBStatus))
	apiV1.Handle("/db/progress", wrap("db:read", api.handleDBProgress))

	// Build the API v1 handler chain: JWT auth wraps the entire mux.
	var apiV1Handler http.Handler = apiV1
	if authEnabled {
		apiV1Handler = auth.JWTMiddleware(jwtSecret)(apiV1)
	} else {
		slog.Warn("URSA_JWT_SECRET not set — /api/v1/ endpoints are unprotected")
	}

	mux := http.NewServeMux()
	// Public endpoints — no JWT required.
	mux.HandleFunc("/api/v1/healthz", api.handleHealth)
	mux.HandleFunc("/api/v1/version", api.handleVersion)
	if appEnv == "development" {
		mux.HandleFunc("/api/v1/log-level", api.handleLogLevel)
	}
	if enableDocs {
		mux.HandleFunc("/swagger", api.handleSwaggerUI)
		mux.HandleFunc("/scalar", api.handleScalarUI)
	}
	mux.HandleFunc("/openapi.yaml", api.handleOpenAPISpec)
	mux.Handle("/api/v1/", http.StripPrefix("/api/v1", apiV1Handler))
	return withCORS(mux)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func methodScopeHandler(readScope, writeScope string, fn http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims := auth.ClaimsFromContext(r.Context())
		if claims == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"authentication required"}`))
			return
		}
		scope := readScope
		if r.Method != http.MethodGet {
			scope = writeScope
		}
		if !claims.HasScope(scope) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"insufficient scope: requires ` + scope + `"}`))
			return
		}
		fn.ServeHTTP(w, r)
	})
}

// @Summary Show JWT token claims
// @Description Returns the decoded contents of the JWT token used in the request.
// @Tags System
// @Produce json
// @Success 200 {object} map[string]any "Token claims"
// @Failure 401 {object} map[string]string "Missing or invalid token"
// @Security BearerAuth
// @Router /api/v1/token [get]
func (api *API) handleTokenInfo(w http.ResponseWriter, r *http.Request) {
	claims := auth.ClaimsFromContext(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "no token claims in context")
		return
	}
	result := map[string]any{
		"sub":    claims.Subject,
		"iss":    claims.Issuer,
		"scopes": claims.Scopes,
		"org":    claims.Org,
	}
	if claims.ExpiresAt != nil {
		result["exp"] = claims.ExpiresAt.Time.Format(time.RFC3339)
	}
	if claims.IssuedAt != nil {
		result["iat"] = claims.IssuedAt.Time.Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, result)
}

// @Summary Health check
// @Description Returns service health status
// @Tags System
// @Produce json
// @Success 200 {object} map[string]bool
// @Router /api/v1/healthz [get]
func (api *API) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// @Summary Service version
// @Description Returns build version, git commit SHA and build timestamp.
// @Tags System
// @Produce json
// @Success 200 {object} map[string]string
// @Router /api/v1/version [get]
func (api *API) handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"version":    version.Version,
		"commit":     version.Commit,
		"build_time": version.BuildTime,
	})
}

func (api *API) handleLogLevel(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		api.handleLogLevelGet(w)
		return
	case http.MethodPost:
		api.handleLogLevelPost(w, r)
		return
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
}

// @Summary Get logging level
// @Description Returns current global logging level. Only available in development mode.
// @Tags System
// @Produce json
// @Success 200 {object} map[string]string "Current log level"
// @Router /api/v1/log-level [get]
func (api *API) handleLogLevelGet(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{
		"level": levelToString(api.level.Level()),
	})
}

// @Summary Set logging level
// @Description Sets current global logging level. Only available in development mode.
// @Description Available levels: debug, info, warn, error.
// @Tags System
// @Accept json
// @Produce json
// @Param level query string false "Log level (query)" Enums(debug,info,warn,error)
// @Param body body setLogLevelRequest false "Log level payload"
// @Success 200 {object} map[string]string "Updated log level"
// @Failure 400 {object} map[string]string "Invalid payload or level"
// @Router /api/v1/log-level [post]
func (api *API) handleLogLevelPost(w http.ResponseWriter, r *http.Request) {
	newLevel, err := parseRequestedLogLevel(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	slogLevel, ok := parseSlogLevel(newLevel)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid level: use debug, info, warn, or error")
		return
	}

	api.level.Set(slogLevel)
	logHTTP().Info("logging level changed", "new_level", newLevel)
	writeJSON(w, http.StatusOK, map[string]any{
		"level":   newLevel,
		"message": "logging level updated",
	})
}

func parseRequestedLogLevel(r *http.Request) (string, error) {
	level := strings.TrimSpace(r.URL.Query().Get("level"))
	if level != "" {
		return strings.ToLower(level), nil
	}

	if r.Body == nil {
		return "", errors.New("level parameter required (debug, info, warn, error)")
	}

	defer r.Body.Close()
	var body setLogLevelRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		return "", errors.New("invalid json body")
	}
	level = strings.ToLower(strings.TrimSpace(body.Level))
	if level == "" {
		return "", errors.New("level parameter required (debug, info, warn, error)")
	}
	return level, nil
}

func parseSlogLevel(level string) (slog.Level, bool) {
	switch level {
	case "debug":
		return slog.LevelDebug, true
	case "info":
		return slog.LevelInfo, true
	case "warn":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	default:
		return slog.LevelInfo, false
	}
}

func levelToString(level slog.Level) string {
	switch level {
	case slog.LevelDebug:
		return "debug"
	case slog.LevelInfo:
		return "info"
	case slog.LevelWarn:
		return "warn"
	case slog.LevelError:
		return "error"
	default:
		return strings.ToLower(level.String())
	}
}

func (api *API) handleOpenAPISpec(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	scheme := requestScheme(r)
	host := r.Host
	if host == "" {
		host = "127.0.0.1:8080"
	}
	for _, path := range []string{"docs/swagger.yaml", "openapi.yaml"} {
		spec, err := os.ReadFile(path)
		if err == nil {
			content := string(spec)
			if strings.Contains(content, "swagger: \"2.0\"") {
				content = rewriteSwagger2Host(content, host, scheme)
			} else {
				content = rewriteOpenAPI3Server(content, host, scheme)
			}
			_, _ = w.Write([]byte(content))
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("openapi spec not found — run ./internal/shared/scripts/generate-openapi.sh to generate it"))
}

func (api *API) handleSwaggerUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8">
    <title>profiler API - Swagger UI</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@3/swagger-ui.css">
  </head>
  <body>
    <div id="swagger-ui"></div>
    <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@3/swagger-ui-bundle.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@3/swagger-ui-standalone-preset.js"></script>
    <script>
      window.onload = function() {
        SwaggerUIBundle({
          url: "/openapi.yaml",
          dom_id: '#swagger-ui',
          deepLinking: true,
          presets: [SwaggerUIBundle.presets.apis, SwaggerUIStandalonePreset],
          plugins: [SwaggerUIBundle.plugins.DownloadUrl],
          layout: "StandaloneLayout"
        })
      }
    </script>
  </body>
</html>`))
}

func (api *API) handleScalarUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!doctype html>
<html>
<head>
  <title>profiler API - Scalar</title>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
</head>
<body>
  <script id="api-reference" data-url="/openapi.yaml"></script>
  <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script>
</body>
</html>`))
}

func requestScheme(r *http.Request) string {
	if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
		return proto
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func rewriteSwagger2Host(spec, host, scheme string) string {
	hostLine := regexp.MustCompile(`(?m)^host:\s*.*$`)
	schemesBlock := regexp.MustCompile(`(?m)^schemes:\s*\n-\s*.*$`)
	result := hostLine.ReplaceAllString(spec, "host: "+host)
	if schemesBlock.MatchString(result) {
		result = schemesBlock.ReplaceAllString(result, "schemes:\n- "+scheme)
	}
	return result
}

func rewriteOpenAPI3Server(spec, host, scheme string) string {
	serverURL := scheme + "://" + host
	firstServer := regexp.MustCompile(`(?m)^\s*-\s*url:\s*.*$`)
	if firstServer.MatchString(spec) {
		return firstServer.ReplaceAllString(spec, "  - url: "+serverURL)
	}
	return spec
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
