package middleware

import (
	"context"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultRequestTimeout is the baseline request context timeout for standard routes.
	DefaultRequestTimeout = 60 * time.Second

	// InstallRequestTimeout is the context timeout for protocol installation operations.
	InstallRequestTimeout = 15 * time.Minute

	// UninstallRequestTimeout is the context timeout for protocol uninstallation operations.
	UninstallRequestTimeout = 5 * time.Minute

	// SNIAutoScanWorkTimeout bounds the automatic Find Best SNIs handler's own
	// work for one request: a catalog acquisition (one directory listing and
	// one snapshot download, each bounded below) followed by one bounded
	// candidate batch. The handler applies it as its work context deadline.
	SNIAutoScanWorkTimeout = 3 * time.Minute

	// SNIAutoScanRequestTimeout is the route context budget for the automatic
	// Find Best SNIs batch endpoint, POST /api/servers/{server_id}/reality/auto-scan.
	// It covers the handler's work budget plus a margin, so the handler reports
	// its typed acquisition or scan error before the route context expires
	// instead of being cut off below its declared budget.
	SNIAutoScanRequestTimeout = SNIAutoScanWorkTimeout + time.Minute
)

// RequestTimeout returns the configured timeout duration based on the request URL path.
//   - Routes ending in /install, /deploy, or /setup receive InstallRequestTimeout (15 minutes).
//   - Routes ending in /uninstall receive UninstallRequestTimeout (5 minutes).
//   - Routes ending in /reality/auto-scan receive SNIAutoScanRequestTimeout, which covers the
//     handler's own SNIAutoScanWorkTimeout acquisition-plus-scan budget.
//   - All other routes receive defaultTimeout (or DefaultRequestTimeout if defaultTimeout <= 0).
func RequestTimeout(path string, defaultTimeout time.Duration) time.Duration {
	if defaultTimeout <= 0 {
		defaultTimeout = DefaultRequestTimeout
	}
	trimmed := strings.TrimRight(path, "/")
	if strings.HasSuffix(trimmed, "/install") || strings.HasSuffix(trimmed, "/deploy") || strings.HasSuffix(trimmed, "/setup") {
		return InstallRequestTimeout
	}
	if strings.HasSuffix(trimmed, "/uninstall") {
		return UninstallRequestTimeout
	}
	if strings.HasSuffix(trimmed, "/reality/auto-scan") {
		return SNIAutoScanRequestTimeout
	}
	return defaultTimeout
}

// OperationTimeout returns an HTTP middleware that applies an operation-aware context timeout.
// Protocol install and uninstall routes receive extended budgets (15m and 5m), while
// standard routes retain defaultTimeout (or 60s). Client disconnection cancellation is
// preserved through standard context inheritance.
func OperationTimeout(defaultTimeout time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			if path == "" && r.URL.RawPath != "" {
				path = r.URL.RawPath
			}
			timeout := RequestTimeout(path, defaultTimeout)
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer func() {
				cancel()
				if ctx.Err() == context.DeadlineExceeded {
					w.WriteHeader(http.StatusGatewayTimeout)
				}
			}()

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
