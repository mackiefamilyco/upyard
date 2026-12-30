package mcp

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mackiefamilyco/upyard/internal/auth"
	"github.com/mackiefamilyco/upyard/internal/secret"
)

const (
	// DefaultMaxHTTPBodyBytes is the maximum allowed JSON-RPC request body size on /mcp.
	DefaultMaxHTTPBodyBytes = 64 << 10 // 64 KiB

	mcpMaxHeaderBytes    = 16 << 10 // 16 KiB
	mcpReadHeaderTimeout = 5 * time.Second
	mcpReadTimeout       = 10 * time.Second
	mcpWriteTimeout      = 15 * time.Second
	mcpIdleTimeout       = 60 * time.Second
)

// HTTPHandlerOptions configures the optional MCP-over-HTTP endpoint handler.
type HTTPHandlerOptions struct {
	Server         *Server
	BearerToken    secret.Secret
	AllowedHosts   []string
	AllowedOrigins []string
	MaxBodyBytes   int64
	Logger         *slog.Logger
	Now            func() time.Time
}

// NewHTTPHandler builds a hardened http.Handler for the /mcp endpoint.
// Every request must pass method enforcement (POST only), Host allowlist,
// Origin allowlist (whenever an Origin header is present), constant-time
// Authorization: Bearer token check, and request body size limit.
func NewHTTPHandler(opts HTTPHandlerOptions) (http.Handler, error) {
	if opts.Server == nil {
		return nil, errors.New("mcp server is required")
	}
	if len(opts.BearerToken.Value()) < 32 {
		return nil, errors.New("mcp bearer token must be at least 32 bytes, generate with openssl rand -hex 32")
	}
	if len(opts.AllowedHosts) == 0 {
		return nil, errors.New("mcp allowed_hosts must not be empty")
	}

	allowedHosts := make(map[string]struct{}, len(opts.AllowedHosts))
	for _, h := range opts.AllowedHosts {
		trimmed := strings.ToLower(strings.TrimSpace(h))
		if trimmed != "" {
			allowedHosts[trimmed] = struct{}{}
		}
	}
	if len(allowedHosts) == 0 {
		return nil, errors.New("mcp allowed_hosts must contain at least one valid host")
	}

	allowedOrigins := make(map[string]struct{}, len(opts.AllowedOrigins))
	for _, o := range opts.AllowedOrigins {
		norm, ok := normalizeOrigin(o)
		if ok {
			allowedOrigins[norm] = struct{}{}
		}
	}

	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxHTTPBodyBytes
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	// Hash the expected bearer token once so comparisons are fixed-length and
	// constant-time regardless of the candidate token's length.
	expectedTokenHash := sha256.Sum256([]byte(opts.BearerToken.Value()))
	limiter := auth.NewLoginLimiter(opts.Now)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setMCPSecurityHeaders(w)

		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeMCPError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}

		// 1. Validate Host allowlist (prevents DNS rebinding).
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if host == "" {
			writeMCPError(w, http.StatusForbidden, "host not allowed")
			return
		}
		if _, ok := allowedHosts[host]; !ok {
			logger.Warn("mcp HTTP request rejected: host not in allowlist")
			writeMCPError(w, http.StatusForbidden, "host not allowed")
			return
		}

		// 2. Validate Origin allowlist whenever an Origin header is present.
		if originVals, hasOrigin := r.Header["Origin"]; hasOrigin {
			if len(originVals) != 1 {
				logger.Warn("mcp HTTP request rejected: invalid Origin header")
				writeMCPError(w, http.StatusForbidden, "origin not allowed")
				return
			}
			normOrigin, ok := normalizeOrigin(originVals[0])
			if !ok {
				logger.Warn("mcp HTTP request rejected: missing or malformed Origin header")
				writeMCPError(w, http.StatusForbidden, "origin not allowed")
				return
			}
			if _, allowed := allowedOrigins[normOrigin]; !allowed {
				logger.Warn("mcp HTTP request rejected: origin not in allowlist")
				writeMCPError(w, http.StatusForbidden, "origin not allowed")
				return
			}
		}

		// 3. Throttle failed bearer authentication attempts per direct peer IP
		// and validate Authorization: Bearer <token> in constant time.
		peerIP := mcpPeerIPKey(r.RemoteAddr)
		if allowed, retryAfter := limiter.Reserve(peerIP); !allowed {
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			logger.Warn("mcp HTTP request throttled", slog.String("peer_ip", peerIP))
			writeMCPError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
			return
		}
		if !checkBearerToken(r.Header.Get("Authorization"), expectedTokenHash) {
			logger.Warn("mcp HTTP request rejected: invalid bearer token", slog.String("peer_ip", peerIP))
			w.Header().Set("WWW-Authenticate", `Bearer realm="upyard-mcp"`)
			writeMCPError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		limiter.RecordSuccess(peerIP)

		// 4. Enforce request body size limit.
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeMCPError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			writeMCPError(w, http.StatusBadRequest, "failed to read request body")
			return
		}

		respBytes := opts.Server.HandleJSON(r.Context(), body)
		if respBytes == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBytes)
		_, _ = w.Write([]byte("\n"))
	}), nil
}

// NewStandaloneHTTPServer creates a hardened *http.Server serving only /mcp
// on listenAddr.
func NewStandaloneHTTPServer(listenAddr string, mcpHandler http.Handler) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpHandler)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		setMCPSecurityHeaders(w)
		http.NotFound(w, r)
	})

	return &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: mcpReadHeaderTimeout,
		ReadTimeout:       mcpReadTimeout,
		WriteTimeout:      mcpWriteTimeout,
		IdleTimeout:       mcpIdleTimeout,
		MaxHeaderBytes:    mcpMaxHeaderBytes,
	}
}

func mcpPeerIPKey(remoteAddr string) string {
	addr, err := auth.PeerIP(remoteAddr)
	if err != nil {
		return "unknown"
	}
	return addr.String()
}

func checkBearerToken(authHeader string, expectedHash [sha256.Size]byte) bool {
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return false
	}
	candidate := strings.TrimPrefix(authHeader, "Bearer ")
	if candidate == "" {
		return false
	}
	gotHash := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(gotHash[:], expectedHash[:]) == 1
}

func normalizeOrigin(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "null") {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return "", false
	}
	if u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	return scheme + "://" + strings.ToLower(u.Host), true
}

func setMCPSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
}

func writeMCPError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + msg + `"}` + "\n"))
}
