package proxy

import (
	"crypto/subtle"
	"log/slog"
	"net/http"
	"strings"

	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/reqid"
)

// initLocalAccess validates and copies optional local API key and Host
// allowlist settings from cfg into immutable Server fields. It repeats the
// config.Load checks defensively because programmatic callers and tests may
// construct *config.Config directly and pass it to proxy.New.
func initLocalAccess(cfg *config.Config) (apiKey []byte, allowedHosts map[string]struct{}, err error) {
	if cfg.APIKey != "" {
		if err := config.ValidateAPIKey(cfg.APIKey, "api_key"); err != nil {
			return nil, nil, err
		}
		apiKey = []byte(cfg.APIKey)
	}

	if cfg.AllowedHosts != nil {
		var hosts []string
		hosts, err = config.NormalizeAllowedHosts(cfg.AllowedHosts, "allowed_hosts")
		if err != nil {
			return nil, nil, err
		}
		allowedHosts = make(map[string]struct{}, len(hosts))
		for _, h := range hosts {
			allowedHosts[h] = struct{}{}
		}
	}
	return apiKey, allowedHosts, nil
}

// checkHost enforces the optional Host header allowlist on all incoming
// requests. When allowedHosts is empty, all hosts are accepted.
func (s *Server) checkHost(w http.ResponseWriter, r *http.Request) bool {
	if len(s.allowedHosts) == 0 {
		return true
	}
	norm, err := config.NormalizeHost(r.Host)
	if err == nil {
		if _, ok := s.allowedHosts[norm]; ok {
			return true
		}
	}
	ctx := reqid.WithID(r.Context(), reqid.New())
	if err != nil {
		// Do not log malformed Host headers.
		s.log().WarnContext(ctx, "blocked request: invalid host header",
			slog.String("method", logMethod(r.Method)), logPathAttr(r.URL.Path))
	} else {
		// norm is validated by config.NormalizeHost (printable ASCII hostname or IP with optional port).
		s.log().WarnContext(ctx, "blocked request: host not in allowlist",
			slog.String("method", logMethod(r.Method)), logPathAttr(r.URL.Path), slog.String("host", norm))
	}
	http.Error(w, "host not allowed", http.StatusForbidden)
	return false
}

// checkCrossOrigin enforces browser cross-origin protection on state-changing
// requests (e.g. POST) using Fetch Metadata (Sec-Fetch-Site) and Origin checks.
// Safe methods (GET, HEAD, OPTIONS), non-browser clients without browser
// headers, and same-origin browser requests (such as /explore) are allowed.
func (s *Server) checkCrossOrigin(w http.ResponseWriter, r *http.Request) bool {
	if err := s.crossOrigin.Check(r); err != nil {
		ctx := reqid.WithID(r.Context(), reqid.New())
		s.log().WarnContext(ctx, "blocked request: cross-origin state-changing request",
			slog.String("method", logMethod(r.Method)), logPathAttr(r.URL.Path), slog.Any("err", err))
		http.Error(w, "cross-origin request blocked", http.StatusForbidden)
		return false
	}
	return true
}

// requireAPIKey wraps an inference endpoint handler to enforce the optional
// local API key via the Authorization: Bearer <key> header.
func (s *Server) requireAPIKey(next http.HandlerFunc) http.HandlerFunc {
	if len(s.apiKey) == 0 {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		reason := s.verifyAPIKey(r)
		if reason != "" {
			ctx := reqid.WithID(r.Context(), reqid.New())
			s.log().WarnContext(ctx, "blocked request: unauthorized",
				slog.String("method", logMethod(r.Method)), logPathAttr(r.URL.Path), slog.String("reason", reason))
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// verifyAPIKey checks r's Authorization header against s.apiKey in constant
// time. Per RFC 7235 §2.1, the Bearer auth-scheme name is matched
// case-insensitively in ASCII. It returns "" on success or a non-secret
// rejection reason on failure.
func (s *Server) verifyAPIKey(r *http.Request) string {
	vals := r.Header.Values("Authorization")
	if len(vals) == 0 {
		return "missing"
	}
	if len(vals) > 1 {
		return "duplicate"
	}
	scheme, token, ok := strings.Cut(vals[0], " ")
	if !ok || !isBearerScheme(scheme) || token == "" {
		return "malformed"
	}
	if subtle.ConstantTimeCompare([]byte(token), s.apiKey) != 1 {
		return "mismatch"
	}
	return ""
}

// isBearerScheme reports whether scheme is ASCII case-insensitive "bearer"
// without using strings.EqualFold (banned repo-wide by teeplint).
func isBearerScheme(scheme string) bool {
	const want = "bearer"
	if len(scheme) != len(want) {
		return false
	}
	for i := range len(want) {
		b := scheme[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != want[i] {
			return false
		}
	}
	return true
}
