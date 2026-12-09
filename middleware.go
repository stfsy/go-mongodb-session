package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"strings"
)

// RecommendedCookieName is a portable cookie name for local development or environments
// that cannot use a __Host- prefix. Production deployments without cross-subdomain cookie
// sharing should use a __Host- prefixed name (such as "__Host-app_session") with Secure: true,
// Path: "/", and Domain: "" to prevent subdomain cookie-shadowing attacks.
const RecommendedCookieName = "app_session"

var errWorkspaceRequired = errors.New("session does not have an active workspace")

type errorResponse struct {
	Status int    `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
}

// MiddlewareConfig configures the session cookie extraction and enforcement middleware.
type MiddlewareConfig struct {
	// RequireWorkspace specifies whether the session must have an active WorkspaceID.
	RequireWorkspace bool
	// ExcludedPaths lists public paths that bypass session validation. Entries match
	// exactly unless they end in "/*", in which case the path and its subtree match.
	ExcludedPaths []string
	// ErrorHandler writes session middleware rejection responses. When nil, the
	// middleware uses its RFC-style JSON response format.
	ErrorHandler func(http.ResponseWriter, *http.Request, int, error)
}

// RequireSession returns an HTTP middleware enforcing that requests carry a valid,
// unrevoked session cookie using CookieManager.
func (s *Service) RequireSession(cfg ...MiddlewareConfig) (func(http.Handler) http.Handler, error) {
	if len(cfg) > 1 {
		return nil, errors.New("require session accepts at most one middleware configuration")
	}

	var config MiddlewareConfig
	if len(cfg) > 0 {
		config = cfg[0]
	}
	for i, excludedPath := range config.ExcludedPaths {
		if err := validateExcludedPath(excludedPath); err != nil {
			return nil, fmt.Errorf("validate excluded path %d: %w", i, err)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isPathExcluded(r.URL.Path, r.URL.RawPath, config.ExcludedPaths) {
				next.ServeHTTP(w, r)
				return
			}

			sess, err := s.ValidateCookie(r)
			if err != nil {
				slog.WarnContext(r.Context(), "unauthorized request rejected by session middleware",
					"error", err,
					"path", r.URL.Path,
				)

				// Evict dead cookie from client storage immediately on terminal authentication failures
				if isTerminalSessionError(err) {
					clearErr := s.ClearCookie(w)
					if clearErr != nil {
						slog.ErrorContext(r.Context(), "clear invalid session cookie failed", "err", clearErr)
					}
				}

				handleSessionError(config.ErrorHandler, w, r, http.StatusUnauthorized, err)
				return
			}

			if config.RequireWorkspace && sess.WorkspaceID == "" {
				handleSessionError(
					config.ErrorHandler,
					w,
					r,
					http.StatusForbidden,
					errWorkspaceRequired,
				)
				return
			}

			// Throttled sliding inactivity touch
			if err := s.touchSessionIfNeeded(r.Context(), sess); err != nil {
				slog.WarnContext(r.Context(), "refresh active session activity failed",
					"session_id", sess.ID,
					"err", err,
				)
				if isTerminalSessionError(err) {
					clearErr := s.ClearCookie(w)
					if clearErr != nil {
						slog.ErrorContext(r.Context(), "clear invalid session cookie failed", "err", clearErr)
					}
					handleSessionError(config.ErrorHandler, w, r, http.StatusUnauthorized, err)
					return
				}
			}

			ctx := withSession(r.Context(), sess)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}, nil
}

func isPathExcluded(requestPath, rawPath string, excludedPaths []string) bool {
	if !isCanonicalRequestPath(requestPath, rawPath) {
		return false
	}

	for _, excludedPath := range excludedPaths {
		pattern := strings.TrimSpace(excludedPath)
		switch {
		case pattern == "":
			continue
		case strings.HasSuffix(pattern, "/*"):
			base := strings.TrimSuffix(pattern, "/*")
			if requestPath == base || strings.HasPrefix(requestPath, base+"/") {
				return true
			}
		case requestPath == pattern:
			return true
		}
	}
	return false
}

func isCanonicalRequestPath(requestPath, rawPath string) bool {
	if requestPath == "" || !strings.HasPrefix(requestPath, "/") {
		return false
	}
	if strings.ContainsAny(requestPath, "\\\x00") {
		return false
	}
	if rawPath != "" {
		lowerRaw := strings.ToLower(rawPath)
		if strings.Contains(lowerRaw, "%2e") ||
			strings.Contains(lowerRaw, "%2f") ||
			strings.Contains(lowerRaw, "%5c") ||
			strings.Contains(lowerRaw, "%00") {
			return false
		}
	}
	if requestPath == "/" {
		return true
	}

	trimmed := strings.TrimPrefix(requestPath, "/")
	trimmed = strings.TrimSuffix(trimmed, "/")
	if trimmed == "" {
		// e.g. "//"
		return false
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func validateExcludedPath(excludedPath string) error {
	pattern := strings.TrimSpace(excludedPath)
	if pattern == "" {
		return errors.New("excluded path must not be empty")
	}
	if pattern != excludedPath {
		return errors.New("excluded path must not contain leading or trailing whitespace")
	}
	if !strings.HasPrefix(pattern, "/") {
		return errors.New("excluded path must start with '/'")
	}
	if strings.ContainsAny(pattern, "?#") {
		return errors.New("excluded path must not contain query or fragment delimiters")
	}

	base := pattern
	if strings.HasSuffix(pattern, "/*") {
		base = strings.TrimSuffix(pattern, "/*")
		if base == "" {
			return errors.New("wildcard cannot exclude all request paths")
		}
	}
	if strings.Contains(base, "*") {
		return errors.New("wildcard is only supported as a trailing '/*'")
	}
	if path.Clean(base) != base {
		return errors.New("excluded path must be clean and normalized")
	}
	return nil
}

func isTerminalSessionError(err error) bool {
	return errors.Is(err, ErrSessionRevoked) ||
		errors.Is(err, ErrSessionExpired) ||
		errors.Is(err, ErrSessionIdleTimeout) ||
		errors.Is(err, ErrSessionNotFound) ||
		errors.Is(err, ErrSessionInactive) ||
		errors.Is(err, ErrTokenExpired) ||
		errors.Is(err, ErrInvalidToken)
}

func sanitizeSessionError(err error) string {
	if errors.Is(err, errWorkspaceRequired) {
		return errWorkspaceRequired.Error()
	}
	if errors.Is(err, ErrTokenExpired) {
		return "session token has expired"
	}
	if errors.Is(err, ErrInvalidToken) {
		return "invalid or malformed session token"
	}
	if errors.Is(err, ErrSessionRevoked) {
		return "session has been revoked"
	}
	if errors.Is(err, ErrSessionExpired) {
		return "session has expired"
	}
	if errors.Is(err, ErrSessionIdleTimeout) {
		return "session idle timeout exceeded"
	}
	if errors.Is(err, ErrSessionNotFound) || errors.Is(err, ErrSessionInactive) {
		return "session is not active"
	}
	return "invalid or expired session"
}

func handleSessionError(
	handler func(http.ResponseWriter, *http.Request, int, error),
	w http.ResponseWriter,
	r *http.Request,
	status int,
	err error,
) {
	if handler != nil {
		handler(w, r, status, err)
		return
	}

	title := http.StatusText(status)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	encodeErr := json.NewEncoder(w).Encode(errorResponse{
		Status: status,
		Title:  title,
		Detail: sanitizeSessionError(err),
	})
	if encodeErr != nil {
		slog.ErrorContext(r.Context(), "write session error response failed", "err", encodeErr)
	}
}
