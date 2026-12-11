package session

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	eventid "github.com/oneweave/event-id"
	jwtcookie "github.com/stfsy/go-jwt-cookie"
)

const (
	// MaxAllowedTTL is the maximum accepted absolute session lifetime.
	MaxAllowedTTL = 7 * 24 * time.Hour
)

// SessionIDClaimKey is the key in the JWT cookie claims mapping to the server session ID.
const SessionIDClaimKey = "sid"

// Config specifies the initialization options for the session Service.
type Config struct {
	// TTL is the absolute lifetime of new sessions.
	TTL time.Duration
	// IdleTimeout is the maximum allowed period of inactivity.
	IdleTimeout time.Duration
}

// Service manages the lifecycle of server-side sessions and ties them to JWT cookies.
type Service struct {
	store         Store
	cookieManager *jwtcookie.CookieManager
	defaultTTL    time.Duration
	idleTimeout   time.Duration
}

// NewService constructs a session Service with a caller-configured cookie manager.
func NewService(store Store, cookieManager *jwtcookie.CookieManager, cfg Config) (*Service, error) {
	if store == nil {
		return nil, errors.New("store must not be nil")
	}
	if cookieManager == nil {
		return nil, errors.New("cookie manager must not be nil")
	}

	ttl := cfg.TTL
	if ttl <= 0 {
		return nil, errors.New("session TTL must be greater than zero")
	}
	if ttl < time.Second {
		return nil, errors.New("session TTL must be at least 1s")
	}
	if ttl != ttl.Truncate(time.Second) {
		return nil, errors.New("session TTL must be a whole number of seconds")
	}
	if ttl > MaxAllowedTTL {
		return nil, fmt.Errorf("session TTL must not exceed %s", MaxAllowedTTL)
	}
	if cfg.IdleTimeout <= 0 {
		return nil, errors.New("idle timeout must be greater than zero")
	}
	if cfg.IdleTimeout > ttl {
		return nil, errors.New("idle timeout must not exceed session TTL")
	}

	return &Service{
		store:         store,
		cookieManager: cookieManager,
		defaultTTL:    ttl,
		idleTimeout:   cfg.IdleTimeout,
	}, nil
}

// CreateSessionAndSetCookie initializes a new server-side session and sets the signed HTTP-only
// JWT cookie on the ResponseWriter. The JWT contains strictly the opaque session ID ("sid")
// without exposing any user identity, email, workspace, or role data.
func (s *Service) CreateSessionAndSetCookie(w http.ResponseWriter, r *http.Request, input CreateSessionInput) (*Session, error) {
	if strings.TrimSpace(input.UserID) == "" {
		return nil, fmt.Errorf("user_id is required to create a session")
	}

	sessionID, err := eventid.New("ses")
	if err != nil {
		return nil, fmt.Errorf("generate session ID: %w", err)
	}

	now := time.Now().UTC()
	expiresAt := now.Add(s.defaultTTL)

	sess := &Session{
		ID:             sessionID,
		UserID:         strings.TrimSpace(input.UserID),
		WorkspaceID:    strings.TrimSpace(input.WorkspaceID),
		RoleIDs:        slices.Clone(input.RoleIDs),
		Status:         StatusActive,
		IPAddress:      strings.TrimSpace(input.IPAddress),
		UserAgent:      strings.TrimSpace(input.UserAgent),
		Metadata:       maps.Clone(input.Metadata),
		ExpiresAt:      expiresAt,
		LastActivityAt: now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if err := s.store.CreateSession(r.Context(), cloneSession(sess)); err != nil {
		return nil, fmt.Errorf("persist session: %w", err)
	}

	// Zero-PII: only include the session ID in custom claims
	claims := map[string]string{
		SessionIDClaimKey: sessionID,
	}

	maxAgeSeconds := int(s.defaultTTL.Seconds())
	cookieErr := s.cookieManager.SetJWTCookieWithMaxAge(w, r, claims, maxAgeSeconds)
	if cookieErr != nil {
		revokeErr := s.store.RevokeSession(r.Context(), sess.ID, time.Now().UTC())
		if revokeErr != nil {
			return nil, fmt.Errorf("set session jwt cookie: %w; revoke unissued session %q: %w", cookieErr, sess.ID, revokeErr)
		}
		return nil, fmt.Errorf("set session jwt cookie: %w", cookieErr)
	}

	return sess, nil
}

// ValidateCookie extracts the JWT cookie from the HTTP request, validates its signature,
// and ensures the referenced server-side session is active and unrevoked.
func (s *Service) ValidateCookie(r *http.Request) (*Session, error) {
	claims, err := s.cookieManager.GetClaimsOfValid(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	sessionIDVal, ok := claims[SessionIDClaimKey]
	if !ok {
		return nil, ErrInvalidToken
	}

	sessionID, ok := sessionIDVal.(string)
	if !ok || sessionID == "" {
		return nil, ErrInvalidToken
	}

	sess, err := s.store.GetSessionByID(r.Context(), sessionID)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return nil, ErrSessionNotFound
		}
		return nil, fmt.Errorf("lookup session %q: %w", sessionID, err)
	}

	if err := s.validateSessionState(sess, time.Now().UTC()); err != nil {
		return nil, err
	}

	return cloneSession(sess), nil
}

func (s *Service) validateSessionState(sess *Session, now time.Time) error {
	if sess == nil {
		return ErrSessionInactive
	}
	if sess.Status == StatusRevoked || sess.RevokedAt != nil {
		return ErrSessionRevoked
	}
	if sess.Status == StatusExpired || !now.Before(sess.ExpiresAt) {
		return ErrSessionExpired
	}
	if sess.LastActivityAt.IsZero() {
		return ErrSessionInactive
	}
	if s.idleTimeout > 0 && now.Sub(sess.LastActivityAt) > s.idleTimeout {
		return ErrSessionIdleTimeout
	}
	if sess.Status != StatusActive {
		return ErrSessionInactive
	}
	return nil
}

// ClearCookie expires the configured session cookie.
func (s *Service) ClearCookie(w http.ResponseWriter) error {
	err := s.cookieManager.ClearJWTCookie(w)
	if err != nil {
		return fmt.Errorf("clear session jwt cookie: %w", err)
	}
	return nil
}

// RevokeSession revokes an individual session server-side.
func (s *Service) RevokeSession(ctx context.Context, sessionID string) error {
	if strings.TrimSpace(sessionID) == "" {
		return fmt.Errorf("session ID is required for revocation")
	}

	if err := s.store.RevokeSession(ctx, sessionID, time.Now().UTC()); err != nil {
		return fmt.Errorf("revoke session %q: %w", sessionID, err)
	}
	return nil
}

// RevokeUserSession revokes an individual session server-side while verifying user ownership,
// preventing IDOR vulnerabilities in self-service device/session termination endpoints.
func (s *Service) RevokeUserSession(ctx context.Context, userID, sessionID string) error {
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("user ID is required for scoped revocation")
	}
	if strings.TrimSpace(sessionID) == "" {
		return fmt.Errorf("session ID is required for scoped revocation")
	}

	if err := s.store.RevokeUserSession(ctx, strings.TrimSpace(userID), strings.TrimSpace(sessionID), time.Now().UTC()); err != nil {
		return fmt.Errorf("revoke user session %q: %w", sessionID, err)
	}
	return nil
}

// RevokeAllUserSessions revokes all active sessions for the given user.
func (s *Service) RevokeAllUserSessions(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("user ID is required for revoking all sessions")
	}

	if err := s.store.RevokeAllUserSessions(ctx, userID, time.Now().UTC()); err != nil {
		return fmt.Errorf("revoke all sessions for user %q: %w", userID, err)
	}
	return nil
}

// RevokeAllWorkspaceSessions revokes all active sessions bound to the given workspace.
func (s *Service) RevokeAllWorkspaceSessions(ctx context.Context, workspaceID string) error {
	if strings.TrimSpace(workspaceID) == "" {
		return fmt.Errorf("workspace ID is required for revoking all sessions")
	}

	if err := s.store.RevokeAllWorkspaceSessions(ctx, workspaceID, time.Now().UTC()); err != nil {
		return fmt.Errorf("revoke all sessions for workspace %q: %w", workspaceID, err)
	}
	return nil
}

// SwitchWorkspace revokes the active session and creates a new rotated session bound to the target workspace
// and role IDs, issuing a fresh HTTP-only JWT cookie on the response to prevent session fixation and privilege boundary leakage.
// It resolves the active session from the request context or cookie, enforces idle timeout,
// and preserves the caller's remaining absolute lifetime.
func (s *Service) SwitchWorkspace(w http.ResponseWriter, r *http.Request, input SwitchWorkspaceInput) (*Session, error) {
	targetWorkspaceID := strings.TrimSpace(input.WorkspaceID)
	if targetWorkspaceID == "" {
		return nil, fmt.Errorf("target workspace ID is required")
	}

	callerSess, ok := SessionFromContext(r.Context())
	if !ok || callerSess == nil {
		var err error
		callerSess, err = s.ValidateCookie(r)
		if err != nil {
			return nil, fmt.Errorf("validate caller session for switch: %w", err)
		}
	}

	now := time.Now().UTC()
	if err := s.validateSessionState(callerSess, now); err != nil {
		return nil, err
	}

	remainingTTL := callerSess.ExpiresAt.Sub(now)
	if remainingTTL <= 0 {
		return nil, ErrSessionExpired
	}
	expiresAt := callerSess.ExpiresAt
	if remainingTTL > s.defaultTTL {
		remainingTTL = s.defaultTTL
		expiresAt = now.Add(s.defaultTTL)
	}
	maxAgeSeconds := int(math.Ceil(remainingTTL.Seconds()))
	if maxAgeSeconds < 1 {
		maxAgeSeconds = 1
	}

	newSessionID, err := eventid.New("ses")
	if err != nil {
		return nil, fmt.Errorf("generate session ID: %w", err)
	}

	// 1. Revoke the previous session immediately via CAS atomic update
	if err := s.store.RevokeSession(r.Context(), callerSess.ID, now); err != nil {
		return nil, fmt.Errorf("revoke previous session %q: %w", callerSess.ID, err)
	}

	ip := r.RemoteAddr
	if ip == "" {
		ip = callerSess.IPAddress
	}
	userAgent := r.UserAgent()
	if userAgent == "" {
		userAgent = callerSess.UserAgent
	}

	newSess := &Session{
		ID:             newSessionID,
		UserID:         strings.TrimSpace(callerSess.UserID),
		WorkspaceID:    targetWorkspaceID,
		RoleIDs:        slices.Clone(input.RoleIDs),
		Status:         StatusActive,
		IPAddress:      strings.TrimSpace(ip),
		UserAgent:      strings.TrimSpace(userAgent),
		Metadata:       maps.Clone(input.Metadata),
		ExpiresAt:      expiresAt,
		LastActivityAt: now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	// 2. Persist rotated session and issue fresh cookie with aligned remaining lifetime
	if err := s.store.CreateSession(r.Context(), cloneSession(newSess)); err != nil {
		return nil, fmt.Errorf("create rotated session: %w", err)
	}
	claims := map[string]string{
		SessionIDClaimKey: newSessionID,
	}
	cookieErr := s.cookieManager.SetJWTCookieWithMaxAge(w, r, claims, maxAgeSeconds)
	if cookieErr != nil {
		revokeErr := s.store.RevokeSession(r.Context(), newSess.ID, time.Now().UTC())
		if revokeErr != nil {
			return nil, fmt.Errorf("set rotated session jwt cookie: %w; revoke unissued session %q: %w", cookieErr, newSess.ID, revokeErr)
		}
		return nil, fmt.Errorf("set rotated session jwt cookie: %w", cookieErr)
	}

	return newSess, nil
}

// TouchSession refreshes the last activity timestamp for an active session.
func (s *Service) TouchSession(ctx context.Context, sessionID string) error {
	if strings.TrimSpace(sessionID) == "" {
		return fmt.Errorf("session ID is required")
	}

	if err := s.store.TouchSession(ctx, sessionID, time.Now().UTC()); err != nil {
		return fmt.Errorf("touch session %q: %w", sessionID, err)
	}
	return nil
}

// touchSessionIfNeeded updates last_activity_at if sufficient time has elapsed since the last touch.
// This implements a throttled sliding inactivity window without write-amplifying on every request.
func (s *Service) touchSessionIfNeeded(ctx context.Context, sess *Session) error {
	if sess == nil {
		return nil
	}
	if sess.LastActivityAt.IsZero() {
		return ErrSessionInactive
	}
	if s.idleTimeout <= 0 {
		return nil
	}

	threshold := s.idleTimeout / 5
	if threshold < time.Minute {
		threshold = time.Minute
	}

	now := time.Now().UTC()
	if now.Sub(sess.LastActivityAt) > threshold {
		if err := s.store.TouchSession(ctx, sess.ID, now); err != nil {
			return fmt.Errorf("touch session %q: %w", sess.ID, err)
		}
	}
	return nil
}

// ListUserSessions returns all active sessions for the given user.
func (s *Service) ListUserSessions(ctx context.Context, userID string) ([]*Session, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("user ID is required")
	}

	now := time.Now().UTC()
	lastActivityCutoff := now.Add(-s.idleTimeout)
	sessions, err := s.store.ListUserSessions(ctx, userID, lastActivityCutoff)
	if err != nil {
		return nil, fmt.Errorf("list sessions for user %q: %w", userID, err)
	}

	activeSessions := make([]*Session, 0, len(sessions))
	for _, sess := range sessions {
		if err := s.validateSessionState(sess, now); err != nil {
			continue
		}
		activeSessions = append(activeSessions, cloneSession(sess))
	}
	return activeSessions, nil
}

// GetSession retrieves a single session by its unique ID.
func (s *Service) GetSession(ctx context.Context, sessionID string) (*Session, error) {
	if strings.TrimSpace(sessionID) == "" {
		return nil, fmt.Errorf("session ID is required")
	}

	sess, err := s.store.GetSessionByID(ctx, sessionID)
	if err != nil {
		return nil, fmt.Errorf("get session %q: %w", sessionID, err)
	}
	return cloneSession(sess), nil
}
