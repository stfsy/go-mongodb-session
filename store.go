package session

import (
	"context"
	"errors"
	"time"
)

// Common repository errors.
var (
	ErrSessionNotFound    = errors.New("session not found")
	ErrSessionRevoked     = errors.New("session has been revoked")
	ErrSessionExpired     = errors.New("session has expired")
	ErrSessionInactive    = errors.New("session is not active")
	ErrSessionIdleTimeout = errors.New("session idle timeout exceeded")
	ErrInvalidToken       = errors.New("invalid or malformed session token")
	ErrTokenExpired       = errors.New("session token has expired")
	ErrDuplicateKey       = errors.New("session already exists with this key")
)

// Store declares persistence contracts for session records.
type Store interface {
	// GetSessionByID retrieves a single session by its unique ID.
	GetSessionByID(ctx context.Context, id string) (*Session, error)

	// CreateSession stores a new session record.
	CreateSession(ctx context.Context, session *Session) error

	// UpdateSession updates an existing session record.
	UpdateSession(ctx context.Context, session *Session) error

	// RevokeSession revokes a single session by marking its status as revoked and setting revoked_at.
	RevokeSession(ctx context.Context, id string, revokedAt time.Time) error

	// RevokeUserSession revokes a single session ensuring it belongs to the specified user.
	RevokeUserSession(ctx context.Context, userID, id string, revokedAt time.Time) error

	// RevokeAllUserSessions revokes all active sessions belonging to the given user.
	RevokeAllUserSessions(ctx context.Context, userID string, revokedAt time.Time) error

	// RevokeAllWorkspaceSessions revokes all active sessions bound to the given workspace.
	RevokeAllWorkspaceSessions(ctx context.Context, workspaceID string, revokedAt time.Time) error

	// ListUserSessions returns all active sessions for a given user.
	ListUserSessions(ctx context.Context, userID string) ([]*Session, error)

	// TouchSession updates the last activity timestamp for a session.
	TouchSession(ctx context.Context, id string, lastActivityAt time.Time) error

	// DeleteExpiredSessions cleans up sessions whose expiration timestamp is prior to the cutoff.
	DeleteExpiredSessions(ctx context.Context, before time.Time) (int64, error)
}
