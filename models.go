package session

import (
	"slices"
	"time"
)

// Status represents the lifecycle state of a session.
type Status string

const (
	StatusActive  Status = "active"
	StatusRevoked Status = "revoked"
	StatusExpired Status = "expired"
)

// Session represents an authenticated session record stored exclusively on the server.
// JWT tokens stored in HTTP cookies tie directly to a Session via SessionID without exposing any user PII.
type Session struct {
	ID             string         `bson:"_id"                       json:"id"`
	UserID         string         `bson:"user_id"                   json:"user_id"                   validate:"required"`
	WorkspaceID    string         `bson:"workspace_id,omitempty"    json:"workspace_id,omitempty"`
	RoleIDs        []string       `bson:"role_ids,omitempty"        json:"role_ids,omitempty"`
	Status         Status         `bson:"status"                    json:"status"                    validate:"required,oneof=active revoked expired"`
	IPAddress      string         `bson:"ip_address,omitempty"      json:"ip_address,omitempty"`
	UserAgent      string         `bson:"user_agent,omitempty"      json:"user_agent,omitempty"`
	Metadata       map[string]any `bson:"metadata,omitempty"        json:"metadata,omitempty"`
	ExpiresAt      time.Time      `bson:"expires_at"                json:"expires_at"                validate:"required"`
	RevokedAt      *time.Time     `bson:"revoked_at,omitempty"      json:"revoked_at,omitempty"`
	LastActivityAt time.Time      `bson:"last_activity_at"         json:"last_activity_at"`
	CreatedAt      time.Time      `bson:"created_at"                json:"created_at"`
	UpdatedAt      time.Time      `bson:"updated_at"                json:"updated_at"`
}

func cloneSession(session *Session) *Session {
	if session == nil {
		return nil
	}
	cloned := *session
	cloned.RoleIDs = slices.Clone(session.RoleIDs)
	cloned.Metadata = cloneMetadata(session.Metadata)
	if session.RevokedAt != nil {
		revokedAt := *session.RevokedAt
		cloned.RevokedAt = &revokedAt
	}
	return &cloned
}

func cloneMetadata(metadata map[string]any) map[string]any {
	if metadata == nil {
		return nil
	}
	cloned := make(map[string]any, len(metadata))
	for key, value := range metadata {
		cloned[key] = cloneMetadataValue(value)
	}
	return cloned
}

func cloneMetadataValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneMetadata(typed)
	case []any:
		cloned := make([]any, len(typed))
		for i := range typed {
			cloned[i] = cloneMetadataValue(typed[i])
		}
		return cloned
	case []string:
		return slices.Clone(typed)
	case map[string]string:
		cloned := make(map[string]string, len(typed))
		for key, item := range typed {
			cloned[key] = item
		}
		return cloned
	default:
		return value
	}
}

// IsActive returns true if the session is active, unrevoked, and unexpired.
func (s *Session) IsActive() bool {
	if s == nil {
		return false
	}
	if s.Status != StatusActive {
		return false
	}
	if s.RevokedAt != nil {
		return false
	}
	return time.Now().UTC().Before(s.ExpiresAt)
}

// HasRoleID returns true if the session contains the specified role ID string.
func (s *Session) HasRoleID(roleID string) bool {
	if s == nil {
		return false
	}
	for _, r := range s.RoleIDs {
		if r == roleID {
			return true
		}
	}
	return false
}

// CreateSessionInput provides parameters required to initialize a new server-side session.
type CreateSessionInput struct {
	UserID      string         // Required: user ID (usr_...)
	WorkspaceID string         // Optional: active workspace ID (ws_...)
	RoleIDs     []string       // Optional: role IDs within the active workspace
	IPAddress   string         // Optional: client IP address
	UserAgent   string         // Optional: client User-Agent
	Metadata    map[string]any // Optional: application-specific session metadata
}

// SwitchWorkspaceInput provides the target workspace state for a session rotation.
type SwitchWorkspaceInput struct {
	WorkspaceID string         // Required: target workspace ID (ws_...)
	RoleIDs     []string       // Optional: role IDs within the target workspace
	Metadata    map[string]any // Optional: metadata scoped to the target workspace
}
