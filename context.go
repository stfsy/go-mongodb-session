package session

import "context"

type contextKey struct {
	name string
}

var sessionContextKey = &contextKey{name: "auth_session"}

// WithSession injects an authenticated Session into the context.
func WithSession(ctx context.Context, s *Session) context.Context {
	return context.WithValue(ctx, sessionContextKey, s)
}

// SessionFromContext extracts the Session from the context if present.
func SessionFromContext(ctx context.Context) (*Session, bool) {
	s, ok := ctx.Value(sessionContextKey).(*Session)
	return s, ok && s != nil
}

// UserIDFromContext returns the authenticated user ID from context, or empty string if not authenticated.
func UserIDFromContext(ctx context.Context) string {
	if s, ok := SessionFromContext(ctx); ok {
		return s.UserID
	}
	return ""
}

// WorkspaceIDFromContext returns the active workspace ID from context, or empty string if none is set.
func WorkspaceIDFromContext(ctx context.Context) string {
	if s, ok := SessionFromContext(ctx); ok {
		return s.WorkspaceID
	}
	return ""
}

// RoleIDsFromContext returns the session's role IDs within the active workspace as a string slice, or nil if none is set.
func RoleIDsFromContext(ctx context.Context) []string {
	if s, ok := SessionFromContext(ctx); ok {
		return s.RoleIDs
	}
	return nil
}

// HasRoleIDInContext returns true if the authenticated session contains the specified role ID.
func HasRoleIDInContext(ctx context.Context, roleID string) bool {
	if s, ok := SessionFromContext(ctx); ok {
		return s.HasRoleID(roleID)
	}
	return false
}

// HasRoleInContext is an alias for HasRoleIDInContext.
func HasRoleInContext(ctx context.Context, roleID string) bool {
	return HasRoleIDInContext(ctx, roleID)
}
