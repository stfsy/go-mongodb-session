package session

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	jwtcookie "github.com/stfsy/go-jwt-cookie"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memoryStore provides an in-memory implementation of Store for hermetic unit testing.
type memoryStore struct {
	mu       sync.RWMutex
	sessions map[string]*Session
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		sessions: make(map[string]*Session),
	}
}

func (m *memoryStore) GetSessionByID(_ context.Context, id string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	s, ok := m.sessions[id]
	if !ok {
		return nil, ErrSessionNotFound
	}
	cp := *s
	return &cp, nil
}

func (m *memoryStore) CreateSession(_ context.Context, s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.sessions[s.ID]; ok {
		return ErrDuplicateKey
	}
	cp := *s
	m.sessions[s.ID] = &cp
	return nil
}

func (m *memoryStore) UpdateSession(_ context.Context, s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if s == nil {
		return ErrSessionInactive
	}
	if s.Status != StatusActive || s.RevokedAt != nil {
		return ErrSessionInactive
	}
	existing, ok := m.sessions[s.ID]
	if !ok {
		return ErrSessionNotFound
	}
	if existing.Status != StatusActive {
		return ErrSessionInactive
	}
	cp := *s
	m.sessions[s.ID] = &cp
	return nil
}

func (m *memoryStore) RevokeSession(_ context.Context, id string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	if s.Status != StatusActive {
		return ErrSessionInactive
	}
	s.Status = StatusRevoked
	s.RevokedAt = &revokedAt
	s.UpdatedAt = revokedAt
	return nil
}

func (m *memoryStore) RevokeUserSession(_ context.Context, userID, id string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	if s.UserID != userID {
		return ErrSessionNotFound
	}
	if s.Status != StatusActive {
		return ErrSessionInactive
	}
	s.Status = StatusRevoked
	s.RevokedAt = &revokedAt
	s.UpdatedAt = revokedAt
	return nil
}

func (m *memoryStore) RevokeAllUserSessions(_ context.Context, userID string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, s := range m.sessions {
		if s.UserID == userID && s.Status == StatusActive {
			s.Status = StatusRevoked
			s.RevokedAt = &revokedAt
			s.UpdatedAt = revokedAt
		}
	}
	return nil
}

func (m *memoryStore) RevokeAllWorkspaceSessions(_ context.Context, workspaceID string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, s := range m.sessions {
		if s.WorkspaceID == workspaceID && s.Status == StatusActive {
			s.Status = StatusRevoked
			s.RevokedAt = &revokedAt
			s.UpdatedAt = revokedAt
		}
	}
	return nil
}

func (m *memoryStore) ListUserSessions(_ context.Context, userID string, lastActivityCutoff time.Time) ([]*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []*Session
	for _, s := range m.sessions {
		if s.UserID == userID &&
			s.Status == StatusActive &&
			time.Now().UTC().Before(s.ExpiresAt) &&
			!s.LastActivityAt.Before(lastActivityCutoff) {
			cp := *s
			result = append(result, &cp)
		}
	}
	return result, nil
}

func (m *memoryStore) TouchSession(_ context.Context, id string, lastActivityAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	if s.Status == StatusRevoked || s.RevokedAt != nil {
		return ErrSessionRevoked
	}
	if s.Status == StatusExpired || !time.Now().UTC().Before(s.ExpiresAt) {
		return ErrSessionExpired
	}
	if s.Status != StatusActive {
		return ErrSessionInactive
	}
	s.LastActivityAt = lastActivityAt
	s.UpdatedAt = lastActivityAt
	return nil
}

func (m *memoryStore) DeleteExpiredSessions(_ context.Context, before time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var count int64
	for id, s := range m.sessions {
		if s.ExpiresAt.Before(before) {
			delete(m.sessions, id)
			count++
		}
	}
	return count, nil
}

const testSecret = "super-secret-key-32-bytes-long!!"
const testKidSalt = "test_kid_salt_16b"

func testConfig() Config {
	return Config{
		TTL:         12 * time.Hour,
		IdleTimeout: time.Hour,
	}
}

func testCookieManager(t *testing.T, opts ...jwtcookie.Option) *jwtcookie.CookieManager {
	t.Helper()

	defaultOptions := []jwtcookie.Option{
		jwtcookie.WithCookieName(RecommendedCookieName),
		jwtcookie.WithPath("/"),
		jwtcookie.WithSecure(false),
		jwtcookie.WithHTTPOnly(true),
		jwtcookie.WithSameSite(http.SameSiteLaxMode),
		jwtcookie.WithIssuer("test-issuer"),
		jwtcookie.WithAudience("test-audience"),
		jwtcookie.WithSigningMethodHS256(),
		jwtcookie.WithSigningKeyHMAC([]byte(testSecret), []byte(testKidSalt)),
		jwtcookie.WithValidationKeysHMAC([][]byte{[]byte(testSecret)}),
	}
	defaultOptions = append(defaultOptions, opts...)

	manager, err := jwtcookie.NewCookieManager(defaultOptions...)
	require.NoError(t, err)
	return manager
}

func requireSessionMiddleware(t *testing.T, svc *Service, cfg ...MiddlewareConfig) func(http.Handler) http.Handler {
	t.Helper()
	middleware, err := svc.RequireSession(cfg...)
	require.NoError(t, err)
	return middleware
}

func TestNewService_Validation(t *testing.T) {
	store := newMemoryStore()

	t.Run("nil store returns error", func(t *testing.T) {
		svc, err := NewService(nil, testCookieManager(t), testConfig())
		assert.Error(t, err)
		assert.Nil(t, svc)
	})

	t.Run("nil cookie manager returns error", func(t *testing.T) {
		svc, err := NewService(store, nil, testConfig())
		assert.Error(t, err)
		assert.Nil(t, svc)
	})

	t.Run("valid configuration initializes correctly", func(t *testing.T) {
		cfg := testConfig()
		cfg.TTL = 5 * 24 * time.Hour

		svc, err := NewService(store, testCookieManager(t), cfg)
		require.NoError(t, err)
		assert.NotNil(t, svc)
		assert.Equal(t, 5*24*time.Hour, svc.defaultTTL)
	})

	tests := []struct {
		name   string
		mutate func(*Config)
		match  string
	}{
		{"missing TTL", func(cfg *Config) { cfg.TTL = 0 }, "session TTL"},
		{"missing idle timeout", func(cfg *Config) { cfg.IdleTimeout = 0 }, "idle timeout"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			tc.mutate(&cfg)
			svc, err := NewService(store, testCookieManager(t), cfg)
			assert.ErrorContains(t, err, tc.match)
			assert.Nil(t, svc)
		})
	}
}

func TestCreateSessionAndSetCookie_And_ZeroPII(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)

	t.Run("missing user_id fails", func(t *testing.T) {
		_, err := svc.CreateSessionAndSetCookie(w, req, CreateSessionInput{})
		assert.Error(t, err)
	})

	t.Run("successful creation, sets cookie, and zero PII in token payload", func(t *testing.T) {
		sess, err := svc.CreateSessionAndSetCookie(w, req, CreateSessionInput{
			UserID:      "usr_test123",
			WorkspaceID: "ws_acme456",
			RoleIDs:     []string{"role_primary", "role_secondary"},
			IPAddress:   "192.168.1.1",
			UserAgent:   "Mozilla/5.0",
			Metadata:    map[string]any{"plan": "pro"},
		})
		require.NoError(t, err)
		require.NotNil(t, sess)
		assert.NotEmpty(t, sess.ID)
		assert.True(t, strings.HasPrefix(sess.ID, "ses_"))
		assert.Equal(t, "usr_test123", sess.UserID)
		assert.Equal(t, "ws_acme456", sess.WorkspaceID)
		assert.Equal(t, []string{"role_primary", "role_secondary"}, sess.RoleIDs)
		assert.True(t, sess.HasRoleID("role_primary"))
		assert.True(t, sess.HasRoleID("role_secondary"))
		assert.False(t, sess.HasRoleID("unknown_role"))
		assert.Equal(t, StatusActive, sess.Status)
		assert.True(t, sess.IsActive())

		// Verify cookie was set on response
		cookies := w.Result().Cookies()
		require.NotEmpty(t, cookies)

		var sessionCookie *http.Cookie
		for _, c := range cookies {
			if c.Name == RecommendedCookieName {
				sessionCookie = c
				break
			}
		}
		require.NotNil(t, sessionCookie)
		assert.NotEmpty(t, sessionCookie.Value)
		assert.True(t, sessionCookie.HttpOnly)
		assert.Equal(t, int(testConfig().TTL.Seconds()), sessionCookie.MaxAge)

		// Decode JWT cookie payload to ensure zero PII
		parts := strings.Split(sessionCookie.Value, ".")
		require.Len(t, parts, 3)

		claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)

		var rawClaims map[string]any
		err = json.Unmarshal(claimsBytes, &rawClaims)
		require.NoError(t, err)

		// Ensure the only identifier in the JWT is the sid pointing to the session ID
		assert.Contains(t, rawClaims, SessionIDClaimKey)
		assert.Equal(t, sess.ID, rawClaims[SessionIDClaimKey])

		// CRITICAL: Ensure NO user, email, role, or workspace PII exists in JWT
		assert.NotContains(t, rawClaims, "user_id")
		assert.NotContains(t, rawClaims, "usr_test123")
		assert.NotContains(t, rawClaims, "email")
		assert.NotContains(t, rawClaims, "workspace_id")
		assert.NotContains(t, rawClaims, "ws_acme456")
		assert.NotContains(t, rawClaims, "role")
		assert.NotContains(t, rawClaims, "role_primary")
		assert.NotContains(t, rawClaims, "metadata")
		exp, ok := rawClaims["exp"].(float64)
		require.True(t, ok)
		iat, ok := rawClaims["iat"].(float64)
		require.True(t, ok)
		assert.Equal(t, float64(sessionCookie.MaxAge), exp-iat)
	})

	t.Run("successful creation passing role IDs as string slice in RoleIDs", func(t *testing.T) {
		wRoleIDs := httptest.NewRecorder()
		sess, err := svc.CreateSessionAndSetCookie(wRoleIDs, req, CreateSessionInput{
			UserID:      "usr_role_ids",
			WorkspaceID: "ws_role_ids",
			RoleIDs:     []string{"role_custom_1", "role_custom_2"},
		})
		require.NoError(t, err)
		require.NotNil(t, sess)
		assert.Equal(t, []string{"role_custom_1", "role_custom_2"}, sess.RoleIDs)
		assert.True(t, sess.HasRoleID("role_custom_1"))
		assert.True(t, sess.HasRoleID("role_custom_2"))
		assert.False(t, sess.HasRoleID("role_unknown"))
	})
}

func TestCreateSessionClonesRoleIDsAndMetadata(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	roleIDs := []string{"role_original"}
	metadata := map[string]any{
		"preferences": map[string]any{"theme": "dark"},
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)

	created, err := svc.CreateSessionAndSetCookie(w, req, CreateSessionInput{
		UserID:   "usr_clone",
		RoleIDs:  roleIDs,
		Metadata: metadata,
	})
	require.NoError(t, err)

	roleIDs[0] = "role_mutated_input"
	metadata["preferences"].(map[string]any)["theme"] = "light"
	created.RoleIDs[0] = "role_mutated_result"
	created.Metadata["preferences"].(map[string]any)["theme"] = "system"

	stored, err := svc.GetSession(context.Background(), created.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"role_original"}, stored.RoleIDs)
	assert.Equal(t, "dark", stored.Metadata["preferences"].(map[string]any)["theme"])
}

func TestValidateCookie_LifecycleAndRevocation(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	w := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/auth/login", nil)

	sess, err := svc.CreateSessionAndSetCookie(w, initReq, CreateSessionInput{
		UserID:      "usr_jane",
		WorkspaceID: "ws_jane",
		RoleIDs:     []string{"role_admin_alpha"},
	})
	require.NoError(t, err)

	cookie := w.Result().Cookies()[0]

	t.Run("validate cookie succeeds", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		req.AddCookie(cookie)

		extracted, err := svc.ValidateCookie(req)
		require.NoError(t, err)
		assert.Equal(t, sess.ID, extracted.ID)
		assert.Equal(t, "usr_jane", extracted.UserID)
		assert.Equal(t, "ws_jane", extracted.WorkspaceID)
		assert.Equal(t, []string{"role_admin_alpha"}, extracted.RoleIDs)
		assert.True(t, extracted.HasRoleID("role_admin_alpha"))
	})

	t.Run("revoke individual session server-side rejects cookie immediately", func(t *testing.T) {
		err := svc.RevokeSession(context.Background(), sess.ID)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
		req.AddCookie(cookie)

		extracted, err := svc.ValidateCookie(req)
		assert.ErrorIs(t, err, ErrSessionRevoked)
		assert.Nil(t, extracted)
	})
}

func TestRevokeAllUserSessions(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	w1 := httptest.NewRecorder()
	w2 := httptest.NewRecorder()
	w3 := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth", nil)

	// User 1 with 2 sessions
	_, err = svc.CreateSessionAndSetCookie(w1, req, CreateSessionInput{UserID: "usr_alice"})
	require.NoError(t, err)
	_, err = svc.CreateSessionAndSetCookie(w2, req, CreateSessionInput{UserID: "usr_alice"})
	require.NoError(t, err)

	// User 2 with 1 session
	_, err = svc.CreateSessionAndSetCookie(w3, req, CreateSessionInput{UserID: "usr_bob"})
	require.NoError(t, err)

	c1 := w1.Result().Cookies()[0]
	c2 := w2.Result().Cookies()[0]
	c3 := w3.Result().Cookies()[0]

	// Revoke all sessions for Alice
	err = svc.RevokeAllUserSessions(context.Background(), "usr_alice")
	require.NoError(t, err)

	// Alice's cookies are now rejected
	r1 := httptest.NewRequest(http.MethodGet, "/api", nil)
	r1.AddCookie(c1)
	_, err = svc.ValidateCookie(r1)
	assert.ErrorIs(t, err, ErrSessionRevoked)

	r2 := httptest.NewRequest(http.MethodGet, "/api", nil)
	r2.AddCookie(c2)
	_, err = svc.ValidateCookie(r2)
	assert.ErrorIs(t, err, ErrSessionRevoked)

	// Bob's cookie remains valid
	r3 := httptest.NewRequest(http.MethodGet, "/api", nil)
	r3.AddCookie(c3)
	sess3, err := svc.ValidateCookie(r3)
	require.NoError(t, err)
	assert.Equal(t, "usr_bob", sess3.UserID)
}

func TestRevokeAllWorkspaceSessions(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	w1 := httptest.NewRecorder()
	w2 := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth", nil)

	_, err = svc.CreateSessionAndSetCookie(w1, req, CreateSessionInput{UserID: "usr_1", WorkspaceID: "ws_alpha"})
	require.NoError(t, err)
	_, err = svc.CreateSessionAndSetCookie(w2, req, CreateSessionInput{UserID: "usr_2", WorkspaceID: "ws_beta"})
	require.NoError(t, err)

	c1 := w1.Result().Cookies()[0]
	c2 := w2.Result().Cookies()[0]

	err = svc.RevokeAllWorkspaceSessions(context.Background(), "ws_alpha")
	require.NoError(t, err)

	r1 := httptest.NewRequest(http.MethodGet, "/api", nil)
	r1.AddCookie(c1)
	_, err = svc.ValidateCookie(r1)
	assert.ErrorIs(t, err, ErrSessionRevoked)

	r2 := httptest.NewRequest(http.MethodGet, "/api", nil)
	r2.AddCookie(c2)
	sess2, err := svc.ValidateCookie(r2)
	require.NoError(t, err)
	assert.Equal(t, "ws_beta", sess2.WorkspaceID)
}

func TestSwitchWorkspace(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	wInit := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/auth", nil)

	sess, err := svc.CreateSessionAndSetCookie(wInit, initReq, CreateSessionInput{
		UserID:      "usr_dan",
		WorkspaceID: "ws_one",
		RoleIDs:     []string{"role_initial"},
	})
	require.NoError(t, err)

	oldCookie := wInit.Result().Cookies()[0]

	// Initial validation
	r := httptest.NewRequest(http.MethodGet, "/api", nil)
	r.AddCookie(oldCookie)
	extracted, err := svc.ValidateCookie(r)
	require.NoError(t, err)
	assert.Equal(t, "ws_one", extracted.WorkspaceID)
	assert.Equal(t, []string{"role_initial"}, extracted.RoleIDs)
	assert.True(t, extracted.HasRoleID("role_initial"))

	// Switch workspace server-side: revokes old session, creates new rotated session and sets new cookie
	wSwitch := httptest.NewRecorder()
	switchReq := httptest.NewRequest(http.MethodPost, "/api/admin/workspaces/switch", nil)
	switchReq = switchReq.WithContext(withSession(switchReq.Context(), extracted))

	newSess, err := svc.SwitchWorkspace(wSwitch, switchReq, SwitchWorkspaceInput{
		WorkspaceID: "ws_two",
		RoleIDs:     []string{"role_switch_1", "role_switch_2"},
	})
	require.NoError(t, err)
	assert.NotEqual(t, sess.ID, newSess.ID, "session ID should rotate on workspace switch")
	assert.Equal(t, "ws_two", newSess.WorkspaceID)
	assert.Equal(t, []string{"role_switch_1", "role_switch_2"}, newSess.RoleIDs)
	assert.True(t, newSess.HasRoleID("role_switch_1"))
	assert.True(t, newSess.HasRoleID("role_switch_2"))

	// The old session is revoked immediately! Old cookie is rejected.
	rOld := httptest.NewRequest(http.MethodGet, "/api", nil)
	rOld.AddCookie(oldCookie)
	_, err = svc.ValidateCookie(rOld)
	assert.ErrorIs(t, err, ErrSessionRevoked)

	// A new cookie was set on the switch response
	newCookies := wSwitch.Result().Cookies()
	require.NotEmpty(t, newCookies)
	var newCookie *http.Cookie
	for _, c := range newCookies {
		if c.Name == RecommendedCookieName {
			newCookie = c
			break
		}
	}
	require.NotNil(t, newCookie)
	assert.NotEqual(t, oldCookie.Value, newCookie.Value)

	// Validating with the new cookie succeeds with the new workspace and role IDs
	rNew := httptest.NewRequest(http.MethodGet, "/api", nil)
	rNew.AddCookie(newCookie)
	sessAfter, err := svc.ValidateCookie(rNew)
	require.NoError(t, err)
	assert.Equal(t, newSess.ID, sessAfter.ID)
	assert.Equal(t, "ws_two", sessAfter.WorkspaceID)
	assert.Equal(t, []string{"role_switch_1", "role_switch_2"}, sessAfter.RoleIDs)
	assert.True(t, sessAfter.HasRoleID("role_switch_1"))
	assert.True(t, sessAfter.HasRoleID("role_switch_2"))
}

func TestClearCookie(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	w := httptest.NewRecorder()
	err = svc.ClearCookie(w)
	require.NoError(t, err)

	cookies := w.Result().Cookies()
	require.NotEmpty(t, cookies)
	assert.Equal(t, RecommendedCookieName, cookies[0].Name)
	assert.Equal(t, -1, cookies[0].MaxAge)
}

func TestTouchAndListSessions(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth", nil)

	s1, err := svc.CreateSessionAndSetCookie(w, req, CreateSessionInput{UserID: "usr_touch"})
	require.NoError(t, err)

	err = svc.TouchSession(context.Background(), s1.ID)
	require.NoError(t, err)

	sessions, err := svc.ListUserSessions(context.Background(), "usr_touch")
	require.NoError(t, err)
	assert.Len(t, sessions, 1)

	// Empty result for unknown user
	empty, err := svc.ListUserSessions(context.Background(), "usr_unknown")
	require.NoError(t, err)
	assert.Empty(t, empty)
}

func TestMiddleware_RequireSession(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	wValid := httptest.NewRecorder()
	wNoWs := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/auth", nil)

	_, err = svc.CreateSessionAndSetCookie(wValid, initReq, CreateSessionInput{
		UserID:      "usr_valid",
		WorkspaceID: "ws_alpha",
		RoleIDs:     []string{"role_sample"},
	})
	require.NoError(t, err)

	_, err = svc.CreateSessionAndSetCookie(wNoWs, initReq, CreateSessionInput{
		UserID: "usr_noworkspace",
	})
	require.NoError(t, err)

	cValid := wValid.Result().Cookies()[0]
	cNoWs := wNoWs.Result().Cookies()[0]

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := SessionFromContext(r.Context())
		if !ok || s == nil {
			http.Error(w, "no session in context", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, writeErr := w.Write([]byte(s.UserID))
		require.NoError(t, writeErr)
	})

	t.Run("missing cookie returns 401", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/test", nil)

		mw := requireSessionMiddleware(t, svc)(handler)
		mw.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid or malformed session token")
	})

	t.Run("valid Cookie passes and injects context", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.AddCookie(cValid)

		mw := requireSessionMiddleware(t, svc)(handler)
		mw.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "usr_valid", rec.Body.String())
	})

	t.Run("revoked token returns 401", func(t *testing.T) {
		wRevoke := httptest.NewRecorder()
		toRevoke, err := svc.CreateSessionAndSetCookie(wRevoke, initReq, CreateSessionInput{UserID: "usr_to_revoke"})
		require.NoError(t, err)
		require.NoError(t, svc.RevokeSession(context.Background(), toRevoke.ID))

		cRevoke := wRevoke.Result().Cookies()[0]

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.AddCookie(cRevoke)

		mw := requireSessionMiddleware(t, svc)(handler)
		mw.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Contains(t, rec.Body.String(), "revoked")
	})

	t.Run("RequireWorkspace fails when session lacks workspace", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.AddCookie(cNoWs)

		mw := requireSessionMiddleware(t, svc, MiddlewareConfig{RequireWorkspace: true})(handler)
		mw.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "active workspace")
	})

	t.Run("RequireWorkspace succeeds when session has workspace", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.AddCookie(cValid)

		mw := requireSessionMiddleware(t, svc, MiddlewareConfig{RequireWorkspace: true})(handler)
		mw.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "usr_valid", rec.Body.String())
	})

	t.Run("custom error handler receives authentication failure", func(t *testing.T) {
		var handledStatus int
		var handledErr error
		mw := requireSessionMiddleware(t, svc, MiddlewareConfig{
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, status int, err error) {
				handledStatus = status
				handledErr = err
				w.WriteHeader(status)
			},
		})(handler)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		mw.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, handledStatus)
		assert.ErrorIs(t, handledErr, ErrInvalidToken)
		assert.ErrorIs(t, handledErr, http.ErrNoCookie)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("custom error handler receives workspace failure", func(t *testing.T) {
		var handledStatus int
		var handledErr error
		mw := requireSessionMiddleware(t, svc, MiddlewareConfig{
			RequireWorkspace: true,
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, status int, err error) {
				handledStatus = status
				handledErr = err
				w.WriteHeader(status)
			},
		})(handler)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.AddCookie(cNoWs)
		mw.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusForbidden, handledStatus)
		assert.EqualError(t, handledErr, "session does not have an active workspace")
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("excluded exact path bypasses session validation", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/callback", nil)
		req.AddCookie(&http.Cookie{Name: RecommendedCookieName, Value: "oauth_tx.in_flight_token.mac"})

		excludedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, ok := SessionFromContext(r.Context())
			assert.False(t, ok)
			w.WriteHeader(http.StatusNoContent)
		})
		mw := requireSessionMiddleware(t, svc, MiddlewareConfig{
			ExcludedPaths: []string{"/auth/callback"},
		})(excludedHandler)
		mw.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNoContent, rec.Code)
		assert.Empty(t, rec.Result().Cookies(), "excluded paths must not process or evict the cookie")
	})

	t.Run("excluded path subtree bypasses session validation", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/public/login/github", nil)

		mw := requireSessionMiddleware(t, svc, MiddlewareConfig{
			ExcludedPaths: []string{"/public/*"},
		})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		mw.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNoContent, rec.Code)
	})

	t.Run("excluded path prefix does not match neighboring segment", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/publicity", nil)

		mw := requireSessionMiddleware(t, svc, MiddlewareConfig{
			ExcludedPaths: []string{"/public/*"},
		})(handler)
		mw.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})
}

func TestContextHelpers(t *testing.T) {
	ctx := context.Background()

	// When empty
	assert.Empty(t, UserIDFromContext(ctx))
	assert.Empty(t, WorkspaceIDFromContext(ctx))
	assert.Empty(t, RoleIDsFromContext(ctx))
	assert.False(t, HasRoleIDInContext(ctx, "role_test"))
	_, ok := SessionFromContext(ctx)
	assert.False(t, ok)

	// When set
	s := &Session{
		ID:          "ses_123",
		UserID:      "usr_abc",
		WorkspaceID: "ws_xyz",
		RoleIDs:     []string{"role_custom_1", "role_custom_2"},
		Metadata: map[string]any{
			"preferences": map[string]any{"theme": "dark"},
		},
	}

	ctxWith := withSession(ctx, s)
	s.RoleIDs[0] = "role_mutated_original"
	s.Metadata["preferences"].(map[string]any)["theme"] = "light"

	extracted, ok := SessionFromContext(ctxWith)
	assert.True(t, ok)
	assert.Equal(t, "ses_123", extracted.ID)
	assert.Equal(t, "usr_abc", UserIDFromContext(ctxWith))
	assert.Equal(t, "ws_xyz", WorkspaceIDFromContext(ctxWith))
	assert.Equal(t, []string{"role_custom_1", "role_custom_2"}, RoleIDsFromContext(ctxWith))
	assert.True(t, HasRoleIDInContext(ctxWith, "role_custom_1"))
	assert.True(t, HasRoleIDInContext(ctxWith, "role_custom_2"))
	assert.False(t, HasRoleIDInContext(ctxWith, "role_other"))

	extracted.RoleIDs[0] = "role_mutated_copy"
	extracted.Metadata["preferences"].(map[string]any)["theme"] = "system"
	roleIDs := RoleIDsFromContext(ctxWith)
	roleIDs[0] = "role_mutated_helper"

	extractedAgain, ok := SessionFromContext(ctxWith)
	require.True(t, ok)
	assert.Equal(t, []string{"role_custom_1", "role_custom_2"}, extractedAgain.RoleIDs)
	assert.Equal(t, "dark", extractedAgain.Metadata["preferences"].(map[string]any)["theme"])
	assert.Equal(t, []string{"role_custom_1", "role_custom_2"}, RoleIDsFromContext(ctxWith))
}

func TestValidateMetadataRejectsUnsafeBSONKeys(t *testing.T) {
	tests := []struct {
		name     string
		metadata map[string]any
	}{
		{
			name:     "top-level dollar key",
			metadata: map[string]any{"$set": "value"},
		},
		{
			name:     "top-level dotted key",
			metadata: map[string]any{"profile.name": "value"},
		},
		{
			name: "nested dollar key",
			metadata: map[string]any{
				"profile": map[string]any{"$set": "value"},
			},
		},
		{
			name: "dotted key in array document",
			metadata: map[string]any{
				"items": []any{map[string]any{"item.id": "value"}},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateMetadata(test.metadata)
			assert.Error(t, err)
			assert.ErrorContains(t, err, "must not start with '$' or contain '.'")
		})
	}

	assert.NoError(t, validateMetadata(map[string]any{
		"profile": map[string]any{
			"name":  "test",
			"items": []any{"one", map[string]any{"enabled": true}},
		},
	}))
}

func TestMongoStoreCreateRejectsUnsafeMetadataBeforeInsert(t *testing.T) {
	store := &MongoStore{}
	err := store.CreateSession(context.Background(), &Session{
		Metadata: map[string]any{"nested": map[string]any{"$where": "value"}},
	})
	assert.ErrorContains(t, err, "metadata key")
}

func TestMiddleware_RejectsUnsafeExcludedPaths(t *testing.T) {
	svc, err := NewService(newMemoryStore(), testCookieManager(t), testConfig())
	require.NoError(t, err)

	paths := []string{
		"",
		"auth/login",
		"/auth//login",
		"/auth/*/callback",
		"/*",
		"/auth/login?next=/dashboard",
	}
	for _, excludedPath := range paths {
		t.Run(excludedPath, func(t *testing.T) {
			middleware, err := svc.RequireSession(MiddlewareConfig{
				ExcludedPaths: []string{excludedPath},
			})
			assert.Error(t, err)
			assert.Nil(t, middleware)
		})
	}
}

func TestClearCookie_RFCAttributes(t *testing.T) {
	store := newMemoryStore()
	manager := testCookieManager(t,
		jwtcookie.WithCookieName("custom_auth_cookie"),
		jwtcookie.WithDomain("example.com"),
		jwtcookie.WithPath("/app"),
		jwtcookie.WithSecure(true),
		jwtcookie.WithSameSite(http.SameSiteStrictMode),
	)
	svc, err := NewService(store, manager, testConfig())
	require.NoError(t, err)

	w := httptest.NewRecorder()
	err = svc.ClearCookie(w)
	require.NoError(t, err)

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	cookie := cookies[0]
	assert.Equal(t, "custom_auth_cookie", cookie.Name)
	assert.Equal(t, "", cookie.Value)
	assert.Equal(t, "example.com", cookie.Domain)
	assert.Equal(t, "/app", cookie.Path)
	assert.True(t, cookie.Secure)
	assert.True(t, cookie.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, cookie.SameSite)
	assert.Equal(t, -1, cookie.MaxAge)
}

func TestSwitchWorkspace_Security_IDOR_And_Metadata(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	wVictim := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/auth", nil)
	victimSess, err := svc.CreateSessionAndSetCookie(wVictim, initReq, CreateSessionInput{
		UserID:      "usr_victim",
		WorkspaceID: "ws_victim_1",
		Metadata:    map[string]any{"secret_org_token": "classified_123"},
	})
	require.NoError(t, err)

	wAttacker := httptest.NewRecorder()
	_, err = svc.CreateSessionAndSetCookie(wAttacker, initReq, CreateSessionInput{
		UserID:      "usr_attacker",
		WorkspaceID: "ws_attacker_1",
	})
	require.NoError(t, err)
	attackerCookie := wAttacker.Result().Cookies()[0]

	// 1. A switch without middleware context targets only the request cookie's session.
	wSwitch := httptest.NewRecorder()
	switchReq := httptest.NewRequest(http.MethodPost, "/switch", nil)
	switchReq.AddCookie(attackerCookie)

	attackerSwitched, err := svc.SwitchWorkspace(wSwitch, switchReq, SwitchWorkspaceInput{
		WorkspaceID: "ws_target",
		RoleIDs:     []string{"role_admin"},
	})
	require.NoError(t, err)
	assert.Equal(t, "usr_attacker", attackerSwitched.UserID)
	assert.NotEqual(t, victimSess.ID, attackerSwitched.ID)

	victimReq := httptest.NewRequest(http.MethodGet, "/api", nil)
	victimReq.AddCookie(wVictim.Result().Cookies()[0])
	_, err = svc.ValidateCookie(victimReq)
	require.NoError(t, err)

	// 2. Legitimate switch with isolated fresh metadata
	wLegit := httptest.NewRecorder()
	legitReq := httptest.NewRequest(http.MethodPost, "/switch", nil)
	victimCookie := wVictim.Result().Cookies()[0]
	legitReq.AddCookie(victimCookie)

	targetMeta := map[string]any{"workspace_role": "billing_admin"}
	switchedSess, err := svc.SwitchWorkspace(wLegit, legitReq, SwitchWorkspaceInput{
		WorkspaceID: "ws_victim_2",
		RoleIDs:     []string{"role_billing"},
		Metadata:    targetMeta,
	})
	require.NoError(t, err)
	assert.Equal(t, "usr_victim", switchedSess.UserID)
	assert.Equal(t, "ws_victim_2", switchedSess.WorkspaceID)
	// Metadata is isolated and not leaking previous tenant data
	assert.Nil(t, switchedSess.Metadata["secret_org_token"])
	assert.Equal(t, "billing_admin", switchedSess.Metadata["workspace_role"])
}

func TestValidateCookie_IdleTimeout(t *testing.T) {
	store := newMemoryStore()
	cfg := testConfig()
	cfg.IdleTimeout = 15 * time.Minute
	svc, err := NewService(store, testCookieManager(t), cfg)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth", nil)
	sess, err := svc.CreateSessionAndSetCookie(w, req, CreateSessionInput{
		UserID: "usr_idle_test",
	})
	require.NoError(t, err)
	cookie := w.Result().Cookies()[0]

	// 1. Active session within idle window succeeds
	r1 := httptest.NewRequest(http.MethodGet, "/api", nil)
	r1.AddCookie(cookie)
	validSess, err := svc.ValidateCookie(r1)
	require.NoError(t, err)
	assert.Equal(t, sess.ID, validSess.ID)

	// 2. Simulate idle inactivity beyond threshold
	store.mu.Lock()
	store.sessions[sess.ID].LastActivityAt = time.Now().UTC().Add(-20 * time.Minute)
	store.mu.Unlock()

	r2 := httptest.NewRequest(http.MethodGet, "/api", nil)
	r2.AddCookie(cookie)
	_, err = svc.ValidateCookie(r2)
	assert.ErrorIs(t, err, ErrSessionIdleTimeout)
}

func TestValidateCookie_ExpiredTokenPreservesCause(t *testing.T) {
	svc, err := NewService(newMemoryStore(), testCookieManager(t), testConfig())
	require.NoError(t, err)

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		SessionIDClaimKey: "ses_expired",
		"iss":             "test-issuer",
		"aud":             "test-audience",
		"exp":             time.Now().UTC().Add(-time.Minute).Unix(),
		"iat":             time.Now().UTC().Add(-2 * time.Minute).Unix(),
	})
	tokenString, err := token.SignedString([]byte(testSecret))
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/api", nil)
	req.AddCookie(&http.Cookie{Name: RecommendedCookieName, Value: tokenString})

	_, err = svc.ValidateCookie(req)
	assert.ErrorIs(t, err, ErrInvalidToken)
	assert.ErrorIs(t, err, jwt.ErrTokenExpired)
	assert.NotErrorIs(t, err, ErrTokenExpired)
}

func TestKeyRotation_PreviousSecrets(t *testing.T) {
	oldSecret := "old_master_secret_key_at_least_32b_length"
	newSecret := "new_master_secret_key_at_least_32b_length"

	store := newMemoryStore()
	oldManager := testCookieManager(t,
		jwtcookie.WithSigningKeyHMAC([]byte(oldSecret), []byte(testKidSalt)),
		jwtcookie.WithValidationKeysHMAC([][]byte{[]byte(oldSecret)}),
	)
	oldSvc, err := NewService(store, oldManager, testConfig())
	require.NoError(t, err)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth", nil)
	_, err = oldSvc.CreateSessionAndSetCookie(w, req, CreateSessionInput{
		UserID: "usr_rotation_user",
	})
	require.NoError(t, err)
	oldCookie := w.Result().Cookies()[0]

	newManager := testCookieManager(t,
		jwtcookie.WithSigningKeyHMAC([]byte(newSecret), []byte(testKidSalt)),
		jwtcookie.WithValidationKeysHMAC([][]byte{[]byte(newSecret), []byte(oldSecret)}),
	)
	newSvc, err := NewService(store, newManager, testConfig())
	require.NoError(t, err)

	// Cookie issued by old service validates smoothly under new service
	r := httptest.NewRequest(http.MethodGet, "/api", nil)
	r.AddCookie(oldCookie)
	sess, err := newSvc.ValidateCookie(r)
	require.NoError(t, err)
	assert.Equal(t, "usr_rotation_user", sess.UserID)
}

func TestRevokeSession_CAS_ReplayPrevention(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth", nil)
	sess, err := svc.CreateSessionAndSetCookie(w, req, CreateSessionInput{
		UserID: "usr_cas_test",
	})
	require.NoError(t, err)

	// First revocation succeeds
	err = svc.RevokeSession(context.Background(), sess.ID)
	require.NoError(t, err)

	// Second revocation fails because session is already inactive (CAS guard)
	err = svc.RevokeSession(context.Background(), sess.ID)
	assert.Error(t, err)
}

func TestMiddleware_SlidingIdleTimeout(t *testing.T) {
	store := newMemoryStore()
	cfg := testConfig()
	cfg.IdleTimeout = 10 * time.Minute
	svc, err := NewService(store, testCookieManager(t), cfg)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/auth", nil)
	sess, err := svc.CreateSessionAndSetCookie(w, initReq, CreateSessionInput{UserID: "usr_slide"})
	require.NoError(t, err)
	cookie := w.Result().Cookies()[0]

	// Simulate activity 4 minutes ago (> threshold of 2 minutes, but < idleTimeout of 10 minutes)
	oldActivity := time.Now().UTC().Add(-4 * time.Minute)
	store.mu.Lock()
	store.sessions[sess.ID].LastActivityAt = oldActivity
	store.mu.Unlock()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	req.AddCookie(cookie)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	mw := requireSessionMiddleware(t, svc)(handler)
	mw.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	// Verify LastActivityAt slid forward
	store.mu.RLock()
	updatedActivity := store.sessions[sess.ID].LastActivityAt
	store.mu.RUnlock()
	assert.True(t, updatedActivity.After(oldActivity), "LastActivityAt should have slid forward")
}

func TestRevokeUserSession_Scoped(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	w1 := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/auth", nil)
	s1, err := svc.CreateSessionAndSetCookie(w1, initReq, CreateSessionInput{UserID: "usr_alice"})
	require.NoError(t, err)

	w2 := httptest.NewRecorder()
	s2, err := svc.CreateSessionAndSetCookie(w2, initReq, CreateSessionInput{UserID: "usr_bob"})
	require.NoError(t, err)

	// Alice tries to revoke Bob's session (IDOR)
	err = svc.RevokeUserSession(context.Background(), "usr_alice", s2.ID)
	assert.ErrorIs(t, err, ErrSessionNotFound)

	// Bob's session remains active
	rBob := httptest.NewRequest(http.MethodGet, "/api", nil)
	rBob.AddCookie(w2.Result().Cookies()[0])
	_, err = svc.ValidateCookie(rBob)
	require.NoError(t, err)

	// Alice revokes her own session
	err = svc.RevokeUserSession(context.Background(), "usr_alice", s1.ID)
	require.NoError(t, err)

	rAlice := httptest.NewRequest(http.MethodGet, "/api", nil)
	rAlice.AddCookie(w1.Result().Cookies()[0])
	_, err = svc.ValidateCookie(rAlice)
	assert.ErrorIs(t, err, ErrSessionRevoked)
}

func TestListUserSessions_FiltersExpiredAndIdle(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	now := time.Now().UTC()

	// Active session
	sActive := &Session{
		ID:             "ses_active_future",
		UserID:         "usr_filter_test",
		Status:         StatusActive,
		ExpiresAt:      now.Add(2 * time.Hour),
		LastActivityAt: now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	require.NoError(t, store.CreateSession(context.Background(), sActive))

	// Idle-expired session that is still unexpired in absolute time
	sIdle := &Session{
		ID:             "ses_idle_expired",
		UserID:         "usr_filter_test",
		Status:         StatusActive,
		ExpiresAt:      now.Add(2 * time.Hour),
		LastActivityAt: now.Add(-2 * time.Hour),
		CreatedAt:      now.Add(-3 * time.Hour),
		UpdatedAt:      now.Add(-2 * time.Hour),
	}
	require.NoError(t, store.CreateSession(context.Background(), sIdle))

	// Expired session that hasn't been cleaned up by TTL
	sExpired := &Session{
		ID:             "ses_expired_past",
		UserID:         "usr_filter_test",
		Status:         StatusActive,
		ExpiresAt:      now.Add(-2 * time.Hour),
		LastActivityAt: now.Add(-2 * time.Hour),
		CreatedAt:      now.Add(-3 * time.Hour),
		UpdatedAt:      now.Add(-2 * time.Hour),
	}
	require.NoError(t, store.CreateSession(context.Background(), sExpired))

	list, err := svc.ListUserSessions(context.Background(), "usr_filter_test")
	require.NoError(t, err)
	assert.Len(t, list, 1)
	assert.Equal(t, "ses_active_future", list[0].ID)
}

func TestNewService_RejectsInvalidTTLGranularity(t *testing.T) {
	store := newMemoryStore()

	cfgSubSec := testConfig()
	cfgSubSec.TTL = 500 * time.Millisecond
	cfgSubSec.IdleTimeout = 200 * time.Millisecond
	svc, err := NewService(store, testCookieManager(t), cfgSubSec)
	assert.ErrorContains(t, err, "at least 1s")
	assert.Nil(t, svc)

	cfgFrac := testConfig()
	cfgFrac.TTL = 1500 * time.Millisecond
	cfgFrac.IdleTimeout = time.Second
	svc, err = NewService(store, testCookieManager(t), cfgFrac)
	assert.ErrorContains(t, err, "whole number of seconds")
	assert.Nil(t, svc)
}

func TestMiddleware_OptionsAlwaysRequiresSession(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodOptions, "/api/protected", nil) // OPTIONS without cookie

	handlerRan := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerRan = true
		w.WriteHeader(http.StatusNoContent)
	})

	mw := requireSessionMiddleware(t, svc)(handler)
	mw.ServeHTTP(rec, req)

	assert.False(t, handlerRan, "OPTIONS requests without a valid session must be rejected")
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestMiddleware_EvictDeadCookieOnTerminalFailure(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	wInit := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/auth", nil)
	sess, err := svc.CreateSessionAndSetCookie(wInit, initReq, CreateSessionInput{UserID: "usr_evict"})
	require.NoError(t, err)
	cookie := wInit.Result().Cookies()[0]

	// Revoke session server-side
	require.NoError(t, svc.RevokeSession(context.Background(), sess.ID))

	// Send request with dead cookie
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/resource", nil)
	req.AddCookie(cookie)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	mw := requireSessionMiddleware(t, svc)(handler)
	mw.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// Verify that a Set-Cookie header evicting the dead cookie was included in the 401 response
	respCookies := rec.Result().Cookies()
	require.NotEmpty(t, respCookies)
	var evictedCookie *http.Cookie
	for _, c := range respCookies {
		if c.Name == RecommendedCookieName {
			evictedCookie = c
			break
		}
	}
	require.NotNil(t, evictedCookie)
	assert.Equal(t, -1, evictedCookie.MaxAge)
	assert.Empty(t, evictedCookie.Value)
}

func TestNewService_RejectsOversizedTTL(t *testing.T) {
	store := newMemoryStore()
	cfg := testConfig()
	cfg.TTL = MaxAllowedTTL + time.Second
	svc, err := NewService(store, testCookieManager(t), cfg)
	assert.ErrorContains(t, err, "must not exceed")
	assert.Nil(t, svc)
}

func TestMiddleware_ExcludedPathsRejectsTraversal(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mw := requireSessionMiddleware(t, svc, MiddlewareConfig{
		ExcludedPaths: []string{"/public/*", "/auth/callback"},
	})(handler)

	traversalPaths := []struct {
		name    string
		path    string
		rawPath string
	}{
		{"dotdot traversal", "/public/../api/admin", ""},
		{"dot segment", "/public/./secret", ""},
		{"double slash", "/public//secret", ""},
		{"encoded dotdot", "/public/../api/admin", "/public/%2e%2e/api/admin"},
		{"encoded slash", "/public/admin", "/public/%2fadmin"},
		{"backslash", "/public\\..\\api\\admin", ""},
	}

	for _, tc := range traversalPaths {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/placeholder", nil)
			req.URL = &url.URL{Path: tc.path, RawPath: tc.rawPath}

			mw.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
		})
	}
}

func TestSwitchWorkspace_PreservesLifetimeAndEnforcesIdleAndLastActivity(t *testing.T) {
	store := newMemoryStore()
	cfg := testConfig()
	cfg.TTL = 10 * time.Minute
	cfg.IdleTimeout = 3 * time.Minute
	svc, err := NewService(store, testCookieManager(t), cfg)
	require.NoError(t, err)

	wInit := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/auth", nil)
	origSess, err := svc.CreateSessionAndSetCookie(wInit, initReq, CreateSessionInput{
		UserID:      "usr_switch",
		WorkspaceID: "ws_1",
	})
	require.NoError(t, err)

	// Simulate 8 minutes elapsed out of 10m TTL, with recent activity 1 minute ago
	now := time.Now().UTC()
	origExpiry := now.Add(2 * time.Minute)
	store.mu.Lock()
	store.sessions[origSess.ID].ExpiresAt = origExpiry
	store.sessions[origSess.ID].LastActivityAt = now.Add(-time.Minute)
	store.mu.Unlock()

	origCookie := wInit.Result().Cookies()[0]
	wSwitch := httptest.NewRecorder()
	switchReq := httptest.NewRequest(http.MethodPost, "/switch", nil)
	switchReq.AddCookie(origCookie)

	rotated, err := svc.SwitchWorkspace(wSwitch, switchReq, SwitchWorkspaceInput{
		WorkspaceID: "ws_2",
		RoleIDs:     []string{"role_admin"},
	})
	require.NoError(t, err)
	assert.True(t, rotated.ExpiresAt.Equal(origExpiry), "rotated session must preserve original absolute ExpiresAt")

	rotatedCookie := wSwitch.Result().Cookies()[0]
	assert.LessOrEqual(t, rotatedCookie.MaxAge, 121)
	assert.GreaterOrEqual(t, rotatedCookie.MaxAge, 119)

	parts := strings.Split(rotatedCookie.Value, ".")
	require.Len(t, parts, 3)
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var rawClaims map[string]any
	require.NoError(t, json.Unmarshal(claimsBytes, &rawClaims))
	expFloat, ok := rawClaims["exp"].(float64)
	require.True(t, ok)
	iatFloat, ok := rawClaims["iat"].(float64)
	require.True(t, ok)
	assert.Equal(t, float64(rotatedCookie.MaxAge), expFloat-iatFloat)

	t.Run("rejects context session that exceeded idle timeout", func(t *testing.T) {
		idleSess := &Session{
			ID:             "ses_ctx_idle",
			UserID:         "usr_switch",
			WorkspaceID:    "ws_1",
			Status:         StatusActive,
			ExpiresAt:      time.Now().UTC().Add(5 * time.Minute),
			LastActivityAt: time.Now().UTC().Add(-5 * time.Minute),
		}
		require.NoError(t, store.CreateSession(context.Background(), idleSess))

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/switch", nil)
		req = req.WithContext(withSession(req.Context(), idleSess))

		_, err := svc.SwitchWorkspace(rec, req, SwitchWorkspaceInput{
			WorkspaceID: "ws_2",
		})
		assert.ErrorIs(t, err, ErrSessionIdleTimeout)
	})

	t.Run("rejects context session with empty LastActivityAt", func(t *testing.T) {
		zeroSess := &Session{
			ID:          "ses_ctx_zero",
			UserID:      "usr_switch",
			WorkspaceID: "ws_1",
			Status:      StatusActive,
			ExpiresAt:   time.Now().UTC().Add(5 * time.Minute),
		}
		require.NoError(t, store.CreateSession(context.Background(), zeroSess))

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/switch", nil)
		req = req.WithContext(withSession(req.Context(), zeroSess))

		_, err := svc.SwitchWorkspace(rec, req, SwitchWorkspaceInput{
			WorkspaceID: "ws_2",
		})
		assert.ErrorIs(t, err, ErrSessionInactive)
	})
}

func TestValidateCookie_RejectsEmptyLastActivityAt(t *testing.T) {
	store := newMemoryStore()
	svc, err := NewService(store, testCookieManager(t), testConfig())
	require.NoError(t, err)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth", nil)
	sess, err := svc.CreateSessionAndSetCookie(w, req, CreateSessionInput{UserID: "usr_zero_last"})
	require.NoError(t, err)
	cookie := w.Result().Cookies()[0]

	store.mu.Lock()
	store.sessions[sess.ID].LastActivityAt = time.Time{}
	store.mu.Unlock()

	r := httptest.NewRequest(http.MethodGet, "/api", nil)
	r.AddCookie(cookie)
	_, err = svc.ValidateCookie(r)
	assert.ErrorIs(t, err, ErrSessionInactive)

	err = svc.touchSessionIfNeeded(context.Background(), &Session{
		ID:     sess.ID,
		Status: StatusActive,
	})
	assert.ErrorIs(t, err, ErrSessionInactive)
}

func TestTouchSessionIfNeededDoesNotMutateSessionSnapshot(t *testing.T) {
	store := newMemoryStore()
	cfg := testConfig()
	cfg.IdleTimeout = 10 * time.Minute
	svc, err := NewService(store, testCookieManager(t), cfg)
	require.NoError(t, err)

	now := time.Now().UTC()
	lastActivity := now.Add(-4 * time.Minute)
	session := &Session{
		ID:             "ses_touch_snapshot",
		UserID:         "usr_touch_snapshot",
		Status:         StatusActive,
		ExpiresAt:      now.Add(time.Hour),
		LastActivityAt: lastActivity,
	}
	require.NoError(t, store.CreateSession(context.Background(), session))

	err = svc.touchSessionIfNeeded(context.Background(), session)
	require.NoError(t, err)
	assert.True(t, session.LastActivityAt.Equal(lastActivity))
	assert.True(t, store.sessions[session.ID].LastActivityAt.After(lastActivity))
}

func TestUpdateSession_CASPreventsResurrection(t *testing.T) {
	store := newMemoryStore()
	now := time.Now().UTC()
	sess := &Session{
		ID:             "ses_cas_update",
		UserID:         "usr_cas",
		WorkspaceID:    "ws_1",
		Status:         StatusActive,
		ExpiresAt:      now.Add(time.Hour),
		LastActivityAt: now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	require.NoError(t, store.CreateSession(context.Background(), sess))

	// Simulate concurrent revocation after sess was read
	require.NoError(t, store.RevokeSession(context.Background(), sess.ID, now))

	sess.WorkspaceID = "ws_2"
	err := store.UpdateSession(context.Background(), sess)
	assert.ErrorIs(t, err, ErrSessionInactive)

	persisted, err := store.GetSessionByID(context.Background(), sess.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusRevoked, persisted.Status)
}

func TestAsymmetricSessions(t *testing.T) {
	store := newMemoryStore()

	t.Run("ECDSA ES256 signing, validation, and rotated public key verification", func(t *testing.T) {
		priv1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		priv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		oldManager := testCookieManager(t,
			jwtcookie.WithSigningMethodES256(),
			jwtcookie.WithSigningKeyECDSA(priv1),
			jwtcookie.WithValidationKeysECDSA([]*ecdsa.PublicKey{&priv1.PublicKey}),
		)
		oldSvc, err := NewService(store, oldManager, Config{
			TTL:         time.Hour,
			IdleTimeout: 15 * time.Minute,
		})
		require.NoError(t, err)

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/auth", nil)
		sess, err := oldSvc.CreateSessionAndSetCookie(w, req, CreateSessionInput{
			UserID:      "usr_ecdsa",
			WorkspaceID: "ws_ecdsa",
		})
		require.NoError(t, err)
		cookie := w.Result().Cookies()[0]

		rotatedManager := testCookieManager(t,
			jwtcookie.WithSigningMethodES256(),
			jwtcookie.WithSigningKeyECDSA(priv2),
			jwtcookie.WithValidationKeysECDSA([]*ecdsa.PublicKey{&priv2.PublicKey, &priv1.PublicKey}),
		)
		rotatedSvc, err := NewService(store, rotatedManager, Config{
			TTL:         time.Hour,
			IdleTimeout: 15 * time.Minute,
		})
		require.NoError(t, err)

		rVerify := httptest.NewRequest(http.MethodGet, "/api", nil)
		rVerify.AddCookie(cookie)
		verified, err := rotatedSvc.ValidateCookie(rVerify)
		require.NoError(t, err)
		assert.Equal(t, sess.ID, verified.ID)

		// Reject tampered alg=none token on ES256 service
		noneTok := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
			SessionIDClaimKey: sess.ID,
			"iss":             "test-issuer",
			"aud":             "test-audience",
			"exp":             time.Now().Add(time.Hour).Unix(),
		})
		noneStr, err := noneTok.SignedString(jwt.UnsafeAllowNoneSignatureType)
		require.NoError(t, err)
		rBad := httptest.NewRequest(http.MethodGet, "/api", nil)
		rBad.AddCookie(&http.Cookie{Name: RecommendedCookieName, Value: noneStr})
		_, err = rotatedSvc.ValidateCookie(rBad)
		assert.ErrorIs(t, err, ErrInvalidToken)

	})

	t.Run("RSA RS256 signing and rotated public key validation", func(t *testing.T) {
		rsaPriv1, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		rsaPriv2, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		oldManager := testCookieManager(t,
			jwtcookie.WithSigningMethodRS256(),
			jwtcookie.WithSigningKeyRSA(rsaPriv1),
			jwtcookie.WithValidationKeysRSA([]*rsa.PublicKey{&rsaPriv1.PublicKey}),
		)
		oldSvc, err := NewService(store, oldManager, Config{
			TTL:         time.Hour,
			IdleTimeout: 15 * time.Minute,
		})
		require.NoError(t, err)

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/auth", nil)
		sess, err := oldSvc.CreateSessionAndSetCookie(w, req, CreateSessionInput{UserID: "usr_rsa"})
		require.NoError(t, err)

		rotatedManager := testCookieManager(t,
			jwtcookie.WithSigningMethodRS256(),
			jwtcookie.WithSigningKeyRSA(rsaPriv2),
			jwtcookie.WithValidationKeysRSA([]*rsa.PublicKey{&rsaPriv2.PublicKey, &rsaPriv1.PublicKey}),
		)
		rotatedSvc, err := NewService(store, rotatedManager, Config{
			TTL:         time.Hour,
			IdleTimeout: 15 * time.Minute,
		})
		require.NoError(t, err)

		rVerify := httptest.NewRequest(http.MethodGet, "/api", nil)
		rVerify.AddCookie(w.Result().Cookies()[0])
		verified, err := rotatedSvc.ValidateCookie(rVerify)
		require.NoError(t, err)
		assert.Equal(t, sess.ID, verified.ID)

	})
}

func TestMiddleware_AuthzBeforeTouchAndFailClosedOnRevocation(t *testing.T) {
	store := newMemoryStore()
	cfg := testConfig()
	cfg.IdleTimeout = 10 * time.Minute
	svc, err := NewService(store, testCookieManager(t), cfg)
	require.NoError(t, err)

	t.Run("403 RequireWorkspace does not extend LastActivityAt", func(t *testing.T) {
		wInit := httptest.NewRecorder()
		initReq := httptest.NewRequest(http.MethodPost, "/auth", nil)
		sess, err := svc.CreateSessionAndSetCookie(wInit, initReq, CreateSessionInput{UserID: "usr_nows"})
		require.NoError(t, err)

		oldActivity := time.Now().UTC().Add(-4 * time.Minute)
		store.mu.Lock()
		store.sessions[sess.ID].LastActivityAt = oldActivity
		store.mu.Unlock()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/admin", nil)
		req.AddCookie(wInit.Result().Cookies()[0])

		mw := requireSessionMiddleware(t, svc, MiddlewareConfig{RequireWorkspace: true})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		mw.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)
		store.mu.RLock()
		assert.True(t, store.sessions[sess.ID].LastActivityAt.Equal(oldActivity))
		store.mu.RUnlock()
	})

	t.Run("concurrent revocation during touch fails closed and evicts cookie", func(t *testing.T) {
		revStore := &revokingOnTouchStore{memoryStore: newMemoryStore()}
		revSvc, err := NewService(revStore, testCookieManager(t), cfg)
		require.NoError(t, err)

		wInit := httptest.NewRecorder()
		initReq := httptest.NewRequest(http.MethodPost, "/auth", nil)
		sess, err := revSvc.CreateSessionAndSetCookie(wInit, initReq, CreateSessionInput{
			UserID:      "usr_race",
			WorkspaceID: "ws_race",
		})
		require.NoError(t, err)

		revStore.mu.Lock()
		revStore.sessions[sess.ID].LastActivityAt = time.Now().UTC().Add(-4 * time.Minute)
		revStore.mu.Unlock()

		handlerRan := false
		mw := requireSessionMiddleware(t, revSvc, MiddlewareConfig{RequireWorkspace: true})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			handlerRan = true
			w.WriteHeader(http.StatusOK)
		}))

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api", nil)
		req.AddCookie(wInit.Result().Cookies()[0])
		mw.ServeHTTP(rec, req)

		assert.False(t, handlerRan)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		respCookies := rec.Result().Cookies()
		require.NotEmpty(t, respCookies)
		assert.Equal(t, -1, respCookies[0].MaxAge)
	})

	t.Run("TouchSession rejects expired session", func(t *testing.T) {
		now := time.Now().UTC()
		expired := &Session{
			ID:             "ses_expired_touch",
			UserID:         "usr_exp_touch",
			Status:         StatusActive,
			ExpiresAt:      now.Add(-time.Minute),
			LastActivityAt: now.Add(-time.Minute),
		}
		require.NoError(t, store.CreateSession(context.Background(), expired))
		err := svc.TouchSession(context.Background(), expired.ID)
		assert.ErrorIs(t, err, ErrSessionExpired)
	})
}

type revokingOnTouchStore struct {
	*memoryStore
}

func (r *revokingOnTouchStore) TouchSession(ctx context.Context, id string, lastActivityAt time.Time) error {
	revokeErr := r.RevokeSession(ctx, id, time.Now().UTC())
	if revokeErr != nil {
		return fmt.Errorf("revoke session before touch: %w", revokeErr)
	}

	touchErr := r.memoryStore.TouchSession(ctx, id, lastActivityAt)
	if touchErr != nil {
		return fmt.Errorf("touch session after revocation: %w", touchErr)
	}
	return nil
}
