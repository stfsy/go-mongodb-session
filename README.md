# Go Server Session

A decoupled, domain-agnostic Go package for server-side session management with zero-PII JWT cookies powered by [`github.com/stfsy/go-jwt-cookie`](https://github.com/stfsy/go-jwt-cookie).

This directory is a standalone module candidate under
`github.com/stfsy/go-mongodb-session/v2`.

---

## 1. Architectural Tenets & Product Philosophy

1. **Zero User PII in JWT Cookies**:
   - The JWT cookie issued to the browser contains **strictly** an opaque session reference (`sid: "ses_..."`), `iat`, `exp`, `iss`, and `aud`.
   - User identity (`usr_...`), email, workspace tenant binding (`ws_...`), and role identifier slice (`role_ids: ["role_...", ...]`) are stored and resolved **strictly server-side**.
   - No sensitive data is ever exposed in decoded client cookies.

2. **Domain-Agnostic Authorization**:
   - The session module does not define, validate, or hardcode role names, role tiers, or permissions.
   - It stores opaque `RoleIDs []string` server-side, leaving role semantics and authorization enforcement to downstream domain services.

3. **Instant Server-Side Revocation**:
   - Every request validated through `ValidateCookie` checks that the server session is active and unrevoked.
   - Any compromised session can be revoked immediately (`RevokeSession`).
   - All sessions for a user or workspace can be revoked in bulk on password change, suspension, or workspace deletion (`RevokeAllUserSessions`, `RevokeAllWorkspaceSessions`).

4. **Session ID Rotation on Workspace Switch (Revoke & Rotate)**:
   - Switching workspaces constitutes a privilege boundary transition. To prevent session fixation, privilege leakage, and ambiguous audit logs, `SwitchWorkspace(w, r, SwitchWorkspaceInput)` resolves the authenticated session from caller context or the request cookie, immediately revokes the old session server-side via atomic CAS, and issues a brand-new rotated session with a fresh HTTP-only JWT cookie.
   - Metadata between workspaces is isolated to prevent cross-tenant data leakage.
   - The previous session ID is immediately rendered invalid (`ErrSessionRevoked`), mitigating session hijacking and concurrency race conditions.

5. **Cookie Security Attributes & RFC Compliance**:
   - The caller configures a `jwtcookie.CookieManager` with the required cookie security attributes.
   - Cookie issuance and clearing are delegated to that manager, keeping `Name`, `Domain`, `Path`, `Secure`, `HttpOnly`, and `SameSite` consistent.

6. **Inactivity (Idle) Timeout Enforcement**:
   - Supports sliding session inactivity limits (`IdleTimeout`) in accordance with OWASP ASVS §3.3.1 and NIST SP 800-63B.
   - Security-sensitive constructor values must be provided explicitly; the module
     does not silently choose cookie, signing, issuer, audience, or lifetime settings.

7. **Sanitized Error Responses & Structured Auditing**:
   - Middleware guarantees sanitized user-facing responses to prevent CWE-209 information disclosure, while emitting structured security warnings via `log/slog`.

---

## 2. Package Structure

```text
session-module/
├── go.mod
├── doc.go
├── README.md             # This architecture and implementation guide
├── models.go             # Session, Status, CreateSessionInput
├── store.go              # Store interface and sentinel errors (ErrSessionRevoked, ErrInvalidToken, etc.)
├── mongo_store.go        # MongoDB v2 driver implementation with automated index & TTL creation
├── mongo_store_test.go   # Integration tests for MongoStore against local MongoDB
├── service.go            # Session lifecycle & go-jwt-cookie integration (CreateSessionAndSetCookie, ValidateCookie, etc.)
├── context.go            # Private context injection and public extraction helpers
├── middleware.go         # Standard net/http middleware (RequireSession)
└── session_test.go       # Hermetic unit tests covering cookie lifecycle, revocation, and middleware
```

---

## 3. Data Models

### 3.1 Session Entity (`sessions` collection)

```go
type Status string

const (
    StatusActive  Status = "active"
    StatusRevoked Status = "revoked"
    StatusExpired Status = "expired"
)

type Session struct {
    ID             string         `bson:"_id"                       json:"id"`
    UserID         string         `bson:"user_id"                   json:"user_id"`
    WorkspaceID    string         `bson:"workspace_id,omitempty"    json:"workspace_id,omitempty"`
    RoleIDs        []string       `bson:"role_ids,omitempty"        json:"role_ids,omitempty"`
    Status         Status         `bson:"status"                    json:"status"`
    IPAddress      string         `bson:"ip_address,omitempty"      json:"ip_address,omitempty"`
    UserAgent      string         `bson:"user_agent,omitempty"      json:"user_agent,omitempty"`
    Metadata       map[string]string `bson:"metadata,omitempty"        json:"metadata,omitempty"`
    ExpiresAt      time.Time      `bson:"expires_at"                json:"expires_at"`
    RevokedAt      *time.Time     `bson:"revoked_at,omitempty"      json:"revoked_at,omitempty"`
    LastActivityAt time.Time      `bson:"last_activity_at"         json:"last_activity_at"`
    CreatedAt      time.Time      `bson:"created_at"                json:"created_at"`
    UpdatedAt      time.Time      `bson:"updated_at"                json:"updated_at"`
}

type CreateSessionInput struct {
    UserID      string         // Required: user ID (usr_...)
    WorkspaceID string         // Optional: active workspace ID (ws_...)
    RoleIDs     []string       // Optional: role IDs within active workspace as string slice
    IPAddress   string         // Optional: client IP address
    UserAgent   string         // Optional: client User-Agent
    Metadata    map[string]string // Optional: application-specific session metadata
}
```

### 3.2 MongoDB Indexes

Configured via `MongoStore.EnsureIndexes(ctx)`:
* `{ "user_id": 1, "status": 1 }`: Fast retrieval and bulk revocation of user sessions.
* `{ "workspace_id": 1, "status": 1 }` (`sparse: true`): Fast revocation of workspace-bound sessions.
* `{ "status": 1 }`: Fast status lookups.
* `{ "expires_at": 1 }` (`expireAfterSeconds: 0`): Native MongoDB background TTL index for auto-purging expired session documents.

---

## 4. Usage Guide

### 4.1 Initializing Store & Service

```go
import (
    "context"
    "net/http"
    "time"

    jwtcookie "github.com/stfsy/go-jwt-cookie"
    "github.com/stfsy/go-mongodb-session/v2"
    "go.mongodb.org/mongo-driver/v2/mongo"
)

func SetupSessionService(db *mongo.Database, jwtSecret, kidSalt string) (*session.Service, error) {
    store, err := session.NewMongoStore(db, session.MongoConfig{
        SessionsCollection: "sessions",
    })
    if err != nil {
        return nil, err
    }
    if err := store.EnsureIndexes(context.Background()); err != nil {
        return nil, err
    }

    cookieManager, err := jwtcookie.NewCookieManager(
        jwtcookie.WithCookieName("__Host-app_session"),
        jwtcookie.WithPath("/"),
        jwtcookie.WithSecure(true),
        jwtcookie.WithHTTPOnly(true),
        jwtcookie.WithSameSite(http.SameSiteStrictMode),
        jwtcookie.WithSigningMethodHS256(),
        jwtcookie.WithSigningKeyHMAC([]byte(jwtSecret), []byte(kidSalt)),
        jwtcookie.WithValidationKeysHMAC([][]byte{[]byte(jwtSecret)}),
        jwtcookie.WithIssuer("https://example.com"),
        jwtcookie.WithAudience("example-dashboard"),
    )
    if err != nil {
        return nil, err
    }

    return session.NewService(store, cookieManager, session.Config{
        TTL:         12 * time.Hour,
        IdleTimeout: 1 * time.Hour,
    })
}
```

The caller owns all cookie and signing policy through `jwtcookie.CookieManager`, including algorithm
selection, signing keys, validation keys, key rotation, issuer, audience, and cookie security
attributes. The session package requires a non-nil, fully configured manager.

`TTL` must be a whole number of seconds between `1s` and `MaxAllowedTTL` (`7 * 24h`) so server
expiry, JWT `exp`, and cookie `Max-Age` stay aligned. The service overrides the cookie manager's
default max age per issuance so workspace rotation can preserve the original remaining lifetime.

Production deployments without cross-subdomain cookie sharing should always use a `__Host-`
prefixed cookie name (`__Host-app_session`, with `Secure: true`, `Path: "/"`, and `Domain: ""`)
instead of `RecommendedCookieName` (`"app_session"`) to prevent subdomain cookie-shadowing attacks.

### 4.2 Logging In & Setting the Session Cookie

Inside your auth handler (e.g. following OAuth social callback), pass role IDs as plain strings (`[]string`):

```go
func (h *AuthHandler) HandleCallback(w http.ResponseWriter, r *http.Request) {
    // 1. Resolve user & workspace via workspace service
    user, ws, membership := resolveOAuthUser(...)

    // 2. Create server session & set HTTP-only JWT cookie with string role IDs
    sess, err := h.sessionSvc.CreateSessionAndSetCookie(w, r, session.CreateSessionInput{
        UserID:      user.ID,
        WorkspaceID: ws.ID,
        RoleIDs:     []string{membership.RoleID}, // Opaque role IDs passed as string slice
        IPAddress:   r.RemoteAddr,
        UserAgent:   r.UserAgent(),
    })
    if err != nil {
        http.Error(w, "failed to create session", http.StatusInternalServerError)
        return
    }

    // 3. Return sanitized user/workspace profile
    // Client receives the configured session cookie automatically
}
```

### 4.3 Excluding authentication paths

Routes that establish a session, such as OAuth login and callback endpoints,
can bypass session validation. Exact entries match one path. Entries ending in
`/*` match the base path and its subtree:

```go
authMiddleware, err := sessionSvc.RequireSession(session.MiddlewareConfig{
    ExcludedPaths: []string{
        "/auth/login",
        "/auth/callback/*",
    },
})
if err != nil {
    return err
}
```

Excluded requests do not receive an authenticated `Session` in their context,
and requests containing non-canonical or traversal path segments (`.` / `..` /
`//` / encoded `%2e` or `%2f`) never match exclusions.
Use the narrowest possible set of exclusions and keep callback state, PKCE,
nonce, and browser-binding validation in the authentication handlers.

### 4.4 Protecting Endpoints via Middleware

```go
// Protect any router / subrouter
adminRouter := http.NewServeMux()

// Require active session cookie (optionally requiring an active workspace)
adminMiddleware, err := sessionSvc.RequireSession(session.MiddlewareConfig{
    RequireWorkspace: true,
    ErrorHandler: func(w http.ResponseWriter, r *http.Request, status int, err error) {
        // Optional: render application-specific problem responses.
        // Without ErrorHandler, the middleware emits its default JSON response.
        http.Error(w, http.StatusText(status), status)
    },
})
if err != nil {
    return err
}
adminRouter.Handle("/api/admin/", adminMiddleware(adminHandler))

// Access session in downstream handler:
func adminHandler(w http.ResponseWriter, r *http.Request) {
    sess, ok := session.SessionFromContext(r.Context())
    userID := session.UserIDFromContext(r.Context())
    wsID := session.WorkspaceIDFromContext(r.Context())
    roleIDs := session.RoleIDsFromContext(r.Context()) // []string
    hasRole := session.HasRoleIDInContext(r.Context(), "role_custom_admin")
    // Downstream services perform their domain-specific authorization checks here
}
```

`ErrorHandler` receives the wrapped session error. Token validation preserves
the underlying `go-jwt-cookie`/JWT cause, so callers can use `errors.Is` with
`session.ErrTokenExpired` or JWT validation sentinels.

`Store` contains only the persistence operations used by `Service`.
`MongoStore.UpdateSession` and `MongoStore.DeleteExpiredSessions` remain
MongoDB-specific maintenance methods rather than requirements for custom stores.

    All requests (including `OPTIONS`) require a valid session unless matched by
    `ExcludedPaths`. Mount CORS middleware outside `RequireSession` if cross-origin
    preflight requests must be handled before session authentication.

    All MongoDB filter, update, sort, and index-key documents are constructed
    through `github.com/stfsy/go-mongodb-queries`. The official MongoDB driver is
    used only to execute operations, manage indexes, and decode typed session
    records.

### 4.5 Switching Workspaces

```go
func (h *WorkspaceHandler) Switch(w http.ResponseWriter, r *http.Request) {
    sess, _ := session.SessionFromContext(r.Context())
    // Parse targetWorkspaceID from a POST JSON request body (never GET query parameters)
    targetWorkspaceID := parseSwitchWorkspaceBody(r)

    // Validate membership in target workspace
    mem, err := h.workspaceSvc.ValidateMembership(r.Context(), targetWorkspaceID, sess.UserID, "")
    if err != nil {
        http.Error(w, "access denied", http.StatusForbidden)
        return
    }

    // Revoke old session and issue fresh rotated session with updated cookie
    // (preserves the caller's remaining absolute session lifetime)
    newSess, err := h.sessionSvc.SwitchWorkspace(w, r, session.SwitchWorkspaceInput{
        WorkspaceID: targetWorkspaceID,
        RoleIDs:     []string{mem.RoleID},
    })
    if err != nil {
        http.Error(w, "switch failed", http.StatusInternalServerError)
        return
    }
}
```

### 4.6 Logging Out & Revocation

```go
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
    if sess, ok := session.SessionFromContext(r.Context()); ok {
        _ = h.sessionSvc.RevokeSession(r.Context(), sess.ID)
    }
    // Expire the cookie on client
    if err := h.sessionSvc.ClearCookie(w); err != nil {
        http.Error(w, "failed to clear cookie", http.StatusInternalServerError)
        return
    }
}
```

### 4.7 Self-Service Device/Session Termination (Scoped Revocation)

To prevent cross-user IDOR when revoking sessions from an active devices UI, invoke `RevokeUserSession`:

```go
func (h *DeviceHandler) RevokeDevice(w http.ResponseWriter, r *http.Request) {
    callerUserID := session.UserIDFromContext(r.Context())
    targetSessionID := r.PathValue("sessionID") // Use DELETE /api/auth/sessions/{sessionID}

    // Scoped revocation guarantees the session belongs to the caller
    if err := h.sessionSvc.RevokeUserSession(r.Context(), callerUserID, targetSessionID); err != nil {
        http.Error(w, "session not found", http.StatusNotFound)
        return
    }
    w.WriteHeader(http.StatusNoContent)
}
```

### 4.8 Caller & Edge Security Responsibilities (Out of Scope for This Package)

The following controls are intentionally outside the scope of `go-mongodb-session` and must be enforced by the host application, surrounding middleware, or edge/CDN configuration:

1. **Response Caching Headers (`Cache-Control: no-store`)**: This package does not set `Cache-Control` or `Pragma` headers. Host applications or reverse proxies must set `Cache-Control: no-store` (and `Pragma: no-cache`) on login, workspace-switch, logout, and authenticated/401/403 responses so intermediaries never cache `Set-Cookie` headers or user responses.
2. **CSRF Protection**: `SameSite` cookie attributes alone do not replace CSRF protection for all browser topologies (especially `SameSite=Lax` with state-changing GETs or `SameSite=None` cross-origin APIs). Host applications must enforce CSRF defenses (e.g., `Origin`/`Sec-Fetch-Site` validation or synchronizer tokens) on all state-changing endpoints (`Login`, `SwitchWorkspace`, `Logout`, `RevokeDevice`).
3. **CORS Preflight Handling**: Register CORS middleware outside `RequireSession` rather than passing unauthenticated `OPTIONS` requests into application handlers.
4. **Cookie-Shadowing Hardening**: Use a `__Host-` prefixed `CookieName` (`Secure: true`, `Path: "/"`, `Domain: ""`) in production whenever cross-subdomain cookie sharing is not required.

---

## 5. Testing

Run unit tests and local MongoDB integration tests:

```bash
cd services
go test -v -count=1 ./shared/session/...
```
