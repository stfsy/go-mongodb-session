# Security Findings & Remediation Log (`FINDINGS.md`)

This document records the security findings identified during the OWASP ASVS 4.0 and NIST SP 800-63B architectural reviews of the standalone session module, along with their status and remediations.

---

## 0. Open Security Findings (Pre-Production Review)

| Finding ID | Vulnerability / Finding | Severity | Status | Confidence | Primary Files |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SEC-24** | Unbounded Sessions, Unbounded `ListUserSessions` Load & Idle-Expired Listing | **MEDIUM** | `open` | 9/10 | `mongo_store.go`, `service.go` |
| **SEC-25** | TOCTOU Race Between `SwitchWorkspace` and Bulk Session Revocation | **MEDIUM** | `open` | 8/10 | `service.go`, `mongo_store.go` |
| **SEC-28** | Orphaned Session on Cookie Error, Unenforced `validate` Tags & Data Race/Aliasing | **LOW** | `open` | 9/10 | `service.go`, `models.go`, `context.go`, `mongo_store.go` |

### Detailed Open Findings

#### SEC-24: Unbounded Per-User Sessions, Unbounded `ListUserSessions` Load & Idle-Expired Listing
- **Status:** `open`
- **Severity:** Medium (CWE-770 / CWE-400 / CWE-613, OWASP ASVS V3.3) — Confidence: 9/10
- **Location:** `mongo_store.go`, `service.go`
- **Problem:**
  1. Neither `CreateSessionAndSetCookie` nor `MongoStore.CreateSession` bounds active sessions per user or limits `UserAgent`, `IPAddress`, `RoleIDs`, or `Metadata` sizes (in addition to missing rate limiting noted in `TODO.md`).
  2. `MongoStore.ListUserSessions` issues an unbounded `Find` and loads all results via `cursor.All`, enabling memory/CPU exhaustion for users with many sessions.
  3. `ListUserSessions` filters only `status == StatusActive` and `expires_at > now`, omitting the `last_activity_at` idle-timeout cutoff so idle-expired sessions continue to appear active.
- **Recommended Fix:** Enforce a per-user active session cap and bound input field sizes in `CreateSessionAndSetCookie`, add a query limit/pagination to `ListUserSessions`, and filter `ListUserSessions` using `now - idleTimeout`.

#### SEC-25: TOCTOU Race Between `SwitchWorkspace` and Bulk Session Revocation
- **Status:** `open`
- **Severity:** Medium (CWE-362 / CWE-613, OWASP ASVS V3.3) — Confidence: 8/10
- **Location:** `service.go`, `mongo_store.go`
- **Problem:** `SwitchWorkspace` revokes the old session and creates a new session in separate database calls. A concurrent `RevokeAllUserSessions` or `RevokeAllWorkspaceSessions` executing between those two calls updates only already-persisted documents and misses the newly inserted session, allowing a session to survive global user/workspace revocation.
- **Recommended Fix:** Maintain a per-user/per-workspace `invalidated_before` timestamp or session generation counter checked during `ValidateCookie` and `SwitchWorkspace`, or wrap rotation and revocation checks in a MongoDB transaction.

#### SEC-28: Orphaned DB Session on Cookie Error, Unenforced `validate` Tags & In-Memory Data Race / Aliasing
- **Status:** `open`
- **Severity:** Low (CWE-362 / CWE-20 / CWE-459) — Confidence: 9/10
- **Location:** `service.go`, `models.go`, `context.go`, `mongo_store.go`
- **Problem:**
  1. `models.go` declares `validate:"..."` struct tags, but no validator runs in `MongoStore.CreateSession` (which also inserts `Metadata` directly via `InsertOne` without `$`/`.` key validation).
  2. `touchSessionIfNeeded` mutates `sess.LastActivityAt = now` directly on `*Session` without synchronization (potential data race if concurrent goroutines read `SessionFromContext`), and `RoleIDs` is stored/returned without `slices.Clone`, allowing callers to mutate role slices in place.
- **Recommended Fix:** Validate required fields and `Metadata` keys in `CreateSession` / `MongoStore.CreateSession`, clone `RoleIDs` and `Metadata` on creation and context access, and avoid unsynchronized mutation of `*Session` shared via context.

---

## 1. Summary of Fixed Security Findings

| Finding ID | Vulnerability / Finding | Severity | Standards / CWE | Primary Files | Remediation Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | Insecure Direct Object Reference (IDOR) & Session Hijacking in `SwitchWorkspace` | **CRITICAL** | CWE-639<br>ASVS V4.1 | `service.go` | Removed caller-supplied session IDs; workspace rotation now targets only the authenticated context/cookie session. |
| **SEC-02** | Cookie Security Flags (`Secure`, `SameSite`, `Domain`) Silently Dropped | **HIGH** | CWE-614<br>ASVS V3.4 | `service.go` | Propagated `WithSecure`, `WithSameSite`, and `WithDomain` into `jwtcookie.NewCookieManager` options during initialization. |
| **SEC-03** | Race Condition Enabling Session Duplication on Invalidation | **HIGH** | CWE-362<br>ASVS V3.2 | `mongo_store.go` | Implemented atomic Compare-And-Swap (CAS) update in `RevokeSession` filtering on `status: StatusActive`. |
| **SEC-04** | Cross-Site Request Forgery (CSRF) Surface via Unset `SameSite` Mode | **HIGH** | CWE-352<br>ASVS V4.2 | `service.go` | Rejects zero/default `SameSite` configuration and requires an explicit Lax, Strict, or Secure None mode. |
| **SEC-05** | Defective Cookie Invalidation in `ClearCookie` (RFC 6265bis Non-Compliance) | **MEDIUM** | CWE-613<br>ASVS V3.3 | `service.go` | Mirrored exact cookie attributes (`Name`, `Path`, `Domain`, `Secure`, `SameSite`, `HttpOnly`) with `Expires: epoch` and `MaxAge: -1`. |
| **SEC-06** | Information Disclosure (CWE-209) via Raw Error Propagation in Middleware | **MEDIUM** | CWE-209<br>ASVS V7.4 | `middleware.go` | Masked internal errors using `sanitizeSessionError` for RFC JSON problem details while keeping full traces in server-side `slog`. |
| **SEC-07** | Inactivity (Idle) Timeout Omission Leading to Indefinite Session Retention | **MEDIUM** | CWE-613<br>ASVS V3.3 | `service.go`<br>`store.go` | Added `idleTimeout` and `LastActivityAt` tracking with enforcement in `ValidateCookie` returning `ErrSessionIdleTimeout`. |
| **SEC-08** | Cross-Tenant Metadata Bleed During Workspace Switching | **MEDIUM** | CWE-200<br>ASVS V14.1 | `service.go` | Disconnected legacy session metadata in `SwitchWorkspace`; new workspace session requires explicit caller-supplied metadata. |
| **SEC-09** | Absence of Zero-Downtime Secret Key Rotation & Key Length Checks | **LOW** | CWE-321<br>ASVS V6.4 | `service.go` | Added `PreviousSecrets []string` to `Config` for multi-key validation; enforced minimum 32-byte secret length for HS256. |
| **SEC-11** | The Static Idle Timeout Paradox & Database Write Amplification | **HIGH** | CWE-613<br>ASVS V3.3.1 | `service.go`<br>`middleware.go` | Added `touchSessionIfNeeded` implementing a debounced sliding window (threshold >= 20% of `idleTimeout` or 1 min). |
| **SEC-12** | IDOR in Self-Service Session Revocation (`RevokeSession` Missing Tenant Scope) | **MEDIUM** | CWE-639<br>ASVS V4.1.1 | `store.go`<br>`mongo_store.go`<br>`service.go` | Introduced `RevokeUserSession(ctx, userID, sessionID)` with CAS filter on `_id`, `user_id`, and `status: StatusActive`. |
| **SEC-13** | Zombie / Expired Sessions Returned in Active Session Audit (`ListUserSessions`) | **MEDIUM** | CWE-613<br>ASVS V3.3.2 | `mongo_store.go` | Added `expires_at: {"$gt": now}` filter to query, preventing sessions awaiting background TTL sweeps from appearing active. |
| **SEC-14** | Unbounded Session Lifetime Ceiling (TTL Inflation) | **LOW** | CWE-400<br>ASVS V3.3.2 | `service.go` | Rejects configured TTLs above `MaxAllowedTTL` and removed per-session TTL override. |
| **SEC-16** | Semantic Status Code Confusion in Workspace Enforcement (`400` vs. `403`) | **LOW** | RFC 9110 §15.5<br>ASVS V4.1 | `middleware.go` | Updated `RequireWorkspace` rejection from `400 Bad Request` to `403 Forbidden` for proper authorization boundary signaling. |
| **SEC-17** | Path Traversal Authentication Bypass in `ExcludedPaths` Matching | **HIGH** | CWE-288<br>ASVS V4.1 | `middleware.go` | Rejected non-canonical/traversal paths (`.`, `..`, `//`, `\`, encoded `%2e`/`%2f`/`%5c`/`%00`) in `isPathExcluded`. |
| **SEC-18** | Absolute TTL Bypass, Stale Idle Check & Orphaned Session in `SwitchWorkspace` | **HIGH** | CWE-613<br>ASVS V3.3.2 | `service.go` | Preserved `callerSess.ExpiresAt`, aligned rotated cookie `MaxAge`/JWT `exp`, enforced `validateSessionState`, and cleaned up on cookie error. |
| **SEC-19** | Zero `LastActivityAt` Silently Bypasses Idle Timeout Enforcement | **MEDIUM** | CWE-613<br>ASVS V3.3.1 | `service.go` | Rejected sessions with zero `LastActivityAt` (`ErrSessionInactive`) in `validateSessionState` and `touchSessionIfNeeded`. |
| **SEC-20** | `UpdateSession` Missing Active-Status CAS Guard & `omitempty` Field Retention | **MEDIUM** | CWE-362<br>ASVS V3.2 | `mongo_store.go` | Added `status == StatusActive` CAS guard and explicitly `$unset` cleared optional fields in `MongoStore.UpdateSession`. |
| **SEC-21** | Per-Session TTL Override, Sub-Second Truncation & `Secure` Flag Mismatch | **MEDIUM** | CWE-614<br>ASVS V3.4 | `service.go`<br>`models.go` | Removed `CreateSessionInput.TTL`, enforced whole-second TTL >= `1s`, passed `WithSecure(cfg.Secure)`, and forbade `__Secure-`/`__Http-` when `!Secure`. |
| **SEC-22** | `AllowUnauthenticatedPreflight` Bypasses Auth for Arbitrary `OPTIONS` Requests | **MEDIUM** | CWE-284<br>ASVS V4.1 | `middleware.go` | Removed `AllowUnauthenticatedPreflight`; all `OPTIONS` requests require auth unless CORS middleware runs outside `RequireSession`. |
| **SEC-23** | Documentation & Guidance for Out-of-Scope `Cache-Control`, CSRF & `__Host-` | **MEDIUM** | CWE-525<br>ASVS V3.4 | `README.md`<br>`doc.go` | Documented caller/edge responsibilities (`Cache-Control: no-store`, CSRF validation) and updated handler examples away from query params. |
| **SEC-26** | Symmetric-Only `HS256` & Weak Key/Entropy Validation | **MEDIUM** | CWE-321<br>ASVS V6.2 | `service.go` | Added `ES256`/`ES384`/`ES512` and `RS*`/`PS*` via `CookieManager`; added entropy, duplicate, curve, and RSA >=2048-bit key checks. |
| **SEC-27** | Touch-Before-Authz, Fail-Open on Concurrent Revocation & Expired Touch | **LOW** | CWE-613<br>ASVS V3.3 | `middleware.go`<br>`mongo_store.go` | Enforced `RequireWorkspace` before touch, failed closed + evicted cookie on terminal touch errors, and filtered `expires_at > now` in `TouchSession`. |
| **SEC-HOST** | Missing RFC 6265bis `__Host-` Cookie Prefix Specification Enforcement | **MEDIUM** | CWE-614<br>ASVS V3.4.4 | `service.go` | Added programmatic validation requiring `Secure: true`, `Path: "/"`, and forbidding `Domain` when cookie starts with `__Host-`. |
| **SEC-EVICT** | Defunct Cookie Retention on Terminal Authentication Failure (401 Redirect Loop) | **LOW** | CWE-613<br>ASVS V3.2.3 | `middleware.go` | Middleware detects terminal failures (`isTerminalSessionError`) and calls the configured cookie manager's clear operation to purge invalid client cookies. |
| **SEC-CORS** | Cross-Origin Preflight (`OPTIONS`) Handling | **LOW** | W3C CORS / Fetch | `middleware.go` | Removed bypass option; `RequireSession` enforces authentication on `OPTIONS` (CORS belongs outside auth middleware). |

---

## 2. Detailed Findings & Remediations

### SEC-01: Insecure Direct Object Reference (IDOR) in `SwitchWorkspace`
- **Severity:** Critical (CWE-639, OWASP ASVS V4.1)
- **Problem:** `SwitchWorkspace` previously accepted a raw client-supplied `sessionID` parameter and performed rotation without verifying that the authenticated caller owned that session. A malicious actor could provide another user's session ID to switch their workspace context or force session revocation.
- **Fix:** 
  1. The caller's session is extracted from `r.Context()` or validated via `s.ValidateCookie(r)`.
  2. `SwitchWorkspaceInput` contains only target workspace state, removing the caller-supplied session ID.
  3. The active session is verified with `validateSessionState`.
  4. The prior session is atomically revoked before creating the rotated session.

### SEC-02: Cookie Security Flags Silently Dropped
- **Severity:** High (CWE-614, OWASP ASVS V3.4)
- **Problem:** In `NewService`, configuration fields `cfg.Secure`, `cfg.SameSite`, and `cfg.Domain` were accepted but omitted when instantiating `jwtcookie.NewCookieManager`. Consequently, issued JWT cookies lacked transport protection and origin constraints.
- **Fix:** Appended `jwtcookie.WithSecure(cfg.Secure)`, `jwtcookie.WithSameSite(sameSite)`, and `jwtcookie.WithDomain(cfg.Domain)` to the `opts` slice passed to `jwtcookie.NewCookieManager`.

### SEC-03: Race Condition Enabling Session Duplication on Invalidation
- **Severity:** High (CWE-362, OWASP ASVS V3.2)
- **Problem:** `MongoStore.RevokeSession` performed an update filtering only by `_id`. Concurrent requests switching workspaces or revoking sessions simultaneously could result in multiple valid rotated sessions.
- **Fix:** Implemented an atomic Compare-And-Swap (CAS) update in `MongoStore.RevokeSession` filtering on `_id: id` and `status: StatusActive`. If `res.MatchedCount == 0`, the store returns `ErrSessionInactive`, preventing race conditions and duplicate revocations.

### SEC-04: Cross-Site Request Forgery Surface via Default `SameSite` Mode
- **Severity:** High (CWE-352, OWASP ASVS V4.2)
- **Problem:** When `cfg.SameSite` was omitted (value 0), the cookie manager defaulted to browser-dependent behavior, exposing state-modifying authenticated endpoints to CSRF attacks.
- **Fix:** `NewService` rejects an omitted/default `SameSite` value. Callers must explicitly select `SameSiteLaxMode`, `SameSiteStrictMode`, or `SameSiteNoneMode`; None requires `Secure: true`.

### SEC-05: Broken Cookie Invalidation in `ClearCookie`
- **Severity:** Medium (CWE-613, OWASP ASVS V3.3)
- **Problem:** `ClearCookie` attempted to clear cookies using hardcoded default paths and omitted `Domain`, `Secure`, and `SameSite` attributes. Under RFC 6265bis, browsers reject cookie deletion if the attributes do not match those of the cookie being evicted.
- **Fix:** Refactored `ClearCookie` to mirror the exact `s.cookieName`, `s.path`, `s.domain`, `s.secure`, and `s.sameSite` configuration, combined with `Expires: time.Unix(0, 0)` and `MaxAge: -1`.

### SEC-06: Information Disclosure in Middleware Error Output
- **Severity:** Medium (CWE-209, OWASP ASVS V7.4)
- **Problem:** `RequireSession` returned raw error strings (such as MongoDB driver errors or internal cryptographic failures) directly to API callers in the HTTP response body.
- **Fix:** Implemented `sanitizeSessionError(err)` to convert internal error causes into sanitized user-facing messages (`"invalid or expired session"`, `"session has been revoked"`). Detailed error objects and context are routed exclusively to server-side structured logs (`slog.WarnContext`).

### SEC-07: Missing Inactivity (Idle) Timeout Enforcement
- **Severity:** Medium (CWE-613, OWASP ASVS V3.3)
- **Problem:** The session system only enforced absolute expiration (`ExpiresAt`). Inactive sessions remained valid indefinitely until the absolute TTL elapsed, violating OWASP session management guidelines for SaaS applications.
- **Fix:** Added `IdleTimeout` to `Config` and `LastActivityAt` to `Session`. Enforced idle timeout in `ValidateCookie`: if `time.Now().UTC().Sub(sess.LastActivityAt) > s.idleTimeout`, the session is rejected with `ErrSessionIdleTimeout`.

### SEC-08: Cross-Tenant Metadata Bleed During Workspace Rotation
- **Severity:** Medium (CWE-200, OWASP ASVS V14.1)
- **Problem:** `SwitchWorkspace` previously copied existing session metadata wholesale to the newly rotated session, causing tenant-specific configuration, feature flags, or custom claims to bleed across workspace boundaries.
- **Fix:** Updated `SwitchWorkspace` to accept explicit metadata through `SwitchWorkspaceInput`. Only metadata provided for the target workspace is associated with the new session, preventing cross-tenant leakage.

### SEC-09: Lack of Cryptographic Key Rotation & Static Salt Fallback
- **Severity:** Low / Hardening (CWE-321, OWASP ASVS V6.4)
- **Problem:** The service supported only a single signing secret; rotating the JWT secret would immediately invalidate all active user sessions across the application. Furthermore, empty `KidSalt` values fell back to a static string.
- **Fix:** Added `PreviousSecrets []string`, validating every rotated key instead of ignoring weak entries. `KidSalt` is now required and has a minimum 16-byte length; no static fallback is used.

### SEC-11: Static Idle Timeout Paradox & Database Write Amplification
- **Severity:** High (CWE-613, OWASP ASVS V3.3.1)
- **Problem:** While `LastActivityAt` existed, it was never refreshed on active requests, causing actively browsing users to be abruptly logged out. Conversely, updating `LastActivityAt` synchronously on every HTTP request created severe database write amplification.
- **Fix:** Introduced `touchSessionIfNeeded(ctx, sess)` and wired it into `RequireSession`. The helper updates `LastActivityAt` only when the time elapsed exceeds a debounce threshold (`max(idleTimeout / 5, 1m)`), preserving idle expiration security without overloading MongoDB.

### SEC-12: IDOR in Self-Service Session Revocation
- **Severity:** Medium (CWE-639, OWASP ASVS V4.1.1)
- **Problem:** `RevokeSession` took only `sessionID`. In self-service session management (e.g., "Log out this device" in user settings), an authenticated user could pass another user's session ID to terminate their session.
- **Fix:** Added `RevokeUserSession(ctx, userID, sessionID)` to `Store`, `MongoStore`, and `Service`. It performs an atomic CAS update filtering on `_id: sessionID`, `user_id: userID`, and `status: StatusActive`.

### SEC-13: Zombie / Expired Sessions in `ListUserSessions`
- **Severity:** Medium (CWE-613, OWASP ASVS V3.3.2)
- **Problem:** `MongoStore.ListUserSessions` only checked `status: StatusActive`. Because MongoDB's background TTL index runs every 60 seconds, expired sessions remained visible as active in audit logs and user dashboards.
- **Fix:** Added `expires_at: {"$gt": time.Now().UTC()}` to the MongoDB query filter, guaranteeing that expired records are excluded immediately upon expiration.

### SEC-14: Unbounded Session Lifetime Ceiling (TTL Inflation)
- **Severity:** Low (CWE-400, OWASP ASVS V3.3.2)
- **Problem:** `CreateSessionInput.TTL` accepted arbitrary durations, allowing upstream callers or misconfigured handlers to create sessions lasting years or decades.
- **Fix:** Defined `MaxAllowedTTL = 7 * 24 * time.Hour`. `NewService` rejects configurations above the ceiling, and `CreateSessionAndSetCookie` rejects overrides above the configured session TTL instead of silently clamping.

### SEC-16: Semantic Status Code Confusion in Workspace Enforcement
- **Severity:** Low (RFC 9110 §15.5.4, OWASP ASVS V4.1)
- **Problem:** When `config.RequireWorkspace` was set but `sess.WorkspaceID == ""`, the middleware returned `400 Bad Request`. `400` signals syntactically invalid requests, preventing API clients from detecting workspace selection requirements.
- **Fix:** Changed the status code to `403 Forbidden` (`http.StatusForbidden`), properly conveying an authorization boundary restriction.

### SEC-HOST: Missing RFC 6265bis `__Host-` Cookie Prefix Validation
- **Severity:** Medium / Hardening (CWE-614, OWASP ASVS V3.4.4)
- **Problem:** When configured with high-security `__Host-` cookie prefixes, misconfigurations in `Domain`, `Path`, or `Secure` flags would cause browsers to silently reject the cookie or weaken origin isolation.
- **Fix:** Added strict startup validation in `NewService`: if `cookieName` starts with `__Host-`, it requires `Secure: true`, `Path: "/"`, and forbids specifying a `Domain` attribute.

### SEC-EVICT: Defunct Cookie Retention on Terminal Authentication Failure
- **Severity:** Low (CWE-613, OWASP ASVS V3.2.3)
- **Problem:** When a client sent an expired, revoked, or corrupted cookie, the server returned `401 Unauthorized` without evicting the dead cookie. Browsers continued resending the defunct cookie, causing repeated failures or redirect loops.
- **Fix:** Added `isTerminalSessionError(err)` detection in `RequireSession`. A terminal failure clears the configured cookie through `CookieManager.ClearJWTCookie`.

### SEC-17: Path Traversal Authentication Bypass in `ExcludedPaths` Matching
- **Severity:** High (CWE-288 / CWE-22, OWASP ASVS V4.1)
- **Problem:** `isPathExcluded` previously matched raw `r.URL.Path` against `ExcludedPaths` patterns without rejecting traversal or non-canonical segments (`..`, `.`, `//`, `\`, or encoded `%2e`/`%2f`).
- **Fix:** Added `isCanonicalRequestPath(r.URL.Path, r.URL.RawPath)` in `middleware.go` to fail closed (treat as non-excluded) whenever the path contains traversal/empty segments, backslashes, null bytes, or encoded slash/dot sequences.

### SEC-18: Absolute TTL Bypass, Stale Idle Check & Orphaned Session in `SwitchWorkspace`
- **Severity:** High (CWE-613 / CWE-384, OWASP ASVS V3.3.2)
- **Problem:** `SwitchWorkspace` reset `ExpiresAt` to `now + s.defaultTTL` (allowing indefinite lifetime extension beyond `MaxAllowedTTL`), skipped idle-timeout validation when `SessionFromContext` was present, and could leave an orphaned rotated session if `SetJWTCookie` failed.
- **Fix:** `SwitchWorkspace` now enforces `validateSessionState`, preserves `callerSess.ExpiresAt` (capped at `s.defaultTTL`), issues the rotated cookie with a `CookieManager` sized to the remaining lifetime, and revokes the newly created session if `SetJWTCookie` fails.

### SEC-19: Zero `LastActivityAt` Silently Bypasses Idle Timeout Enforcement
- **Severity:** Medium (CWE-613, OWASP ASVS V3.3.1)
- **Problem:** `ValidateCookie` and `touchSessionIfNeeded` skipped idle-timeout enforcement and activity updates when `LastActivityAt.IsZero()`.
- **Fix:** Both `validateSessionState` and `touchSessionIfNeeded` now reject sessions with zero `LastActivityAt` (`ErrSessionInactive`).

### SEC-20: `MongoStore.UpdateSession` Missing Active-Status CAS Guard & `omitempty` Field Retention
- **Severity:** Medium (CWE-362 / CWE-284, OWASP ASVS V3.2)
- **Problem:** `UpdateSession` filtered only on `_id` (allowing resurrection of concurrently revoked sessions) and used `SetDocumentStruct` with `omitempty` fields (silently retaining cleared `WorkspaceID`, `RoleIDs`, or `Metadata`).
- **Fix:** Guarded `UpdateSession` with `status == StatusActive` (plus active input validation) and explicitly `$unset` any empty/nil optional fields.

### SEC-21: Per-Session TTL Override, Sub-Second Truncation & `Secure` Flag Mismatch
- **Severity:** Medium (CWE-614 / CWE-613, OWASP ASVS V3.4)
- **Problem:** `CreateSessionInput.TTL` diverged from `CookieManager`'s fixed `MaxAge`/`exp`, sub-second `TTL` truncated to `0`, and `AllowInsecureCookies: true` omitted `jwtcookie.WithSecure(false)` (leaving `CookieManager.secure = true` while `ClearCookie` used `false`).
- **Fix:** Removed `CreateSessionInput.TTL`, enforced whole-second `TTL >= 1s`, passed `jwtcookie.WithSecure(cfg.Secure)` unconditionally, and forbade `__Secure-` and `__Http-` cookie prefixes when `Secure` is `false`.

### SEC-22 / SEC-CORS: Cross-Origin Preflight (`OPTIONS`) Handling
- **Severity:** Medium (CWE-284, OWASP ASVS V4.1)
- **Problem:** `AllowUnauthenticatedPreflight` bypassed session authentication for every `OPTIONS` request without verifying CORS preflight headers, passing unauthenticated requests to downstream handlers.
- **Fix:** Removed `AllowUnauthenticatedPreflight` from `MiddlewareConfig` and `RequireSession`. CORS middleware must be registered outside `RequireSession`.

### SEC-23: Documentation & Guidance for Out-of-Scope `Cache-Control`, CSRF & `__Host-`
- **Severity:** Medium (CWE-525 / CWE-352, OWASP ASVS V3.4 / V4.2)
- **Problem:** Callers needed explicit documentation on out-of-scope response caching (`Cache-Control: no-store`), CSRF protections, and `__Host-` cookie-shadowing prevention, and `README.md` showed query-parameter mutations.
- **Fix:** Updated `doc.go`, `middleware.go` comments, and `README.md` (including §4.5, §4.7, and §4.8) to document caller/edge responsibilities for `Cache-Control: no-store`, CSRF protection, and `__Host-` cookie prefixes. Response cache headers and CSRF validation remain intentionally out of scope for this package.

### SEC-26: Symmetric-Only `HS256` & Weak Key/Entropy Validation
- **Severity:** Medium (CWE-321 / CWE-326, OWASP ASVS V6.2 / V6.4)
- **Problem:** Only symmetric `HS256` was supported (requiring all verifier services to share the signing secret), and secret validation checked only byte length without entropy or duplicate-key checks.
- **Fix:** Added `Config.Algorithm` supporting `HS256`/`HS384`/`HS512`, `ES256`/`ES384`/`ES512`, and `RS256`/`RS384`/`RS512`/`PS*` via `jwtcookie.CookieManager` (including `ECDSAPublicKeys`/`RSAPublicKeys` for rotated public keys). Added entropy and duplicate checks for HMAC secrets/`KidSalt`, curve/ECDH validation for ECDSA keys, and >= 2048-bit validation for RSA keys.

### SEC-27: Touch-Before-Authz, Fail-Open on Concurrent Revocation & Expired Touch
- **Severity:** Low (CWE-613 / CWE-755, OWASP ASVS V3.3)
- **Problem:** `RequireSession` touched sessions before `RequireWorkspace` checks, failed open when `touchSessionIfNeeded` encountered a concurrently revoked session, and `MongoStore.TouchSession` did not check `expires_at > now`.
- **Fix:** Moved `RequireWorkspace` before `touchSessionIfNeeded`, updated `RequireSession` to fail closed (`401` + cookie eviction) on terminal touch errors, and filtered `TouchSession` on `expires_at > now`.

---

## 3. Verification & Automated Test Coverage

All remediated findings are covered by automated unit and integration tests in `session_test.go` and `mongo_store_test.go`:

| Test Case | Validates Findings |
| :--- | :--- |
| `TestNewService_Validation` | SEC-09, SEC-14 |
| `TestNewService_RejectsOversizedTTL` | SEC-14 |
| `TestNewService_RejectsInvalidTTLGranularity` | SEC-21 |
| `TestNewService_CookieSecureAndPrefixValidation` | SEC-21 |
| `TestNewService_HostPrefixValidation` | SEC-HOST |
| `TestCreateSessionAndSetCookie_And_ZeroPII` | SEC-02, SEC-04, Zero-PII |
| `TestValidateCookie_LifecycleAndRevocation` | SEC-03, SEC-05 |
| `TestValidateCookie_IdleTimeout` | SEC-07, SEC-11 |
| `TestValidateCookie_RejectsEmptyLastActivityAt` | SEC-19 |
| `TestClearCookie_RFCAttributes` | SEC-05 |
| `TestSwitchWorkspace` | SEC-01, SEC-03, SEC-08 |
| `TestSwitchWorkspace_Security_IDOR_And_Metadata` | SEC-01, SEC-08 |
| `TestSwitchWorkspace_PreservesLifetimeAndEnforcesIdleAndLastActivity` | SEC-18, SEC-19 |
| `TestUpdateSession_CASPreventsResurrection` | SEC-20 |
| `TestRevokeSession_CAS_ReplayPrevention` | SEC-03 |
| `TestRevokeUserSession_Scoped` | SEC-12 |
| `TestListUserSessions_FiltersExpired` | SEC-13 |
| `TestKeyRotation_PreviousSecrets` | SEC-09 |
| `TestAsymmetricSessions` | SEC-26 |
| `TestMiddleware_RequireSession` | SEC-06, SEC-16 |
| `TestMiddleware_ExcludedPathsRejectsTraversal` | SEC-17 |
| `TestMiddleware_SlidingIdleTimeout` | SEC-11 |
| `TestMiddleware_AuthzBeforeTouchAndFailClosedOnRevocation` | SEC-27 |
| `TestMiddleware_EvictDeadCookieOnTerminalFailure` | SEC-EVICT |
| `TestMiddleware_OptionsAlwaysRequiresSession` | SEC-22, SEC-CORS |

**Test Execution:**
```bash
GOWORK=off go test -race -v -count=1 ./...
# Result: PASS (all unit tests pass with race detector; MongoDB integration test skipped unless MONGODB_URI is set)
```
