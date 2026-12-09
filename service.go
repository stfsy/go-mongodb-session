package session

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	eventid "github.com/oneweave/event-id"
	jwtcookie "github.com/stfsy/go-jwt-cookie"
)

const (
	// MaxAllowedTTL is the maximum accepted absolute session lifetime.
	MaxAllowedTTL           = 7 * 24 * time.Hour
	minKidSaltBytes         = 16
	minKidSaltDistinctBytes = 8
	minKidSaltEntropyBits   = 2.5
	minSecretDistinctBytes  = 10
	minSecretEntropyBits    = 3.0
	minRSAModulusBits       = 2048
)

// SessionIDClaimKey is the key in the JWT cookie claims mapping to the server session ID.
const SessionIDClaimKey = "sid"

// SigningAlgorithm identifies the JWT signing/verification algorithm for session cookies.
type SigningAlgorithm string

const (
	AlgorithmHS256 SigningAlgorithm = "HS256"
	AlgorithmHS384 SigningAlgorithm = "HS384"
	AlgorithmHS512 SigningAlgorithm = "HS512"
	AlgorithmES256 SigningAlgorithm = "ES256"
	AlgorithmES384 SigningAlgorithm = "ES384"
	AlgorithmES512 SigningAlgorithm = "ES512"
	AlgorithmRS256 SigningAlgorithm = "RS256"
	AlgorithmRS384 SigningAlgorithm = "RS384"
	AlgorithmRS512 SigningAlgorithm = "RS512"
	AlgorithmPS256 SigningAlgorithm = "PS256"
	AlgorithmPS384 SigningAlgorithm = "PS384"
	AlgorithmPS512 SigningAlgorithm = "PS512"
)

// Config specifies the initialization options for the session Service.
type Config struct {
	// Algorithm selects the JWT signing/verification algorithm. When omitted and only
	// HMAC fields are populated, it defaults to AlgorithmHS256.
	Algorithm SigningAlgorithm

	// Symmetric HMAC key configuration (HS256, HS384, HS512).
	Secret          string
	PreviousSecrets []string
	KidSalt         string

	// Asymmetric ECDSA key configuration (ES256, ES384, ES512).
	// ECDSAPrivateKey is required for ECDSA; ECDSAPublicKeys may provide additional
	// rotated public keys for validating previously issued cookies.
	ECDSAPrivateKey *ecdsa.PrivateKey
	ECDSAPublicKeys []*ecdsa.PublicKey

	// Asymmetric RSA key configuration (RS256/384/512, PS256/384/512).
	// RSAPrivateKey is required for RSA; RSAPublicKeys may provide additional
	// rotated public keys for validating previously issued cookies.
	RSAPrivateKey *rsa.PrivateKey
	RSAPublicKeys []*rsa.PublicKey

	CookieName string
	Domain     string
	Path       string
	Secure     bool
	// AllowInsecureCookies permits Secure=false for local development only.
	AllowInsecureCookies bool
	SameSite             http.SameSite
	TTL                  time.Duration
	IdleTimeout          time.Duration
	Issuer               string
	Audience             string
}

// Service manages the lifecycle of server-side sessions and ties them to JWT cookies.
type Service struct {
	store              Store
	cookieManager      *jwtcookie.CookieManager
	alg                SigningAlgorithm
	hmacSigningKey     []byte
	hmacValidationKeys [][]byte
	kidSalt            []byte
	ecdsaPrivKey       *ecdsa.PrivateKey
	ecdsaPubKeys       []*ecdsa.PublicKey
	rsaPrivKey         *rsa.PrivateKey
	rsaPubKeys         []*rsa.PublicKey
	defaultTTL         time.Duration
	idleTimeout        time.Duration
	cookieName         string
	domain             string
	path               string
	secure             bool
	sameSite           http.SameSite
	issuer             string
	audience           string
}

// NewService constructs a new session Service with the provided Store and Config.
func NewService(store Store, cfg Config) (*Service, error) {
	if store == nil {
		return nil, errors.New("store must not be nil")
	}

	cookieName, err := requireConfigString("cookie name", cfg.CookieName)
	if err != nil {
		return nil, err
	}
	path, err := requireConfigString("cookie path", cfg.Path)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(path, "/") || strings.Contains(path, ";") {
		return nil, errors.New("cookie path must be an absolute HTTP path")
	}
	if !cfg.Secure && !cfg.AllowInsecureCookies {
		return nil, errors.New("secure cookies are required unless AllowInsecureCookies is explicitly enabled")
	}
	if cfg.Secure && cfg.AllowInsecureCookies {
		return nil, errors.New("AllowInsecureCookies cannot be enabled with Secure cookies")
	}
	if !validSameSiteMode(cfg.SameSite) {
		return nil, errors.New("same site mode must be explicitly set to Lax, Strict, or None")
	}
	if cfg.SameSite == http.SameSiteNoneMode && !cfg.Secure {
		return nil, errors.New("same site None mode requires Secure cookies")
	}
	domain := cfg.Domain
	if domain != "" {
		domain, err = requireConfigString("cookie domain", domain)
		if err != nil {
			return nil, err
		}
	}
	cookieConfig := &http.Cookie{
		Name:     cookieName,
		Value:    "configuration-check",
		Domain:   domain,
		Path:     path,
		Secure:   cfg.Secure,
		HttpOnly: true,
		SameSite: cfg.SameSite,
	}
	if err := cookieConfig.Valid(); err != nil {
		return nil, fmt.Errorf("validate cookie configuration: %w", err)
	}

	if strings.HasPrefix(cookieName, "__Host-") {
		if !cfg.Secure {
			return nil, errors.New("__Host- cookie prefix requires Secure to be true")
		}
		if path != "/" {
			return nil, errors.New("__Host- cookie prefix requires Path to be '/'")
		}
		if cfg.Domain != "" {
			return nil, errors.New("__Host- cookie prefix forbids Domain attribute")
		}
	}
	if (strings.HasPrefix(cookieName, "__Secure-") || strings.HasPrefix(cookieName, "__Http-")) && !cfg.Secure {
		return nil, errors.New("__Secure- and __Http- cookie prefixes require Secure to be true")
	}

	issuer, err := requireConfigString("issuer", cfg.Issuer)
	if err != nil {
		return nil, err
	}
	audience, err := requireConfigString("audience", cfg.Audience)
	if err != nil {
		return nil, err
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

	svc := &Service{
		store:       store,
		defaultTTL:  ttl,
		idleTimeout: cfg.IdleTimeout,
		cookieName:  cookieName,
		domain:      domain,
		path:        path,
		secure:      cfg.Secure,
		sameSite:    cfg.SameSite,
		issuer:      issuer,
		audience:    audience,
	}

	if err := svc.configureKeys(cfg); err != nil {
		return nil, err
	}

	cm, err := svc.newCookieManager(int(ttl.Seconds()))
	if err != nil {
		return nil, fmt.Errorf("create jwt cookie manager: %w", err)
	}
	svc.cookieManager = cm

	return svc, nil
}

func (s *Service) configureKeys(cfg Config) error {
	hasHMAC := cfg.Secret != "" || len(cfg.PreviousSecrets) > 0 || cfg.KidSalt != ""
	hasECDSA := cfg.ECDSAPrivateKey != nil || len(cfg.ECDSAPublicKeys) > 0
	hasRSA := cfg.RSAPrivateKey != nil || len(cfg.RSAPublicKeys) > 0

	familyCount := 0
	if hasHMAC {
		familyCount++
	}
	if hasECDSA {
		familyCount++
	}
	if hasRSA {
		familyCount++
	}
	if familyCount > 1 {
		return errors.New("only one key family (HMAC, ECDSA, or RSA) may be configured")
	}

	alg := cfg.Algorithm
	if alg == "" {
		if hasECDSA || hasRSA {
			return errors.New("signing algorithm is required for asymmetric keys")
		}
		alg = AlgorithmHS256
	}
	s.alg = alg

	switch alg {
	case AlgorithmHS256, AlgorithmHS384, AlgorithmHS512:
		if hasECDSA || hasRSA {
			return fmt.Errorf("algorithm %s cannot be used with asymmetric keys", alg)
		}
		return s.configureHMACKeys(alg, cfg)
	case AlgorithmES256, AlgorithmES384, AlgorithmES512:
		if hasHMAC || hasRSA {
			return fmt.Errorf("algorithm %s requires ECDSA keys", alg)
		}
		return s.configureECDSAKeys(alg, cfg)
	case AlgorithmRS256, AlgorithmRS384, AlgorithmRS512, AlgorithmPS256, AlgorithmPS384, AlgorithmPS512:
		if hasHMAC || hasECDSA {
			return fmt.Errorf("algorithm %s requires RSA keys", alg)
		}
		return s.configureRSAKeys(alg, cfg)
	default:
		return fmt.Errorf("unsupported signing algorithm %q", alg)
	}
}

func (s *Service) configureHMACKeys(alg SigningAlgorithm, cfg Config) error {
	minBytes := 32
	switch alg {
	case AlgorithmHS384:
		minBytes = 48
	case AlgorithmHS512:
		minBytes = 64
	}

	secretBytes, err := validateHMACSecret("jwt secret", cfg.Secret, minBytes)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.KidSalt) != cfg.KidSalt {
		return errors.New("kid salt must not contain leading or trailing whitespace")
	}
	if len(cfg.KidSalt) < minKidSaltBytes {
		return fmt.Errorf("kid salt must be at least %d bytes", minKidSaltBytes)
	}
	kidSaltBytes := []byte(cfg.KidSalt)
	distinctSalt, entropySalt := byteEntropyStats(kidSaltBytes)
	if distinctSalt < minKidSaltDistinctBytes || entropySalt < minKidSaltEntropyBits {
		return errors.New("kid salt has insufficient entropy")
	}
	if bytes.Equal(kidSaltBytes, secretBytes) {
		return errors.New("kid salt must not equal jwt secret")
	}

	validationKeys := [][]byte{secretBytes}
	for i, prev := range cfg.PreviousSecrets {
		prevBytes, err := validateHMACSecret(fmt.Sprintf("previous secret %d", i), prev, minBytes)
		if err != nil {
			return err
		}
		if bytes.Equal(kidSaltBytes, prevBytes) {
			return fmt.Errorf("kid salt must not equal previous secret %d", i)
		}
		for j, existing := range validationKeys {
			if bytes.Equal(prevBytes, existing) {
				if j == 0 {
					return fmt.Errorf("previous secret %d must not duplicate active jwt secret", i)
				}
				return fmt.Errorf("previous secret %d duplicates previous secret %d", i, j-1)
			}
		}
		validationKeys = append(validationKeys, prevBytes)
	}

	s.hmacSigningKey = secretBytes
	s.hmacValidationKeys = validationKeys
	s.kidSalt = kidSaltBytes
	return nil
}

func (s *Service) configureECDSAKeys(alg SigningAlgorithm, cfg Config) error {
	var expectedCurve elliptic.Curve
	switch alg {
	case AlgorithmES256:
		expectedCurve = elliptic.P256()
	case AlgorithmES384:
		expectedCurve = elliptic.P384()
	case AlgorithmES512:
		expectedCurve = elliptic.P521()
	}

	if cfg.ECDSAPrivateKey == nil {
		return fmt.Errorf("%s requires an ECDSA private key", alg)
	}
	if cfg.ECDSAPrivateKey.Curve != expectedCurve {
		return fmt.Errorf("%s requires %s ECDSA private key", alg, expectedCurve.Params().Name)
	}
	if cfg.ECDSAPrivateKey.D == nil || cfg.ECDSAPrivateKey.X == nil || cfg.ECDSAPrivateKey.Y == nil {
		return errors.New("ECDSA private key is incomplete")
	}
	if _, err := cfg.ECDSAPrivateKey.ECDH(); err != nil {
		return fmt.Errorf("invalid ECDSA private key: %w", err)
	}
	s.ecdsaPrivKey = cfg.ECDSAPrivateKey
	validationKeys := []*ecdsa.PublicKey{&cfg.ECDSAPrivateKey.PublicKey}

	var explicitKeys []*ecdsa.PublicKey
	for i, pub := range cfg.ECDSAPublicKeys {
		if pub == nil {
			return fmt.Errorf("ECDSA public key %d must not be nil", i)
		}
		if pub.Curve != expectedCurve {
			return fmt.Errorf("ECDSA public key %d curve must match %s (%s)", i, alg, expectedCurve.Params().Name)
		}
		if pub.X == nil || pub.Y == nil {
			return fmt.Errorf("ECDSA public key %d is incomplete", i)
		}
		if _, err := pub.ECDH(); err != nil {
			return fmt.Errorf("invalid ECDSA public key %d: %w", i, err)
		}
		for j, seen := range explicitKeys {
			if pub.Equal(seen) {
				return fmt.Errorf("ECDSA public key %d duplicates ECDSA public key %d", i, j)
			}
		}
		explicitKeys = append(explicitKeys, pub)
		if pub.Equal(&cfg.ECDSAPrivateKey.PublicKey) {
			continue
		}
		validationKeys = append(validationKeys, pub)
	}

	s.ecdsaPubKeys = validationKeys
	return nil
}

func (s *Service) configureRSAKeys(alg SigningAlgorithm, cfg Config) error {
	if cfg.RSAPrivateKey == nil {
		return fmt.Errorf("%s requires an RSA private key", alg)
	}
	if err := cfg.RSAPrivateKey.Validate(); err != nil {
		return fmt.Errorf("invalid RSA private key: %w", err)
	}
	if cfg.RSAPrivateKey.N == nil || cfg.RSAPrivateKey.N.BitLen() < minRSAModulusBits {
		return fmt.Errorf("RSA private key must be at least %d bits", minRSAModulusBits)
	}
	s.rsaPrivKey = cfg.RSAPrivateKey
	validationKeys := []*rsa.PublicKey{&cfg.RSAPrivateKey.PublicKey}

	var explicitKeys []*rsa.PublicKey
	for i, pub := range cfg.RSAPublicKeys {
		if pub == nil {
			return fmt.Errorf("RSA public key %d must not be nil", i)
		}
		if pub.N == nil || pub.N.BitLen() < minRSAModulusBits {
			return fmt.Errorf("RSA public key %d must be at least %d bits", i, minRSAModulusBits)
		}
		if pub.E < 3 || pub.E%2 == 0 {
			return fmt.Errorf("RSA public key %d has invalid public exponent", i)
		}
		for j, seen := range explicitKeys {
			if pub.Equal(seen) {
				return fmt.Errorf("RSA public key %d duplicates RSA public key %d", i, j)
			}
		}
		explicitKeys = append(explicitKeys, pub)
		if pub.Equal(&cfg.RSAPrivateKey.PublicKey) {
			continue
		}
		validationKeys = append(validationKeys, pub)
	}

	s.rsaPubKeys = validationKeys
	return nil
}

func validateHMACSecret(name, secret string, minBytes int) ([]byte, error) {
	if strings.TrimSpace(secret) != secret {
		return nil, fmt.Errorf("%s must not contain leading or trailing whitespace", name)
	}
	if len(secret) < minBytes {
		return nil, fmt.Errorf("%s must be at least %d bytes", name, minBytes)
	}
	raw := []byte(secret)
	distinct, entropy := byteEntropyStats(raw)
	if distinct < minSecretDistinctBytes || entropy < minSecretEntropyBits {
		return nil, fmt.Errorf("%s has insufficient entropy", name)
	}
	return raw, nil
}

func byteEntropyStats(data []byte) (distinct int, entropy float64) {
	if len(data) == 0 {
		return 0, 0
	}
	var counts [256]int
	for _, b := range data {
		if counts[b] == 0 {
			distinct++
		}
		counts[b]++
	}
	total := float64(len(data))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return distinct, entropy
}

func (s *Service) newCookieManager(maxAgeSeconds int) (*jwtcookie.CookieManager, error) {
	opts := []jwtcookie.Option{
		jwtcookie.WithCookieName(s.cookieName),
		jwtcookie.WithPath(s.path),
		jwtcookie.WithMaxAge(maxAgeSeconds),
		jwtcookie.WithHTTPOnly(true),
		jwtcookie.WithIssuer(s.issuer),
		jwtcookie.WithAudience(s.audience),
		jwtcookie.WithSameSite(s.sameSite),
		jwtcookie.WithSecure(s.secure),
	}
	if s.domain != "" {
		opts = append(opts, jwtcookie.WithDomain(s.domain))
	}

	switch s.alg {
	case AlgorithmHS256:
		opts = append(opts, jwtcookie.WithSigningMethodHS256())
	case AlgorithmHS384:
		opts = append(opts, jwtcookie.WithSigningMethodHS384())
	case AlgorithmHS512:
		opts = append(opts, jwtcookie.WithSigningMethodHS512())
	case AlgorithmES256:
		opts = append(opts, jwtcookie.WithSigningMethodES256())
	case AlgorithmES384:
		opts = append(opts, jwtcookie.WithSigningMethodES384())
	case AlgorithmES512:
		opts = append(opts, jwtcookie.WithSigningMethodES512())
	case AlgorithmRS256:
		opts = append(opts, jwtcookie.WithSigningMethodRS256())
	case AlgorithmRS384:
		opts = append(opts, jwtcookie.WithSigningMethodRS384())
	case AlgorithmRS512:
		opts = append(opts, jwtcookie.WithSigningMethodRS512())
	case AlgorithmPS256:
		opts = append(opts, jwtcookie.WithSigningMethodPS256())
	case AlgorithmPS384:
		opts = append(opts, jwtcookie.WithSigningMethodPS384())
	case AlgorithmPS512:
		opts = append(opts, jwtcookie.WithSigningMethodPS512())
	default:
		return nil, fmt.Errorf("unsupported signing algorithm %q", s.alg)
	}

	switch {
	case len(s.hmacSigningKey) > 0:
		opts = append(opts,
			jwtcookie.WithSigningKeyHMAC(s.hmacSigningKey, s.kidSalt),
			jwtcookie.WithValidationKeysHMAC(s.hmacValidationKeys),
		)
	case s.ecdsaPrivKey != nil:
		opts = append(opts,
			jwtcookie.WithSigningKeyECDSA(s.ecdsaPrivKey),
			jwtcookie.WithValidationKeysECDSA(s.ecdsaPubKeys),
		)
	case s.rsaPrivKey != nil:
		opts = append(opts,
			jwtcookie.WithSigningKeyRSA(s.rsaPrivKey),
			jwtcookie.WithValidationKeysRSA(s.rsaPubKeys),
		)
	default:
		return nil, errors.New("no signing key configured")
	}

	return jwtcookie.NewCookieManager(opts...)
}

func requireConfigString(name, value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	if trimmed != value {
		return "", fmt.Errorf("%s must not contain leading or trailing whitespace", name)
	}
	return value, nil
}

func validSameSiteMode(mode http.SameSite) bool {
	switch mode {
	case http.SameSiteLaxMode, http.SameSiteStrictMode, http.SameSiteNoneMode:
		return true
	default:
		return false
	}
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
		RoleIDs:        input.RoleIDs,
		Status:         StatusActive,
		IPAddress:      strings.TrimSpace(input.IPAddress),
		UserAgent:      strings.TrimSpace(input.UserAgent),
		Metadata:       input.Metadata,
		ExpiresAt:      expiresAt,
		LastActivityAt: now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if err := s.store.CreateSession(r.Context(), sess); err != nil {
		return nil, fmt.Errorf("persist session: %w", err)
	}

	// Zero-PII: only include the session ID in custom claims
	claims := map[string]string{
		SessionIDClaimKey: sessionID,
	}

	if err := s.cookieManager.SetJWTCookie(w, r, claims); err != nil {
		_ = s.store.RevokeSession(r.Context(), sess.ID, time.Now().UTC())
		return nil, fmt.Errorf("set session jwt cookie: %w", err)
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

	return sess, nil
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

// ClearCookie removes the session cookie from the client by setting an expired cookie
// with matching Path, Domain, Secure, and SameSite attributes.
func (s *Service) ClearCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName,
		Value:    "",
		Path:     s.path,
		Domain:   s.domain,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: s.sameSite,
	})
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
// It verifies that the caller owns the active session, enforces idle timeout, and preserves the caller's remaining absolute lifetime.
func (s *Service) SwitchWorkspace(w http.ResponseWriter, r *http.Request, sessionID, targetWorkspaceID string, roleIDs []string, metadata ...map[string]any) (*Session, error) {
	if strings.TrimSpace(sessionID) == "" {
		return nil, fmt.Errorf("session ID is required")
	}
	targetWorkspaceID = strings.TrimSpace(targetWorkspaceID)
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

	if callerSess.ID != sessionID {
		return nil, errors.New("cannot switch workspace for another session")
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

	rotatedCM, err := s.newCookieManager(maxAgeSeconds)
	if err != nil {
		return nil, fmt.Errorf("prepare rotated cookie manager: %w", err)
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

	var newMeta map[string]any
	if len(metadata) > 0 && metadata[0] != nil {
		newMeta = metadata[0]
	}

	newSess := &Session{
		ID:             newSessionID,
		UserID:         strings.TrimSpace(callerSess.UserID),
		WorkspaceID:    targetWorkspaceID,
		RoleIDs:        roleIDs,
		Status:         StatusActive,
		IPAddress:      strings.TrimSpace(ip),
		UserAgent:      strings.TrimSpace(userAgent),
		Metadata:       newMeta,
		ExpiresAt:      expiresAt,
		LastActivityAt: now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	// 2. Persist rotated session and issue fresh cookie with aligned remaining lifetime
	if err := s.store.CreateSession(r.Context(), newSess); err != nil {
		return nil, fmt.Errorf("create rotated session: %w", err)
	}
	claims := map[string]string{
		SessionIDClaimKey: newSessionID,
	}
	if err := rotatedCM.SetJWTCookie(w, r, claims); err != nil {
		_ = s.store.RevokeSession(r.Context(), newSess.ID, time.Now().UTC())
		return nil, fmt.Errorf("set rotated session jwt cookie: %w", err)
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

// TouchSessionIfNeeded updates last_activity_at if sufficient time has elapsed since the last touch.
// This implements a throttled sliding inactivity window without write-amplifying on every request.
func (s *Service) TouchSessionIfNeeded(ctx context.Context, sess *Session) error {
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
		sess.LastActivityAt = now
	}
	return nil
}

// ListUserSessions returns all active sessions for the given user.
func (s *Service) ListUserSessions(ctx context.Context, userID string) ([]*Session, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("user ID is required")
	}

	sessions, err := s.store.ListUserSessions(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list sessions for user %q: %w", userID, err)
	}
	return sessions, nil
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
	return sess, nil
}

// CookieManager returns the underlying jwtcookie.CookieManager if needed.
func (s *Service) CookieManager() *jwtcookie.CookieManager {
	return s.cookieManager
}
