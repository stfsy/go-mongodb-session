package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	mq "github.com/stfsy/go-mongodb-queries"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// MongoStore implements the Store interface backed by the official MongoDB Go driver v2.
type MongoStore struct {
	db       *mongo.Database
	sessions *mongo.Collection
}

// MongoConfig holds collection naming customizations.
type MongoConfig struct {
	SessionsCollection string
}

// NewMongoStore instantiates a MongoStore using the provided database.
func NewMongoStore(db *mongo.Database, cfg MongoConfig) (*MongoStore, error) {
	if db == nil {
		return nil, errors.New("mongo database must not be nil")
	}
	collectionName := cfg.SessionsCollection
	trimmedName := strings.TrimSpace(collectionName)
	if trimmedName == "" {
		return nil, errors.New("sessions collection name is required")
	}
	if trimmedName != collectionName {
		return nil, errors.New("sessions collection name must not contain leading or trailing whitespace")
	}

	return &MongoStore{
		db:       db,
		sessions: db.Collection(collectionName),
	}, nil
}

// EnsureIndexes creates required lookup, unique, and TTL indexes for sessions.
func (s *MongoStore) EnsureIndexes(ctx context.Context) error {
	userStatusIndex, err := mq.NewSort().Asc("user_id").Asc("status").Build()
	if err != nil {
		return fmt.Errorf("build user status index: %w", err)
	}
	workspaceStatusIndex, err := mq.NewSort().Asc("workspace_id").Asc("status").Build()
	if err != nil {
		return fmt.Errorf("build workspace status index: %w", err)
	}
	expiresIndex, err := mq.SortAsc("expires_at").Build()
	if err != nil {
		return fmt.Errorf("build expiry index: %w", err)
	}
	statusIndex, err := mq.SortAsc("status").Build()
	if err != nil {
		return fmt.Errorf("build status index: %w", err)
	}

	sessionIndexes := []mongo.IndexModel{
		{
			Keys: userStatusIndex,
		},
		{
			Keys:    workspaceStatusIndex,
			Options: options.Index().SetSparse(true),
		},
		{
			Keys:    expiresIndex,
			Options: options.Index().SetExpireAfterSeconds(0),
		},
		{
			Keys: statusIndex,
		},
	}

	if _, err := s.sessions.Indexes().CreateMany(ctx, sessionIndexes); err != nil {
		return fmt.Errorf("create sessions indexes: %w", err)
	}

	return nil
}

// GetSessionByID retrieves a single session by its unique ID.
func (s *MongoStore) GetSessionByID(ctx context.Context, id string) (*Session, error) {
	filter, err := mq.Eq("_id", id).Build()
	if err != nil {
		return nil, fmt.Errorf("build find session filter: %w", err)
	}

	var session Session
	err = s.sessions.FindOne(ctx, filter).Decode(&session)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrSessionNotFound
		}
		return nil, fmt.Errorf("find session by id %q: %w", id, err)
	}
	return &session, nil
}

// CreateSession stores a new session record.
func (s *MongoStore) CreateSession(ctx context.Context, session *Session) error {
	if session == nil {
		return errors.New("create session: session must not be nil")
	}
	if err := validateMetadata(session.Metadata); err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	storedSession := cloneSession(session)
	_, err := s.sessions.InsertOne(ctx, storedSession)
	if err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return ErrDuplicateKey
		}
		return fmt.Errorf("insert session %q: %w", session.ID, err)
	}
	return nil
}

// UpdateSession updates an existing active session record using a status == StatusActive CAS guard
// and explicitly unsets cleared optional fields so omitempty fields do not persist stale values.
func (s *MongoStore) UpdateSession(ctx context.Context, session *Session) error {
	if session == nil {
		return errors.New("update session: session must not be nil")
	}
	if strings.TrimSpace(session.ID) == "" {
		return errors.New("update session: session ID is required")
	}
	if session.Status != StatusActive || session.RevokedAt != nil {
		return fmt.Errorf("%w: only active sessions may be updated", ErrSessionInactive)
	}
	if err := validateMetadata(session.Metadata); err != nil {
		return fmt.Errorf("update session: %w", err)
	}
	updatedSession := cloneSession(session)
	updatedSession.UpdatedAt = time.Now().UTC()
	filter, err := mq.And(
		mq.Eq("_id", updatedSession.ID),
		mq.Eq("status", StatusActive),
	).Build()
	if err != nil {
		return fmt.Errorf("build update session filter: %w", err)
	}
	updateBuilder := mq.NewUpdate().SetDocumentStruct(updatedSession)
	if updatedSession.WorkspaceID == "" {
		updateBuilder.Unset("workspace_id")
	}
	if len(updatedSession.RoleIDs) == 0 {
		updateBuilder.Unset("role_ids")
	}
	if len(updatedSession.IPAddress) == 0 {
		updateBuilder.Unset("ip_address")
	}
	if len(updatedSession.UserAgent) == 0 {
		updateBuilder.Unset("user_agent")
	}
	if len(updatedSession.Metadata) == 0 {
		updateBuilder.Unset("metadata")
	}
	updateBuilder.Unset("revoked_at")

	update, err := updateBuilder.Build()
	if err != nil {
		return fmt.Errorf("build update session document: %w", err)
	}

	res, err := s.sessions.UpdateOne(ctx, filter, update)
	if err != nil {
		return fmt.Errorf("update session %q: %w", updatedSession.ID, err)
	}
	if res.MatchedCount == 0 {
		lookupFilter, err := mq.Eq("_id", updatedSession.ID).Build()
		if err != nil {
			return fmt.Errorf("build check session filter: %w", err)
		}
		var existing Session
		err = s.sessions.FindOne(ctx, lookupFilter).Decode(&existing)
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				return ErrSessionNotFound
			}
			return fmt.Errorf("check session %q: %w", updatedSession.ID, err)
		}
		return ErrSessionInactive
	}
	return nil
}

func validateMetadata(metadata map[string]any) error {
	if len(metadata) == 0 {
		return nil
	}
	encoded, err := bson.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("encode metadata for validation: %w", err)
	}
	if err := validateBSONDocumentKeys(bson.Raw(encoded), "metadata"); err != nil {
		return err
	}
	return nil
}

func validateBSONDocumentKeys(document bson.Raw, path string) error {
	elements, err := document.Elements()
	if err != nil {
		return fmt.Errorf("inspect BSON metadata document at %s: %w", path, err)
	}
	for _, element := range elements {
		key, err := element.KeyErr()
		if err != nil {
			return fmt.Errorf("inspect BSON metadata key at %s: %w", path, err)
		}
		elementPath := path + "." + key
		if strings.HasPrefix(key, "$") || strings.Contains(key, ".") {
			return fmt.Errorf("metadata key %q at %s must not start with '$' or contain '.'", key, path)
		}
		value, err := element.ValueErr()
		if err != nil {
			return fmt.Errorf("inspect BSON metadata value at %s: %w", elementPath, err)
		}
		switch value.Type {
		case bson.TypeEmbeddedDocument:
			if err := validateBSONDocumentKeys(value.Document(), elementPath); err != nil {
				return err
			}
		case bson.TypeArray:
			if err := validateBSONArrayKeys(value.Array(), elementPath); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateBSONArrayKeys(array bson.RawArray, path string) error {
	values, err := array.Values()
	if err != nil {
		return fmt.Errorf("inspect BSON metadata array at %s: %w", path, err)
	}
	for index, value := range values {
		elementPath := fmt.Sprintf("%s[%d]", path, index)
		switch value.Type {
		case bson.TypeEmbeddedDocument:
			if err := validateBSONDocumentKeys(value.Document(), elementPath); err != nil {
				return err
			}
		case bson.TypeArray:
			if err := validateBSONArrayKeys(value.Array(), elementPath); err != nil {
				return err
			}
		}
	}
	return nil
}

// RevokeSession revokes a single active session by marking its status as revoked and setting revoked_at.
// It executes an atomic compare-and-swap filter on status == StatusActive to prevent concurrent race conditions.
func (s *MongoStore) RevokeSession(ctx context.Context, id string, revokedAt time.Time) error {
	filter, err := mq.And(
		mq.Eq("_id", id),
		mq.Eq("status", StatusActive),
	).Build()
	if err != nil {
		return fmt.Errorf("build revoke session filter: %w", err)
	}
	update, err := mq.NewUpdate().
		Set("status", StatusRevoked).
		Set("revoked_at", revokedAt).
		Set("updated_at", revokedAt).
		Build()
	if err != nil {
		return fmt.Errorf("build revoke session update: %w", err)
	}

	res, err := s.sessions.UpdateOne(ctx, filter, update)
	if err != nil {
		return fmt.Errorf("revoke session %q: %w", id, err)
	}
	if res.MatchedCount == 0 {
		lookupFilter, err := mq.Eq("_id", id).Build()
		if err != nil {
			return fmt.Errorf("build check session filter: %w", err)
		}
		var existing Session
		err = s.sessions.FindOne(ctx, lookupFilter).Decode(&existing)
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				return ErrSessionNotFound
			}
			return fmt.Errorf("check session %q: %w", id, err)
		}
		return ErrSessionInactive
	}
	return nil
}

// RevokeUserSession revokes a single session ensuring it belongs to the specified user.
// It executes an atomic compare-and-swap filter on status == StatusActive and user_id to prevent IDOR and race conditions.
func (s *MongoStore) RevokeUserSession(ctx context.Context, userID, id string, revokedAt time.Time) error {
	filter, err := mq.And(
		mq.Eq("_id", id),
		mq.Eq("user_id", userID),
		mq.Eq("status", StatusActive),
	).Build()
	if err != nil {
		return fmt.Errorf("build revoke user session filter: %w", err)
	}
	update, err := mq.NewUpdate().
		Set("status", StatusRevoked).
		Set("revoked_at", revokedAt).
		Set("updated_at", revokedAt).
		Build()
	if err != nil {
		return fmt.Errorf("build revoke user session update: %w", err)
	}

	res, err := s.sessions.UpdateOne(ctx, filter, update)
	if err != nil {
		return fmt.Errorf("revoke user session %q for user %q: %w", id, userID, err)
	}
	if res.MatchedCount == 0 {
		lookupFilter, err := mq.Eq("_id", id).Build()
		if err != nil {
			return fmt.Errorf("build check session filter: %w", err)
		}
		var existing Session
		err = s.sessions.FindOne(ctx, lookupFilter).Decode(&existing)
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				return ErrSessionNotFound
			}
			return fmt.Errorf("check session %q: %w", id, err)
		}
		if existing.UserID != userID {
			return ErrSessionNotFound
		}
		return ErrSessionInactive
	}
	return nil
}

// RevokeAllUserSessions revokes all active sessions belonging to the given user.
func (s *MongoStore) RevokeAllUserSessions(ctx context.Context, userID string, revokedAt time.Time) error {
	filter, err := mq.And(
		mq.Eq("user_id", userID),
		mq.Eq("status", StatusActive),
	).Build()
	if err != nil {
		return fmt.Errorf("build revoke all user sessions filter: %w", err)
	}
	update, err := mq.NewUpdate().
		Set("status", StatusRevoked).
		Set("revoked_at", revokedAt).
		Set("updated_at", revokedAt).
		Build()
	if err != nil {
		return fmt.Errorf("build revoke all user sessions update: %w", err)
	}

	if _, err := s.sessions.UpdateMany(ctx, filter, update); err != nil {
		return fmt.Errorf("revoke all sessions for user %q: %w", userID, err)
	}
	return nil
}

// RevokeAllWorkspaceSessions revokes all active sessions bound to the given workspace.
func (s *MongoStore) RevokeAllWorkspaceSessions(ctx context.Context, workspaceID string, revokedAt time.Time) error {
	filter, err := mq.And(
		mq.Eq("workspace_id", workspaceID),
		mq.Eq("status", StatusActive),
	).Build()
	if err != nil {
		return fmt.Errorf("build revoke all workspace sessions filter: %w", err)
	}
	update, err := mq.NewUpdate().
		Set("status", StatusRevoked).
		Set("revoked_at", revokedAt).
		Set("updated_at", revokedAt).
		Build()
	if err != nil {
		return fmt.Errorf("build revoke all workspace sessions update: %w", err)
	}

	if _, err := s.sessions.UpdateMany(ctx, filter, update); err != nil {
		return fmt.Errorf("revoke all sessions for workspace %q: %w", workspaceID, err)
	}
	return nil
}

// ListUserSessions returns active, unexpired sessions for a given user.
func (s *MongoStore) ListUserSessions(ctx context.Context, userID string, lastActivityCutoff time.Time) ([]*Session, error) {
	filter, err := mq.And(
		mq.Eq("user_id", userID),
		mq.Eq("status", StatusActive),
		mq.Gt("expires_at", time.Now().UTC()),
		mq.Gte("last_activity_at", lastActivityCutoff),
	).Build()
	if err != nil {
		return nil, fmt.Errorf("build list user sessions filter: %w", err)
	}
	sortDoc, err := mq.SortDesc("created_at").Build()
	if err != nil {
		return nil, fmt.Errorf("build list user sessions sort: %w", err)
	}
	opts := options.Find().SetSort(sortDoc)

	cursor, err := s.sessions.Find(ctx, filter, opts)
	if err != nil {
		return nil, fmt.Errorf("find sessions for user %q: %w", userID, err)
	}
	defer func() {
		if err := cursor.Close(ctx); err != nil {
			slog.WarnContext(ctx, "close session cursor failed", "err", err)
		}
	}()

	var sessions []*Session
	if err := cursor.All(ctx, &sessions); err != nil {
		return nil, fmt.Errorf("decode sessions for user %q: %w", userID, err)
	}
	if sessions == nil {
		sessions = []*Session{}
	}
	return sessions, nil
}

// TouchSession updates the last activity timestamp for an active, unexpired session.
func (s *MongoStore) TouchSession(ctx context.Context, id string, lastActivityAt time.Time) error {
	now := time.Now().UTC()
	filter, err := mq.And(
		mq.Eq("_id", id),
		mq.Eq("status", StatusActive),
		mq.Gt("expires_at", now),
	).Build()
	if err != nil {
		return fmt.Errorf("build touch session filter: %w", err)
	}
	update, err := mq.NewUpdate().
		Set("last_activity_at", lastActivityAt).
		Set("updated_at", lastActivityAt).
		Build()
	if err != nil {
		return fmt.Errorf("build touch session update: %w", err)
	}

	res, err := s.sessions.UpdateOne(ctx, filter, update)
	if err != nil {
		return fmt.Errorf("touch session %q: %w", id, err)
	}
	if res.MatchedCount == 0 {
		lookupFilter, err := mq.Eq("_id", id).Build()
		if err != nil {
			return fmt.Errorf("build check session filter: %w", err)
		}
		var existing Session
		err = s.sessions.FindOne(ctx, lookupFilter).Decode(&existing)
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				return ErrSessionNotFound
			}
			return fmt.Errorf("check session %q: %w", id, err)
		}
		if existing.Status == StatusRevoked || existing.RevokedAt != nil {
			return ErrSessionRevoked
		}
		if existing.Status == StatusExpired || !now.Before(existing.ExpiresAt) {
			return ErrSessionExpired
		}
		return ErrSessionInactive
	}
	return nil
}

// DeleteExpiredSessions cleans up sessions whose expiration timestamp is prior to the cutoff.
func (s *MongoStore) DeleteExpiredSessions(ctx context.Context, before time.Time) (int64, error) {
	filter, err := mq.Lt("expires_at", before).Build()
	if err != nil {
		return 0, fmt.Errorf("build delete expired sessions filter: %w", err)
	}

	res, err := s.sessions.DeleteMany(ctx, filter)
	if err != nil {
		return 0, fmt.Errorf("delete expired sessions: %w", err)
	}
	return res.DeletedCount, nil
}
