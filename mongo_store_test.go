package session

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func getTestMongoDatabase(t *testing.T) (*mongo.Database, func()) {
	t.Helper()

	uri := strings.TrimSpace(os.Getenv("MONGODB_URI"))
	if uri == "" {
		t.Skip("skipping MongoDB tests: MONGODB_URI is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	require.NoError(t, err, "connect to test MongoDB")

	err = client.Ping(ctx, nil)
	require.NoError(t, err, "ping test MongoDB")

	dbName := fmt.Sprintf("test_session_%d", time.Now().UnixNano())
	db := client.Database(dbName)

	cleanup := func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer dropCancel()
		assert.NoError(t, db.Drop(dropCtx), "drop test database")
		assert.NoError(t, client.Disconnect(dropCtx), "disconnect from test MongoDB")
	}

	return db, cleanup
}

func TestNewMongoStore_Validation(t *testing.T) {
	store, err := NewMongoStore(nil, MongoConfig{SessionsCollection: "sessions"})
	assert.ErrorContains(t, err, "database must not be nil")
	assert.Nil(t, store)

	store, err = NewMongoStore(&mongo.Database{}, MongoConfig{})
	assert.ErrorContains(t, err, "collection name is required")
	assert.Nil(t, store)
}

func TestMongoStore_LifecycleAndIndexes(t *testing.T) {
	db, cleanup := getTestMongoDatabase(t)
	defer cleanup()

	ctx := context.Background()
	store, err := NewMongoStore(db, MongoConfig{
		SessionsCollection: "custom_sessions",
	})
	require.NoError(t, err)

	err = store.EnsureIndexes(ctx)
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Millisecond)
	expiresAt := now.Add(24 * time.Hour)

	t.Run("Create and GetSessionByID", func(t *testing.T) {
		sess := &Session{
			ID:             "ses_mongo_01",
			UserID:         "usr_mongo_user_1",
			WorkspaceID:    "ws_mongo_ws_1",
			RoleIDs:        []string{"role_test_alpha"},
			Status:         StatusActive,
			IPAddress:      "127.0.0.1",
			UserAgent:      "IntegrationTest/1.0",
			Metadata:       map[string]string{"device": "macbook"},
			ExpiresAt:      expiresAt,
			LastActivityAt: now,
			CreatedAt:      now,
			UpdatedAt:      now,
		}

		err := store.CreateSession(ctx, sess)
		require.NoError(t, err)

		// Duplicate ID returns ErrDuplicateKey
		err = store.CreateSession(ctx, sess)
		assert.ErrorIs(t, err, ErrDuplicateKey)

		// Retrieve session
		fetched, err := store.GetSessionByID(ctx, "ses_mongo_01")
		require.NoError(t, err)
		assert.Equal(t, "ses_mongo_01", fetched.ID)
		assert.Equal(t, "usr_mongo_user_1", fetched.UserID)
		assert.Equal(t, "ws_mongo_ws_1", fetched.WorkspaceID)
		assert.Equal(t, []string{"role_test_alpha"}, fetched.RoleIDs)
		assert.True(t, fetched.HasRoleID("role_test_alpha"))
		assert.Equal(t, StatusActive, fetched.Status)
		assert.True(t, fetched.IsActive())
	})

	t.Run("GetSessionByID not found", func(t *testing.T) {
		_, err := store.GetSessionByID(ctx, "ses_non_existent")
		assert.ErrorIs(t, err, ErrSessionNotFound)
	})

	t.Run("UpdateSession", func(t *testing.T) {
		sess, err := store.GetSessionByID(ctx, "ses_mongo_01")
		require.NoError(t, err)

		sess.WorkspaceID = "ws_switched"
		sess.RoleIDs = []string{"role_test_beta", "role_test_gamma"}
		err = store.UpdateSession(ctx, sess)
		require.NoError(t, err)

		updated, err := store.GetSessionByID(ctx, "ses_mongo_01")
		require.NoError(t, err)
		assert.Equal(t, "ws_switched", updated.WorkspaceID)
		assert.Equal(t, []string{"role_test_beta", "role_test_gamma"}, updated.RoleIDs)
		assert.True(t, updated.HasRoleID("role_test_beta"))
		assert.True(t, updated.HasRoleID("role_test_gamma"))

		// Clearing optional fields unsets them rather than retaining stale values
		updated.WorkspaceID = ""
		updated.RoleIDs = nil
		updated.Metadata = nil
		require.NoError(t, store.UpdateSession(ctx, updated))

		cleared, err := store.GetSessionByID(ctx, "ses_mongo_01")
		require.NoError(t, err)
		assert.Empty(t, cleared.WorkspaceID)
		assert.Empty(t, cleared.RoleIDs)
		assert.Empty(t, cleared.Metadata)
	})

	t.Run("TouchSession", func(t *testing.T) {
		touchTime := now.Add(5 * time.Minute)
		err := store.TouchSession(ctx, "ses_mongo_01", touchTime)
		require.NoError(t, err)

		touched, err := store.GetSessionByID(ctx, "ses_mongo_01")
		require.NoError(t, err)
		assert.Equal(t, touchTime.Unix(), touched.LastActivityAt.Unix())
	})

	t.Run("RevokeSession", func(t *testing.T) {
		revokeTime := time.Now().UTC().Truncate(time.Millisecond)
		err := store.RevokeSession(ctx, "ses_mongo_01", revokeTime)
		require.NoError(t, err)

		revoked, err := store.GetSessionByID(ctx, "ses_mongo_01")
		require.NoError(t, err)
		assert.Equal(t, StatusRevoked, revoked.Status)
		assert.NotNil(t, revoked.RevokedAt)
		assert.False(t, revoked.IsActive())
	})

	t.Run("RevokeUserSession", func(t *testing.T) {
		sess := &Session{
			ID:        "ses_mongo_scoped",
			UserID:    "usr_owner",
			Status:    StatusActive,
			ExpiresAt: expiresAt,
		}
		require.NoError(t, store.CreateSession(ctx, sess))

		// Mismatched user returns ErrSessionNotFound
		err := store.RevokeUserSession(ctx, "usr_other", "ses_mongo_scoped", time.Now().UTC())
		assert.ErrorIs(t, err, ErrSessionNotFound)

		// Matching user revokes successfully
		err = store.RevokeUserSession(ctx, "usr_owner", "ses_mongo_scoped", time.Now().UTC())
		require.NoError(t, err)

		// Subsequent revocation returns ErrSessionInactive
		err = store.RevokeUserSession(ctx, "usr_owner", "ses_mongo_scoped", time.Now().UTC())
		assert.ErrorIs(t, err, ErrSessionInactive)
	})

	t.Run("RevokeAllUserSessions and ListUserSessions", func(t *testing.T) {
		userID := "usr_batch_user"

		s1 := &Session{
			ID:             "ses_batch_1",
			UserID:         userID,
			WorkspaceID:    "ws_1",
			Status:         StatusActive,
			ExpiresAt:      expiresAt,
			LastActivityAt: now,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		s2 := &Session{
			ID:             "ses_batch_2",
			UserID:         userID,
			WorkspaceID:    "ws_2",
			Status:         StatusActive,
			ExpiresAt:      expiresAt,
			LastActivityAt: now,
			CreatedAt:      now.Add(time.Second),
			UpdatedAt:      now.Add(time.Second),
		}

		require.NoError(t, store.CreateSession(ctx, s1))
		require.NoError(t, store.CreateSession(ctx, s2))

		sIdle := &Session{
			ID:             "ses_batch_idle",
			UserID:         userID,
			WorkspaceID:    "ws_3",
			Status:         StatusActive,
			ExpiresAt:      expiresAt,
			LastActivityAt: now.Add(-2 * time.Hour),
			CreatedAt:      now.Add(-2 * time.Hour),
			UpdatedAt:      now.Add(-2 * time.Hour),
		}
		require.NoError(t, store.CreateSession(ctx, sIdle))

		list, err := store.ListUserSessions(ctx, userID, now.Add(-time.Hour))
		require.NoError(t, err)
		assert.Len(t, list, 2)

		revokeTime := time.Now().UTC().Truncate(time.Millisecond)
		err = store.RevokeAllUserSessions(ctx, userID, revokeTime)
		require.NoError(t, err)

		// List now returns empty since all are revoked
		listAfter, err := store.ListUserSessions(ctx, userID, now.Add(-time.Hour))
		require.NoError(t, err)
		assert.Empty(t, listAfter)
	})

	t.Run("RevokeAllWorkspaceSessions", func(t *testing.T) {
		wsID := "ws_target_revoke"

		s1 := &Session{
			ID:             "ses_ws_1",
			UserID:         "usr_u1",
			WorkspaceID:    wsID,
			Status:         StatusActive,
			ExpiresAt:      expiresAt,
			LastActivityAt: now,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		require.NoError(t, store.CreateSession(ctx, s1))

		revokeTime := time.Now().UTC().Truncate(time.Millisecond)
		err = store.RevokeAllWorkspaceSessions(ctx, wsID, revokeTime)
		require.NoError(t, err)

		fetched, err := store.GetSessionByID(ctx, "ses_ws_1")
		require.NoError(t, err)
		assert.Equal(t, StatusRevoked, fetched.Status)
	})

	t.Run("DeleteExpiredSessions", func(t *testing.T) {
		pastTime := now.Add(-10 * time.Hour)
		expiredSess := &Session{
			ID:             "ses_expired_01",
			UserID:         "usr_exp",
			Status:         StatusActive,
			ExpiresAt:      pastTime,
			LastActivityAt: pastTime,
			CreatedAt:      pastTime,
			UpdatedAt:      pastTime,
		}
		require.NoError(t, store.CreateSession(ctx, expiredSess))

		deletedCount, err := store.DeleteExpiredSessions(ctx, time.Now().UTC())
		require.NoError(t, err)
		assert.GreaterOrEqual(t, deletedCount, int64(1))

		_, err = store.GetSessionByID(ctx, "ses_expired_01")
		assert.ErrorIs(t, err, ErrSessionNotFound)
	})
}
