/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package logout_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"xchat/services/iam/internal/application/device/logout"
	logoutmocks "xchat/services/iam/internal/application/device/logout/mocks"
	"xchat/services/iam/internal/domain/token"

	"xchat/pkg/database/sql"
	sqlmocks "xchat/pkg/database/sql/mocks"
	"xchat/pkg/jwt"
	"xchat/pkg/log"
	"xchat/pkg/log/logtest"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"go.uber.org/zap/zapcore"
)

const testLogoutURL = "https://auth.example.com/v2/logout?client_id=client-1&returnTo=https%3A%2F%2Fapp.example.com"

var (
	// testTokenID is the UUIDv4 f47ac10b-58cc-4372-a567-0e02b2c3d479.
	testTokenID = mustParseTokenID("f47ac10b-58cc-4372-a567-0e02b2c3d479")

	testExpiresAt = time.Date(2026, 12, 16, 10, 30, 0, 0, time.UTC)

	// testRevokedUntil is the expires_at that Logout must store for
	// testExpiresAt. The token verifier accepts the token until this time.
	testRevokedUntil = testExpiresAt.Add(jwt.ClockSkew)
)

// mustParseTokenID parses the canonical text form of a UUIDv4. It panics if
// the text is not valid, because the text is a constant of the test.
func mustParseTokenID(text string) token.ID {
	tokenID, err := token.ParseID(text)
	if err != nil {
		panic(err)
	}
	return tokenID
}

type fixture struct {
	usecase      *logout.Usecase
	db           *sqlmocks.MockDB
	tokenRevoker *logoutmocks.MockTokenRevoker
	logger       *log.Logger
	logPath      string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	ctrl := gomock.NewController(t)
	logger, closeFn, logPath := logtest.New(t, log.Config{})
	t.Cleanup(func() { _ = closeFn() })

	f := &fixture{
		db:           sqlmocks.NewMockDB(ctrl),
		tokenRevoker: logoutmocks.NewMockTokenRevoker(ctrl),
		logger:       logger,
		logPath:      logPath,
	}
	f.usecase = logout.New(f.db, logger, f.tokenRevoker, testLogoutURL)
	return f
}

// logs gives the entries that the logger wrote.
func (f *fixture) logs(t *testing.T) string {
	t.Helper()

	require.NoError(t, f.logger.Sync())
	raw, err := os.ReadFile(f.logPath)
	require.NoError(t, err)
	return string(raw)
}

// expectWithDB makes WithDB run the callback at once.
func (f *fixture) expectWithDB() {
	f.db.EXPECT().
		WithDB(gomock.Any(), sql.TxSourcePrimary, gomock.Any()).
		DoAndReturn(func(ctx context.Context, _ sql.TxSource, fn func(context.Context) error) error {
			return fn(ctx)
		})
}

func TestLogoutSuccess(t *testing.T) {
	f := newFixture(t)
	f.expectWithDB()
	f.tokenRevoker.EXPECT().
		Upsert(gomock.Any(), testTokenID, testRevokedUntil).
		Return(nil)

	resp, err := f.usecase.Logout(context.Background(), testTokenID, testExpiresAt)
	require.NoError(t, err)
	require.Equal(t, &logout.Response{LogoutURL: testLogoutURL}, resp)
}

func TestLogoutWithDBError(t *testing.T) {
	cause := errors.New("db closed")

	f := newFixture(t)
	// The fixture sets no expectation on the token revoker. A call to Upsert
	// fails the test because WithDB never runs the callback.
	f.db.EXPECT().
		WithDB(gomock.Any(), sql.TxSourcePrimary, gomock.Any()).
		Return(cause)

	resp, err := f.usecase.Logout(context.Background(), testTokenID, testExpiresAt)
	require.ErrorIs(t, err, logout.ErrInternal)
	require.NotErrorIs(t, err, cause)
	require.Nil(t, resp)

	logs := f.logs(t)
	require.Contains(t, logs, `"level":"error"`)
	require.Contains(t, logs, `"msg":"failed to revoke token"`)
	require.Contains(t, logs, `"token_id":"`+testTokenID.String()+`"`)
	require.Contains(t, logs, cause.Error())
}

func TestLogoutStorageError(t *testing.T) {
	cause := errors.New("connection refused")

	f := newFixture(t)
	f.expectWithDB()
	f.tokenRevoker.EXPECT().
		Upsert(gomock.Any(), testTokenID, testRevokedUntil).
		Return(cause)

	resp, err := f.usecase.Logout(context.Background(), testTokenID, testExpiresAt)
	require.ErrorIs(t, err, logout.ErrInternal)
	require.NotErrorIs(t, err, cause)
	require.Nil(t, resp)

	logs := f.logs(t)
	require.Contains(t, logs, `"level":"error"`)
	require.Contains(t, logs, `"msg":"failed to revoke token"`)
	require.Contains(t, logs, `"token_id":"`+testTokenID.String()+`"`)
	require.Contains(t, logs, cause.Error())
}

func TestLogoutDeadline(t *testing.T) {
	f := newFixture(t)
	f.expectWithDB()
	f.tokenRevoker.EXPECT().
		Upsert(gomock.Any(), testTokenID, testRevokedUntil).
		Return(context.DeadlineExceeded)

	f.logger.SetLevel(zapcore.DebugLevel)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	resp, err := f.usecase.Logout(ctx, testTokenID, testExpiresAt)
	require.ErrorIs(t, err, logout.ErrBusy)
	require.Nil(t, resp)
	logs := f.logs(t)
	require.NotContains(t, logs, `"level":"error"`)
	require.NotContains(t, logs, `"msg":"failed to revoke token"`)
}

func TestLogoutCanceled(t *testing.T) {
	f := newFixture(t)
	f.expectWithDB()
	f.tokenRevoker.EXPECT().
		Upsert(gomock.Any(), testTokenID, testRevokedUntil).
		Return(context.Canceled)

	f.logger.SetLevel(zapcore.DebugLevel)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	resp, err := f.usecase.Logout(ctx, testTokenID, testExpiresAt)
	require.ErrorIs(t, err, logout.ErrInternal)
	require.Nil(t, resp)
	logs := f.logs(t)
	require.NotContains(t, logs, `"level":"error"`)
	require.Contains(t, logs, `"level":"debug"`)
	require.Contains(t, logs, `"msg":"failed to revoke token"`)
	require.Contains(t, logs, `"token_id":"`+testTokenID.String()+`"`)
}
