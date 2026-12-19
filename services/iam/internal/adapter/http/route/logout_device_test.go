/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"syscall"
	"testing"
	"time"

	"xchat/services/iam/internal/adapter/http/claims"
	"xchat/services/iam/internal/adapter/http/rejection"
	"xchat/services/iam/internal/adapter/http/route/mocks"
	"xchat/services/iam/internal/application/device/logout"
	"xchat/services/iam/internal/domain/token"

	"xchat/pkg/httpx"
	"xchat/pkg/jwt"
	"xchat/pkg/log"
	"xchat/pkg/reject"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const testLogoutResultURL = "https://auth.example.com/v2/logout?client_id=client-1&returnTo=https%3A%2F%2Fapp.example.com"

func TestMapLogoutError(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name           string
		err            error
		wantStatus     int
		wantCode       string
		wantRetryAfter string
		wantUnexpected bool
	}{
		{
			name:           "busy",
			err:            logout.ErrBusy,
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "busy",
			wantRetryAfter: retryAfterBusySeconds,
		},
		{
			name:       "internal",
			err:        logout.ErrInternal,
			wantStatus: http.StatusInternalServerError,
			wantCode:   "internal_error",
		},
		{
			name:           "wrapped error is still mapped",
			err:            fmt.Errorf("logout: %w", logout.ErrBusy),
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "busy",
			wantRetryAfter: retryAfterBusySeconds,
		},
		{
			name:           "unknown error",
			err:            errors.New("driver: connection reset"),
			wantStatus:     http.StatusInternalServerError,
			wantCode:       "internal_error",
			wantUnexpected: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := mapLogoutError(test.err)
			require.Equal(t, test.wantStatus, got.status)
			require.Equal(t, test.wantCode, got.code)
			require.Equal(t, test.wantRetryAfter, got.retryAfter)
			require.Equal(t, test.wantUnexpected, got.unexpected)
			require.NotContains(t, got.description, "driver")
		})
	}
}

type logoutFixture struct {
	engine     *gin.Engine
	usecase    *mocks.MockLogoutUsecase
	rejections *reject.Stats[rejection.Reason]
	logger     *log.Logger
	logPath    string
}

func newLogoutFixture(
	t *testing.T,
	tokenClaims *jwt.ExtClaims[claims.Info],
) *logoutFixture {
	t.Helper()
	return newLogoutFixtureWithTimeout(t, testUsecaseTimeout, tokenClaims)
}

func newLogoutFixtureWithTimeout(
	t *testing.T,
	timeout time.Duration,
	tokenClaims *jwt.ExtClaims[claims.Info],
	middleware ...gin.HandlerFunc,
) *logoutFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)

	usecase := mocks.NewMockLogoutUsecase(gomock.NewController(t))
	logger, rejections, logPath := newTestDepsWithLog(t)
	handler := NewLogoutHandler(usecase, timeout, logger, rejections)

	engine := gin.New()
	group := engine.Group("/api")
	group.Use(func(c *gin.Context) {
		if tokenClaims != nil {
			httpx.SetClaims(c, tokenClaims)
		}
		c.Next()
	})
	group.Use(middleware...)
	handler.Mount(group)

	return &logoutFixture{
		engine:     engine,
		usecase:    usecase,
		rejections: rejections,
		logger:     logger,
		logPath:    logPath,
	}
}

func (f *logoutFixture) post() *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "/api/device/logout", nil)
	recorder := httptest.NewRecorder()
	f.engine.ServeHTTP(recorder, request)
	return recorder
}

func (f *logoutFixture) log(t *testing.T) string {
	t.Helper()

	require.NoError(t, f.logger.Sync())
	raw, err := os.ReadFile(f.logPath)
	require.NoError(t, err)
	return string(raw)
}

func (f *logoutFixture) requireRejections(t *testing.T, want map[rejection.Reason]uint64) {
	t.Helper()

	for _, reason := range []rejection.Reason{
		rejection.AuthHeader,
		rejection.AuthToken,
		rejection.RequestBody,
		rejection.ResponseWrite,
		rejection.IssueTicketRateLimit,
		rejection.IssueTicketRateLimitCapacity,
	} {
		require.EqualValues(t, want[reason], f.rejections.Count(reason), "reason %d", reason)
	}
}

func TestLogoutSuccess(t *testing.T) {
	f := newLogoutFixture(t, testToken(testUserIDText))
	f.usecase.EXPECT().
		Logout(gomock.Any(), testTokenID, testTokenExpiresAt).
		Return(&logout.Response{LogoutURL: testLogoutResultURL}, nil)

	recorder := f.post()

	require.Equal(t, http.StatusOK, recorder.Code)
	require.JSONEq(t, `{"logout_url":"`+testLogoutResultURL+`"}`, recorder.Body.String())
	require.Equal(t, httpx.ContentTypeJSON, recorder.Header().Get("Content-Type"))
	f.requireRejections(t, nil)
}

func TestLogoutRejectsInvalidClaims(t *testing.T) {
	for _, test := range []struct {
		name   string
		claims *jwt.ExtClaims[claims.Info]
	}{
		{
			name: "no claims",
		},
		{
			name:   "empty token ID",
			claims: testTokenWithTokenID(""),
		},
		{
			name:   "invalid token ID",
			claims: testTokenWithTokenID("auth0|42"),
		},
		{
			name:   "invalid user ID",
			claims: testToken("auth0|42"),
		},
		{
			name:   "empty subject",
			claims: testTokenWithSubject(testUserIDText, ""),
		},
		{
			name:   "missing expiry",
			claims: testTokenWithoutExpiry(),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The fixture has no expected call. The mock fails the test if the
			// handler calls the use case for this request.
			f := newLogoutFixture(t, test.claims)

			recorder := f.post()

			require.Equal(t, http.StatusUnauthorized, recorder.Code)
			require.JSONEq(
				t,
				`{"error":"invalid_token","error_description":"failed to verify token"}`,
				recorder.Body.String(),
			)
			f.requireRejections(t, map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			})
		})
	}
}

func TestLogoutUsecaseErrors(t *testing.T) {
	for _, test := range []struct {
		name           string
		err            error
		wantStatus     int
		wantJSON       string
		wantRetryAfter string
	}{
		{
			name:           "busy",
			err:            logout.ErrBusy,
			wantStatus:     http.StatusServiceUnavailable,
			wantJSON:       `{"error":"busy","error_description":"retry again"}`,
			wantRetryAfter: retryAfterBusySeconds,
		},
		{
			name:       "internal",
			err:        logout.ErrInternal,
			wantStatus: http.StatusInternalServerError,
			wantJSON:   `{"error":"internal_error","error_description":"internal error"}`,
		},
		{
			name:       "unknown error does not leak its text",
			err:        errors.New("driver: connection reset"),
			wantStatus: http.StatusInternalServerError,
			wantJSON:   `{"error":"internal_error","error_description":"internal error"}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newLogoutFixture(t, testToken(testUserIDText))
			f.usecase.EXPECT().
				Logout(gomock.Any(), testTokenID, testTokenExpiresAt).
				Return(nil, test.err)

			recorder := f.post()

			require.Equal(t, test.wantStatus, recorder.Code)
			require.JSONEq(t, test.wantJSON, recorder.Body.String())
			require.Equal(t, test.wantRetryAfter, recorder.Header().Get("Retry-After"))
			f.requireRejections(t, nil)
			require.NotContains(t, recorder.Body.String(), "driver")
		})
	}
}

func TestLogoutUsecaseDeadline(t *testing.T) {
	for _, test := range []struct {
		name         string
		timeout      time.Duration
		wantDeadline bool
	}{
		{
			name:         "positive timeout sets a deadline",
			timeout:      testUsecaseTimeout,
			wantDeadline: true,
		},
		{
			name:         "negative timeout disables the deadline",
			timeout:      -time.Second,
			wantDeadline: false,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newLogoutFixtureWithTimeout(t, test.timeout, testToken(testUserIDText))

			var usecaseCtx context.Context
			f.usecase.EXPECT().
				Logout(gomock.Any(), testTokenID, testTokenExpiresAt).
				DoAndReturn(func(ctx context.Context, _ token.ID, _ time.Time) (*logout.Response, error) {
					usecaseCtx = ctx
					deadline, hasDeadline := ctx.Deadline()
					require.Equal(t, test.wantDeadline, hasDeadline)
					if test.wantDeadline {
						remaining := time.Until(deadline)
						require.Positive(t, remaining)
						require.LessOrEqual(t, remaining, test.timeout)
					}
					return nil, logout.ErrBusy
				})

			recorder := f.post()

			require.Equal(t, http.StatusServiceUnavailable, recorder.Code)
			require.NotNil(t, usecaseCtx)
			if test.wantDeadline {
				require.ErrorIs(t, usecaseCtx.Err(), context.Canceled, "the handler must cancel the context")
			}
		})
	}
}

func TestLogoutNilResponse(t *testing.T) {
	f := newLogoutFixture(t, testToken(testUserIDText))
	f.usecase.EXPECT().
		Logout(gomock.Any(), testTokenID, testTokenExpiresAt).
		Return(nil, nil)

	recorder := f.post()

	require.Equal(t, http.StatusInternalServerError, recorder.Code)
	require.JSONEq(
		t,
		`{"error":"internal_error","error_description":"internal error"}`,
		recorder.Body.String(),
	)
	require.Contains(t, f.log(t), "logout returned no response")
}

func TestLogoutResponseWriteFailure(t *testing.T) {
	for _, test := range []struct {
		name           string
		err            error
		wantRejections map[rejection.Reason]uint64
		wantLog        string
		wantNoLog      string
	}{
		{
			name: "client reset the connection",
			err:  &net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.ECONNRESET)},
			wantRejections: map[rejection.Reason]uint64{
				rejection.ResponseWrite: 1,
			},
			wantNoLog: "failed to respond to logout",
		},
		{
			name:      "write failed for another reason",
			err:       errors.New("disk full"),
			wantLog:   "failed to respond to logout",
			wantNoLog: "client left",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newLogoutFixtureWithTimeout(
				t,
				testUsecaseTimeout,
				testToken(testUserIDText),
				failWrites(test.err),
			)
			f.usecase.EXPECT().
				Logout(gomock.Any(), testTokenID, testTokenExpiresAt).
				Return(&logout.Response{LogoutURL: testLogoutResultURL}, nil)

			f.post()

			f.requireRejections(t, test.wantRejections)
			logged := f.log(t)
			if test.wantLog != "" {
				require.Contains(t, logged, test.wantLog)
				require.Contains(t, logged, `"user_id":"`+testUserIDText+`"`)
			}
			require.NotContains(t, logged, test.wantNoLog)
		})
	}
}
