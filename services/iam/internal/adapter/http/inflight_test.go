/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package http

import (
	"context"
	nethttp "net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"xchat/services/iam/internal/adapter/http/claims"
	"xchat/services/iam/internal/adapter/http/rejection"

	"xchat/pkg/jwt"
	"xchat/pkg/reject"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestInFlightLimitAcquire(t *testing.T) {
	t.Run("free slot", func(t *testing.T) {
		limit := newInFlightLimit(2, time.Minute)
		require.NoError(t, limit.acquire(context.Background()))
		require.NoError(t, limit.acquire(context.Background()))
		require.Len(t, limit.slots, 2)

		limit.release()
		limit.release()
		require.Empty(t, limit.slots)
	})

	// The tests with a wait run in a synctest bubble. Its clock moves only
	// when each goroutine of the bubble waits, so the times are exact.
	t.Run("slot comes free during the wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			limit := newInFlightLimit(1, 10*time.Millisecond)
			require.NoError(t, limit.acquire(t.Context()))

			start := time.Now()
			result := make(chan error, 1)
			go func() {
				result <- limit.acquire(t.Context())
			}()
			synctest.Wait()
			time.Sleep(5 * time.Millisecond)
			limit.release()

			require.NoError(t, <-result)
			require.Equal(t, 5*time.Millisecond, time.Since(start))
			require.Len(t, limit.slots, 1)
		})
	})

	t.Run("no slot within the wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			limit := newInFlightLimit(1, 10*time.Millisecond)
			require.NoError(t, limit.acquire(t.Context()))

			start := time.Now()
			err := limit.acquire(t.Context())
			require.ErrorIs(t, err, errServerBusy)
			require.Equal(t, 10*time.Millisecond, time.Since(start))
			require.Len(t, limit.slots, 1)
		})
	})

	t.Run("no wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			limit := newInFlightLimit(1, -time.Millisecond)
			require.NoError(t, limit.acquire(t.Context()))

			start := time.Now()
			err := limit.acquire(t.Context())
			require.ErrorIs(t, err, errServerBusy)
			require.Zero(t, time.Since(start))
		})
	})

	t.Run("context ends during the wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			limit := newInFlightLimit(1, time.Minute)
			require.NoError(t, limit.acquire(t.Context()))

			ctx, cancel := context.WithCancel(t.Context())
			result := make(chan error, 1)
			go func() {
				result <- limit.acquire(ctx)
			}()
			synctest.Wait()
			cancel()

			require.ErrorIs(t, <-result, context.Canceled)
			require.Len(t, limit.slots, 1)
		})
	})
}

func TestNewServerRejectsInFlightWaitNotLessThanWriteTimeout(t *testing.T) {
	// The write timeout is zero, so NewServer must check the wait against the
	// default of 30s.
	config := testServerConfig()
	config.InFlightWait = 31 * time.Second

	logger, rejections := newTestDeps(t)
	_, err := NewServer(context.Background(), config, logger, rejections)
	require.EqualError(t, err, "HTTP_IN_FLIGHT_WAIT (31s) must be less than HTTP_WRITE_TIMEOUT (30s)")
}

func TestLimitInFlight(t *testing.T) {
	const token = "good-token"

	for _, tc := range []struct {
		name string
		// takenSlots is the number of slots that the test takes before the
		// request.
		takenSlots    int
		wait          time.Duration
		cancelRequest bool
		handler       gin.HandlerFunc
		wantStatus    int
		wantVerify    bool
		wantRejection uint64
	}{
		{
			name:       "free slot",
			wait:       time.Minute,
			wantStatus: nethttp.StatusOK,
			wantVerify: true,
		},
		{
			name:          "no slot within the wait",
			takenSlots:    2,
			wait:          time.Millisecond,
			wantStatus:    nethttp.StatusServiceUnavailable,
			wantRejection: 1,
		},
		{
			name:          "no wait",
			takenSlots:    2,
			wait:          -time.Millisecond,
			wantStatus:    nethttp.StatusServiceUnavailable,
			wantRejection: 1,
		},
		{
			// The context of the request already ended, and the wait is long.
			// Only the end of the context can stop the wait.
			name:          "client left during the wait",
			takenSlots:    2,
			wait:          time.Hour,
			cancelRequest: true,
			wantStatus:    nethttp.StatusServiceUnavailable,
		},
		{
			name: "handler panics",
			wait: time.Minute,
			handler: func(*gin.Context) {
				panic("handler failed")
			},
			wantStatus: nethttp.StatusInternalServerError,
			wantVerify: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := newMockAuth(t)
			if tc.wantVerify {
				auth.EXPECT().Verify(token).Return(&jwt.ExtClaims[claims.Info]{}, nil)
			} else {
				auth.EXPECT().Verify(gomock.Any()).Times(0)
			}

			var server *Server
			handler := tc.handler
			if handler == nil {
				handler = func(c *gin.Context) {
					// The request holds its slot while the route runs.
					require.Len(t, server.inFlight.slots, 1)
					c.Status(nethttp.StatusOK)
				}
			}
			server, rejections := newInFlightTestServer(t, auth, 2, tc.wait, handler)
			for range tc.takenSlots {
				server.inFlight.slots <- struct{}{}
			}

			request := httptest.NewRequest(nethttp.MethodGet, "/api/route", nil)
			request.Header.Set("Authorization", "Bearer "+token)
			if tc.cancelRequest {
				ctx, cancel := context.WithCancel(request.Context())
				cancel()
				request = request.WithContext(ctx)
			}
			recorder := httptest.NewRecorder()
			server.engine.ServeHTTP(recorder, request)

			require.Equal(t, tc.wantStatus, recorder.Code)
			require.Equal(t, tc.wantRejection, rejections.Count(rejection.InFlightLimit))
			// Each request gives back its slot. The slots of the test stay.
			require.Len(t, server.inFlight.slots, tc.takenSlots)
			if tc.wantStatus == nethttp.StatusServiceUnavailable {
				require.JSONEq(t, `{"error":"busy","error_description":"retry again"}`, recorder.Body.String())
				require.Equal(t, "1", recorder.Header().Get("Retry-After"))
				require.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestLimitInFlightSkipsHealthProbes(t *testing.T) {
	auth := newMockAuth(t)
	auth.EXPECT().Ready().Return(true)
	auth.EXPECT().Verify(gomock.Any()).Times(0)

	server, rejections := newInFlightTestServer(t, auth, 1, time.Millisecond, func(c *gin.Context) {
		c.Status(nethttp.StatusOK)
	})
	server.inFlight.slots <- struct{}{}

	for _, path := range []string{healthzPath, readyzPath} {
		recorder := httptest.NewRecorder()
		server.engine.ServeHTTP(recorder, httptest.NewRequest(nethttp.MethodGet, path, nil))
		require.Equal(t, nethttp.StatusNoContent, recorder.Code, path)
	}
	require.Zero(t, rejections.Count(rejection.InFlightLimit))
}

func TestLimitInFlightDisabled(t *testing.T) {
	auth := newMockAuth(t)
	auth.EXPECT().Verify("good-token").Return(&jwt.ExtClaims[claims.Info]{}, nil)

	server, _ := newInFlightTestServer(t, auth, -1, time.Millisecond, func(c *gin.Context) {
		c.Status(nethttp.StatusOK)
	})
	require.Nil(t, server.inFlight)

	request := httptest.NewRequest(nethttp.MethodGet, "/api/route", nil)
	request.Header.Set("Authorization", "Bearer good-token")
	recorder := httptest.NewRecorder()
	server.engine.ServeHTTP(recorder, request)
	require.Equal(t, nethttp.StatusOK, recorder.Code)
}

// BenchmarkInFlightLimit measures acquire and release on the path without a
// wait, which each request of the /api group takes.
func BenchmarkInFlightLimit(b *testing.B) {
	limit := newInFlightLimit(defaultMaxInFlightRequests, defaultInFlightWait)
	ctx := context.Background()

	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			err := limit.acquire(ctx)
			if err != nil {
				b.Error(err)
				return
			}
			limit.release()
		}
	})
}

// routeMounter mounts one handler on GET /route.
type routeMounter struct {
	handler gin.HandlerFunc
}

func (m routeMounter) Mount(group *gin.RouterGroup) {
	group.GET("/route", m.handler)
}

// newInFlightTestServer makes a server with an in-flight limit of maxRequests
// slots and one route that runs handler.
func newInFlightTestServer(
	t *testing.T,
	auth jwt.Auth[claims.Info],
	maxRequests int,
	wait time.Duration,
	handler gin.HandlerFunc,
) (*Server, *reject.Stats[rejection.Reason]) {
	t.Helper()

	config := testServerConfig()
	config.MaxInFlightRequests = maxRequests
	config.InFlightWait = wait

	logger, rejections := newTestDeps(t)
	server, err := buildServer(config, auth, logger, rejections, routeMounter{handler: handler})
	require.NoError(t, err)
	return server, rejections
}
