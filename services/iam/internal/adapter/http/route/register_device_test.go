/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	nethttp "net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"xchat/services/iam/internal/adapter/http/claims"
	"xchat/services/iam/internal/adapter/http/rejection"
	"xchat/services/iam/internal/adapter/http/route/mocks"
	"xchat/services/iam/internal/application/device/register"

	"xchat/pkg/httpx"
	"xchat/pkg/jwt"
	"xchat/pkg/log"
	slicepool "xchat/pkg/pool/slice"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestMapRegisterDeviceError(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name           string
		err            error
		wantStatus     int
		wantCode       string
		wantRejection  bool
		wantUnexpected bool
		wantRetryAfter string
	}{
		{
			name:          "invalid request",
			err:           register.ErrRequestInvalid,
			wantStatus:    nethttp.StatusBadRequest,
			wantCode:      "invalid_request",
			wantRejection: true,
		},
		{
			name:       "user locked",
			err:        register.ErrUserLocked,
			wantStatus: nethttp.StatusForbidden,
			wantCode:   "user_locked",
		},
		{
			name:       "max devices",
			err:        register.ErrUserReachMaxDevices,
			wantStatus: nethttp.StatusForbidden,
			wantCode:   "max_devices_reached",
		},
		{
			name:       "user exists",
			err:        register.ErrUserExists,
			wantStatus: nethttp.StatusConflict,
			wantCode:   "user_exists",
		},
		{
			name:       "phone exists",
			err:        register.ErrPhoneExists,
			wantStatus: nethttp.StatusConflict,
			wantCode:   "phone_exists",
		},
		{
			name:       "device exists",
			err:        register.ErrDeviceExists,
			wantStatus: nethttp.StatusConflict,
			wantCode:   "device_exists",
		},
		{
			name:           "busy",
			err:            register.ErrBusy,
			wantStatus:     nethttp.StatusServiceUnavailable,
			wantCode:       "busy",
			wantRetryAfter: retryAfterBusySeconds,
		},
		{
			name:       "internal",
			err:        register.ErrInternal,
			wantStatus: nethttp.StatusInternalServerError,
			wantCode:   "internal_error",
		},
		{
			name:       "wrapped error is still mapped",
			err:        fmt.Errorf("register: %w", register.ErrUserLocked),
			wantStatus: nethttp.StatusForbidden,
			wantCode:   "user_locked",
		},
		{
			name:           "unknown error",
			err:            errors.New("driver: connection reset"),
			wantStatus:     nethttp.StatusInternalServerError,
			wantCode:       "internal_error",
			wantUnexpected: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := mapRegisterDeviceError(test.err)
			require.Equal(t, test.wantStatus, got.status)
			require.Equal(t, test.wantCode, got.code)
			require.Equal(t, test.wantRejection, got.reason != nil)
			require.Equal(t, test.wantUnexpected, got.unexpected)
			require.Equal(t, test.wantRetryAfter, got.retryAfter)

			// The response must not leak the text of an unknown error.
			require.NotContains(t, got.description, "driver")
		})
	}
}

// validRegisterDeviceBody is a request body with every field set. The phone
// hash is not in the body. It comes from the claims of the token.
const validRegisterDeviceBody = `{
	"username": "alice",
	"password": "cGFzc3dvcmQ=",
	"device_name": "iPhone 15 iOS 18",
	"device_identity_pub": "aWRlbnRpdHk=",
	"device_peer_pub": "cGVlcg=="
}`

// registerDeviceFixture is a handler that runs behind a middleware, which sets
// the claims as authenticate does.
type registerDeviceFixture struct {
	engine     *gin.Engine
	handler    *RegisterDeviceHandler
	usecase    *mocks.MockDeviceRegisterer
	rejections interface{ Count(rejection.Reason) uint64 }
	logger     *log.Logger
	logPath    string
}

// newRegisterDeviceFixture makes the fixture with testUsecaseTimeout. Each
// middleware runs after the one that sets the claims, and before the handler.
func newRegisterDeviceFixture(
	t *testing.T,
	claims *jwt.ExtClaims[claims.Info],
	middleware ...gin.HandlerFunc,
) *registerDeviceFixture {
	t.Helper()
	return newRegisterDeviceFixtureWithTimeout(t, testUsecaseTimeout, claims, middleware...)
}

// newRegisterDeviceFixtureWithTimeout makes the fixture with timeout as the
// deadline of the use case.
func newRegisterDeviceFixtureWithTimeout(
	t *testing.T,
	timeout time.Duration,
	claims *jwt.ExtClaims[claims.Info],
	middleware ...gin.HandlerFunc,
) *registerDeviceFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)

	usecase := mocks.NewMockDeviceRegisterer(gomock.NewController(t))
	logger, rejections, logPath := newTestDepsWithLog(t)
	handler := NewRegisterDeviceHandler(usecase, timeout, logger, rejections)

	engine := gin.New()
	group := engine.Group("/api")
	group.Use(func(c *gin.Context) {
		if claims != nil {
			httpx.SetClaims(c, claims)
		}
		c.Next()
	})
	group.Use(middleware...)
	handler.Mount(group)

	return &registerDeviceFixture{
		engine:     engine,
		handler:    handler,
		usecase:    usecase,
		rejections: rejections,
		logger:     logger,
		logPath:    logPath,
	}
}

// testIdentity is the identity that the handler must give to the use case for
// testToken(testUserIDText): the user ID, the "sub" claim, and the phone hash of
// the token.
var testIdentity = register.Identity{
	UserID:     testUserID,
	ExternalID: testSubject,
	PhoneHash:  testPhoneHash,
}

// expectRegister sets the call that the use case must receive for the valid
// body of the tests. The identity must be testIdentity. The call returns resp
// and err. check can inspect the request. It runs before the handler clears the
// buffers of the request.
func (f *registerDeviceFixture) expectRegister(
	check func(req *register.Request),
	resp *register.Response,
	err error,
) {
	f.usecase.
		EXPECT().
		Register(
			gomock.Not(gomock.Nil()),
			&testIdentity,
			gomock.Any(),
		).
		DoAndReturn(func(_ context.Context, _ *register.Identity, req *register.Request) (*register.Response, error) {
			if check != nil {
				check(req)
			}
			return resp, err
		})
}

// requireValidRegisterDeviceRequest checks that req has each field of
// validRegisterDeviceBody.
func requireValidRegisterDeviceRequest(t *testing.T, req *register.Request) {
	t.Helper()

	require.Equal(t, "alice", req.Username)
	require.Equal(t, []byte("password"), req.Password)
	require.Equal(t, "iPhone 15 iOS 18", req.DeviceName)
	require.Equal(t, []byte("identity"), req.DeviceIdentityPub)
	require.Equal(t, []byte("peer"), req.DevicePeerPub)
}

// log gives the text that the logger wrote.
func (f *registerDeviceFixture) log(t *testing.T) string {
	t.Helper()

	require.NoError(t, f.logger.Sync())
	raw, err := os.ReadFile(f.logPath)
	require.NoError(t, err)
	return string(raw)
}

func (f *registerDeviceFixture) post(body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(nethttp.MethodPost, "/api/device/register", strings.NewReader(body))
	recorder := httptest.NewRecorder()
	f.engine.ServeHTTP(recorder, request)
	return recorder
}

func (f *registerDeviceFixture) requireRejections(t *testing.T, want map[rejection.Reason]uint64) {
	t.Helper()

	for _, reason := range []rejection.Reason{
		rejection.AuthHeader,
		rejection.AuthToken,
		rejection.RequestBody,
		rejection.ResponseWrite,
	} {
		require.EqualValues(t, want[reason], f.rejections.Count(reason), "reason %d", reason)
	}
}

func TestRegisterDeviceSuccess(t *testing.T) {
	f := newRegisterDeviceFixture(t, testToken(testUserIDText))
	f.expectRegister(
		func(req *register.Request) { requireValidRegisterDeviceRequest(t, req) },
		&register.Response{DeviceID: "dev-1"},
		nil,
	)

	recorder := f.post(validRegisterDeviceBody)

	require.Equal(t, nethttp.StatusCreated, recorder.Code)
	require.JSONEq(t, `{"device_id":"dev-1"}`, recorder.Body.String())
	require.Equal(t, httpx.ContentTypeJSON, recorder.Header().Get("Content-Type"))
	require.Equal(t, fmt.Sprint(recorder.Body.Len()), recorder.Header().Get("Content-Length"))

	f.requireRejections(t, nil)
}

// TestRegisterDeviceAcceptsLargestValidBody checks that the body limit accepts
// the largest valid request. Each field has its maximum length, and the JSON
// encoder escapes each byte of device_name, as encoding/json of Go does for <.
func TestRegisterDeviceAcceptsLargestValidBody(t *testing.T) {
	username := strings.Repeat("a", 64)
	deviceName := strings.Repeat("<", 128)
	// The standard base64 form of 32 bytes.
	key := strings.Repeat("A", 43) + "="

	body := `{"username":"` + username +
		`","password":"` + key +
		`","device_name":"` + strings.Repeat(`\u003c`, len(deviceName)) +
		`","device_peer_pub":"` + key +
		`","device_identity_pub":"` + key + `"}`
	require.Len(t, body, 1056)

	f := newRegisterDeviceFixture(t, testToken(testUserIDText))
	f.expectRegister(
		func(req *register.Request) {
			require.Equal(t, username, req.Username)
			require.Equal(t, deviceName, req.DeviceName)
		},
		&register.Response{DeviceID: "dev-1"},
		nil,
	)

	recorder := f.post(body)

	require.Equal(t, nethttp.StatusCreated, recorder.Code)
	f.requireRejections(t, nil)
}

// TestRegisterDeviceAcceptsBodyAtLimit checks the boundary of the body limit. A
// body of exactly maxRegisterDeviceBodyBytes bytes is valid. The trailing spaces
// are valid JSON white space.
func TestRegisterDeviceAcceptsBodyAtLimit(t *testing.T) {
	body := validRegisterDeviceBody +
		strings.Repeat(" ", maxRegisterDeviceBodyBytes-len(validRegisterDeviceBody))
	require.Len(t, body, maxRegisterDeviceBodyBytes)

	f := newRegisterDeviceFixture(t, testToken(testUserIDText))
	f.expectRegister(
		func(req *register.Request) { requireValidRegisterDeviceRequest(t, req) },
		&register.Response{DeviceID: "dev-1"},
		nil,
	)

	recorder := f.post(body)

	require.Equal(t, nethttp.StatusCreated, recorder.Code)
	f.requireRejections(t, nil)
}

// TestRegisterDeviceReadsBodyInParts checks that the handler reads a body that
// the reader returns one byte at a time. A network body can arrive in parts.
func TestRegisterDeviceReadsBodyInParts(t *testing.T) {
	f := newRegisterDeviceFixture(t, testToken(testUserIDText))
	f.expectRegister(
		func(req *register.Request) { requireValidRegisterDeviceRequest(t, req) },
		&register.Response{DeviceID: "dev-1"},
		nil,
	)

	request := httptest.NewRequest(
		nethttp.MethodPost,
		"/api/device/register",
		iotest.OneByteReader(strings.NewReader(validRegisterDeviceBody)),
	)
	recorder := httptest.NewRecorder()
	f.engine.ServeHTTP(recorder, request)

	require.Equal(t, nethttp.StatusCreated, recorder.Code)
	f.requireRejections(t, nil)
}

// TestRegisterDeviceRejectsBodyReadError checks that a failed read of the body
// gives 400, and that the response does not contain the text of the error. The
// use case has no expectation, so a call to it fails the test.
func TestRegisterDeviceRejectsBodyReadError(t *testing.T) {
	f := newRegisterDeviceFixture(t, testToken(testUserIDText))

	request := httptest.NewRequest(
		nethttp.MethodPost,
		"/api/device/register",
		io.MultiReader(
			strings.NewReader(`{"username":"alice"`),
			iotest.ErrReader(errors.New("connection reset")),
		),
	)
	recorder := httptest.NewRecorder()
	f.engine.ServeHTTP(recorder, request)

	require.Equal(t, nethttp.StatusBadRequest, recorder.Code)
	require.JSONEq(
		t,
		`{"error":"invalid_request_body","error_description":"invalid request body"}`,
		recorder.Body.String(),
	)
	f.requireRejections(t, map[rejection.Reason]uint64{
		rejection.RequestBody: 1,
	})
}

// TestRegisterDeviceIgnoresPhoneInBody checks that the handler takes the phone
// hash from the claims only. A client must not choose the phone hash.
// expectRegister requires the phone hash of testToken.
func TestRegisterDeviceIgnoresPhoneInBody(t *testing.T) {
	f := newRegisterDeviceFixture(t, testToken(testUserIDText))
	f.expectRegister(nil, &register.Response{DeviceID: "dev-1"}, nil)

	recorder := f.post(`{
		"username": "alice",
		"password": "cGFzc3dvcmQ=",
		"phone_hash": "AAAAAAAAAAAAAAAAAAAAAA==",
		"phone_tail": 1,
		"device_name": "iPhone 15 iOS 18",
		"device_identity_pub": "aWRlbnRpdHk=",
		"device_peer_pub": "cGVlcg=="
	}`)

	require.Equal(t, nethttp.StatusCreated, recorder.Code)
	f.requireRejections(t, nil)
}

func TestRegisterDeviceRejectsRequest(t *testing.T) {
	for _, test := range []struct {
		name           string
		claims         *jwt.ExtClaims[claims.Info]
		body           string
		wantStatus     int
		wantJSON       string
		wantRejections map[rejection.Reason]uint64
	}{
		{
			name:       "no claims",
			claims:     nil,
			body:       validRegisterDeviceBody,
			wantStatus: nethttp.StatusUnauthorized,
			wantJSON:   `{"error":"invalid_token","error_description":"failed to verify token"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			},
		},
		{
			// The token has a subject. Thus, only the empty user ID rejects it.
			name:       "empty user id",
			claims:     testTokenWithSubject("", testSubject),
			body:       validRegisterDeviceBody,
			wantStatus: nethttp.StatusUnauthorized,
			wantJSON:   `{"error":"invalid_token","error_description":"failed to verify token"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			},
		},
		{
			// The token has a valid user ID. Thus, only the empty subject rejects
			// it. The handler needs the "sub" claim as the external ID of the user.
			name:       "empty subject",
			claims:     testTokenWithSubject(testUserIDText, ""),
			body:       validRegisterDeviceBody,
			wantStatus: nethttp.StatusUnauthorized,
			wantJSON:   `{"error":"invalid_token","error_description":"failed to verify token"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			},
		},
		{
			// The token has a valid user ID and subject. Thus, only the empty
			// token ID rejects it.
			name:       "empty token id",
			claims:     testTokenWithTokenID(""),
			body:       validRegisterDeviceBody,
			wantStatus: nethttp.StatusUnauthorized,
			wantJSON:   `{"error":"invalid_token","error_description":"failed to verify token"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			},
		},
		{
			name:       "token id is a UUIDv7",
			claims:     testTokenWithTokenID(testUserIDText),
			body:       validRegisterDeviceBody,
			wantStatus: nethttp.StatusUnauthorized,
			wantJSON:   `{"error":"invalid_token","error_description":"failed to verify token"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			},
		},
		{
			name:       "user id is not a UUID",
			claims:     testToken("auth0|42"),
			body:       validRegisterDeviceBody,
			wantStatus: nethttp.StatusUnauthorized,
			wantJSON:   `{"error":"invalid_token","error_description":"failed to verify token"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			},
		},
		{
			// IAM used Snowflake IDs before UUIDv7. A token with the old ID
			// must not pass.
			name:       "user id is a Snowflake ID",
			claims:     testToken("123456789012345678"),
			body:       validRegisterDeviceBody,
			wantStatus: nethttp.StatusUnauthorized,
			wantJSON:   `{"error":"invalid_token","error_description":"failed to verify token"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			},
		},
		{
			name:       "user id is the nil UUID",
			claims:     testToken("00000000-0000-0000-0000-000000000000"),
			body:       validRegisterDeviceBody,
			wantStatus: nethttp.StatusUnauthorized,
			wantJSON:   `{"error":"invalid_token","error_description":"failed to verify token"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			},
		},
		{
			// The token has a valid user ID and subject. Thus only the missing
			// phone hash rejects it. This is an error of the token, so the
			// response is 401 and the rejection is a token rejection.
			name:       "no phone hash",
			claims:     testTokenWithPhoneHash(testUserIDText, nil),
			body:       validRegisterDeviceBody,
			wantStatus: nethttp.StatusUnauthorized,
			wantJSON:   `{"error":"invalid_token","error_description":"failed to verify token"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			},
		},
		{
			name:       "empty phone hash",
			claims:     testTokenWithPhoneHash(testUserIDText, []byte{}),
			body:       validRegisterDeviceBody,
			wantStatus: nethttp.StatusUnauthorized,
			wantJSON:   `{"error":"invalid_token","error_description":"failed to verify token"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			},
		},
		{
			// The handler checks the token before it reads the body. A body that
			// is not valid does not change the result.
			name:       "no phone hash and malformed json",
			claims:     testTokenWithPhoneHash(testUserIDText, nil),
			body:       `{"username":`,
			wantStatus: nethttp.StatusUnauthorized,
			wantJSON:   `{"error":"invalid_token","error_description":"failed to verify token"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.AuthToken: 1,
			},
		},
		{
			name:       "malformed json",
			claims:     testToken(testUserIDText),
			body:       `{"username":`,
			wantStatus: nethttp.StatusBadRequest,
			wantJSON:   `{"error":"invalid_request_body","error_description":"invalid request body"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.RequestBody: 1,
			},
		},
		{
			name:       "body is too large",
			claims:     testToken(testUserIDText),
			body:       `{"username":"` + strings.Repeat("a", maxRegisterDeviceBodyBytes) + `"}`,
			wantStatus: nethttp.StatusRequestEntityTooLarge,
			wantJSON:   `{"error":"request_too_large","error_description":"request body is too large"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.RequestBody: 1,
			},
		},
		{
			// The smallest body that is too large. The trailing spaces are valid
			// JSON white space, so only the size rejects the body.
			name:   "body is one byte over the limit",
			claims: testToken(testUserIDText),
			body: validRegisterDeviceBody +
				strings.Repeat(" ", maxRegisterDeviceBodyBytes+1-len(validRegisterDeviceBody)),
			wantStatus: nethttp.StatusRequestEntityTooLarge,
			wantJSON:   `{"error":"request_too_large","error_description":"request body is too large"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.RequestBody: 1,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The fixture has no expected call. The mock fails the test if the
			// handler calls the use case for this request.
			f := newRegisterDeviceFixture(t, test.claims)

			recorder := f.post(test.body)

			require.Equal(t, test.wantStatus, recorder.Code)
			require.JSONEq(t, test.wantJSON, recorder.Body.String())
			f.requireRejections(t, test.wantRejections)
		})
	}
}

func TestRegisterDeviceUsecaseErrors(t *testing.T) {
	for _, test := range []struct {
		name           string
		err            error
		wantStatus     int
		wantJSON       string
		wantRetryAfter string
		wantRejections map[rejection.Reason]uint64
	}{
		{
			name:       "invalid request",
			err:        register.ErrRequestInvalid,
			wantStatus: nethttp.StatusBadRequest,
			wantJSON:   `{"error":"invalid_request","error_description":"invalid client request"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.RequestBody: 1,
			},
		},
		{
			// The use case wraps the cause of a key that is not valid. The
			// response does not contain the text of the cause.
			name:       "invalid key wraps its cause",
			err:        fmt.Errorf("%w: %w", register.ErrRequestInvalid, errors.New("invalid identity public key")),
			wantStatus: nethttp.StatusBadRequest,
			wantJSON:   `{"error":"invalid_request","error_description":"invalid client request"}`,
			wantRejections: map[rejection.Reason]uint64{
				rejection.RequestBody: 1,
			},
		},
		{
			name:       "user locked",
			err:        register.ErrUserLocked,
			wantStatus: nethttp.StatusForbidden,
			wantJSON:   `{"error":"user_locked","error_description":"user is locked"}`,
		},
		{
			name:           "busy",
			err:            register.ErrBusy,
			wantStatus:     nethttp.StatusServiceUnavailable,
			wantJSON:       `{"error":"busy","error_description":"retry again"}`,
			wantRetryAfter: retryAfterBusySeconds,
		},
		{
			name:       "unknown error does not leak its text",
			err:        errors.New("driver: connection reset"),
			wantStatus: nethttp.StatusInternalServerError,
			wantJSON:   `{"error":"internal_error","error_description":"internal error"}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterDeviceFixture(t, testToken(testUserIDText))
			f.expectRegister(nil, nil, test.err)

			recorder := f.post(validRegisterDeviceBody)

			require.Equal(t, test.wantStatus, recorder.Code)
			require.JSONEq(t, test.wantJSON, recorder.Body.String())
			require.Equal(t, test.wantRetryAfter, recorder.Header().Get("Retry-After"))
			f.requireRejections(t, test.wantRejections)
		})
	}
}

// failingWriter is a gin response writer whose body write fails.
type failingWriter struct {
	gin.ResponseWriter
	err error
}

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func failWrites(err error) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Writer = failingWriter{ResponseWriter: c.Writer, err: err}
		c.Next()
	}
}

// TestRegisterDeviceClearsBuffersAfterDecodeFailure checks that the handler
// clears the buffers of the request when the decoding fails part of the way.
// The body has a valid password, and then a device name that is not a string.
// The decoder fills the password buffer before it reports the error. The use
// case has no expectation, so a call to it fails the test.
func TestRegisterDeviceClearsBuffersAfterDecodeFailure(t *testing.T) {
	f := newRegisterDeviceFixture(t, testToken(testUserIDText))

	var cleared [][]byte
	f.handler.clearBuffer = func(buf []byte) {
		cleared = append(cleared, bytes.Clone(buf))
		slicepool.PutZeroed(buf)
	}

	recorder := f.post(`{"password": "cGFzc3dvcmQ=", "device_name": 5}`)

	require.Equal(t, nethttp.StatusBadRequest, recorder.Code)
	require.JSONEq(
		t,
		`{"error":"invalid_request_body","error_description":"invalid request body"}`,
		recorder.Body.String(),
	)
	require.Contains(t, cleared, []byte("password"), "the handler must clear the password that the decoder filled")
	f.requireRejections(t, map[rejection.Reason]uint64{
		rejection.RequestBody: 1,
	})
}

// TestRegisterDeviceNilResponse checks that the handler gives 500 and does not
// panic when the use case returns no response and no error.
func TestRegisterDeviceNilResponse(t *testing.T) {
	f := newRegisterDeviceFixture(t, testToken(testUserIDText))
	f.expectRegister(nil, nil, nil)

	recorder := f.post(validRegisterDeviceBody)

	require.Equal(t, nethttp.StatusInternalServerError, recorder.Code)
	require.JSONEq(
		t,
		`{"error":"internal_error","error_description":"internal error"}`,
		recorder.Body.String(),
	)
	require.Contains(t, f.log(t), "register device returned no response")
	f.requireRejections(t, nil)
}

func TestRegisterDeviceResponseWriteFailure(t *testing.T) {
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
			wantLog:   `"msg":"client left before the response of register device"`,
			wantNoLog: `failed to respond to register device`,
		},
		{
			name: "broken pipe",
			err:  syscall.EPIPE,
			wantRejections: map[rejection.Reason]uint64{
				rejection.ResponseWrite: 1,
			},
			wantLog:   `"device_id":"dev-1"`,
			wantNoLog: `failed to respond to register device`,
		},
		{
			name:      "write fails for another reason",
			err:       errors.New("disk on fire"),
			wantLog:   `"msg":"failed to respond to register device"`,
			wantNoLog: `client left before`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterDeviceFixture(t, testToken(testUserIDText), failWrites(test.err))
			f.expectRegister(nil, &register.Response{DeviceID: "dev-1"}, nil)

			f.post(validRegisterDeviceBody)

			f.requireRejections(t, test.wantRejections)

			logged := f.log(t)
			require.Contains(t, logged, test.wantLog)
			require.NotContains(t, logged, test.wantNoLog)
			require.Contains(t, logged, `"user_id":"`+testUserIDText+`"`)
		})
	}
}

// TestRegisterDeviceUsecaseDeadline checks that the use case gets a context
// with the deadline of the handler. The handler must cancel the context after
// the use case returns.
func TestRegisterDeviceUsecaseDeadline(t *testing.T) {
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
			f := newRegisterDeviceFixtureWithTimeout(t, test.timeout, testToken(testUserIDText))

			var usecaseCtx context.Context
			f.usecase.
				EXPECT().
				Register(
					gomock.Any(),
					&testIdentity,
					gomock.Any(),
				).
				DoAndReturn(func(ctx context.Context, _ *register.Identity, _ *register.Request) (*register.Response, error) {
					usecaseCtx = ctx
					deadline, hasDeadline := ctx.Deadline()
					require.Equal(t, test.wantDeadline, hasDeadline)
					if test.wantDeadline {
						remaining := time.Until(deadline)
						require.Positive(t, remaining)
						require.LessOrEqual(t, remaining, test.timeout)
					}
					return nil, register.ErrBusy
				})

			recorder := f.post(validRegisterDeviceBody)

			require.Equal(t, nethttp.StatusServiceUnavailable, recorder.Code)
			require.Equal(t, retryAfterBusySeconds, recorder.Header().Get("Retry-After"))
			require.NotNil(t, usecaseCtx)
			if test.wantDeadline {
				require.ErrorIs(t, usecaseCtx.Err(), context.Canceled, "the handler must cancel the context")
			}
		})
	}
}
