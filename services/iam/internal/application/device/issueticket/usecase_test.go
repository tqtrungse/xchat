/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

// The test is in an external package. The mocks import issue_ticket, so an
// internal test package forms an import cycle.
package issueticket_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"xchat/services/iam/internal/application/device/issueticket"
	issueticketmocks "xchat/services/iam/internal/application/device/issueticket/mocks"
	"xchat/services/iam/internal/domain/device"
	"xchat/services/iam/internal/domain/token"
	"xchat/services/iam/internal/domain/user"
	"xchat/services/internal/shared/crypto"
	"xchat/services/internal/shared/hub"
	"xchat/services/internal/shared/ticket"

	"xchat/pkg/database/sql"
	sqlmocks "xchat/pkg/database/sql/mocks"
	"xchat/pkg/log"
	"xchat/pkg/log/logtest"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const testDeviceID = device.ID(21)

var (
	// testTokenID is the ID of the access token in the tests.
	testTokenID = mustParseTokenID("f47ac10b-58cc-4372-a567-0e02b2c3d479")

	// testUserID is the user of the device in the tests.
	testUserID = mustParseUserID("0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d")

	// otherUserID is the ID of a user that is not testUserID.
	otherUserID = mustParseUserID("0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0e")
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

// mustParseUserID parses the canonical text form of a UUIDv7. It panics if the
// text is not valid, because the text is a constant of the test.
func mustParseUserID(text string) user.ID {
	userID, err := user.ParseID(text)
	if err != nil {
		panic(err)
	}
	return userID
}

func validHub() hub.Descriptor {
	return hub.Descriptor{
		Address:   "hub.example:7443",
		Audience:  "xchat-hub",
		KeyID:     7,
		PublicKey: bytes.Repeat([]byte{9}, crypto.X25519PublicKeySize),
		Protocol:  "tcp",
		Version:   hub.WireVersion,
	}
}

func newIdentityKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()

	identityPub, identityPrivate, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	return identityPub, identityPrivate
}

// unsignedRequest gives a request that passes the timestamp and signature
// length checks. Tests that need a valid signature must use signedRequest.
func unsignedRequest() issueticket.Request {
	return issueticket.Request{
		DeviceID:  "21",
		Timestamp: time.Now().Unix(),
		Signature: make([]byte, ed25519.SignatureSize),
	}
}

// signedRequest gives a request for deviceID with a valid signature by
// identityPrivate over tokenID, deviceID, and timestamp.
func signedRequest(
	t *testing.T,
	identityPrivate ed25519.PrivateKey,
	tokenID token.ID,
	deviceID string,
	timestamp int64,
) issueticket.Request {
	t.Helper()

	id, err := strconv.ParseUint(deviceID, 10, 64)
	require.NoError(t, err)
	message := ticket.RequestSigningMessage([16]byte(tokenID), id, timestamp)
	return issueticket.Request{
		DeviceID:  deviceID,
		Timestamp: timestamp,
		Signature: ed25519.Sign(identityPrivate, message[:]),
	}
}

type fixture struct {
	issuer       *issueticket.Usecase
	db           *sqlmocks.MockDB
	deviceReader *issueticketmocks.MockDeviceReader
	ticketSigner *issueticketmocks.MockTicketSigner
	logger       *log.Logger
	logPath      string
}

func newFixture(t *testing.T, hubDescriptor hub.Descriptor) *fixture {
	t.Helper()

	ctrl := gomock.NewController(t)
	logger, closeFn, logPath := logtest.New(t, log.Config{})
	t.Cleanup(func() { _ = closeFn() })

	f := &fixture{
		db:           sqlmocks.NewMockDB(ctrl),
		deviceReader: issueticketmocks.NewMockDeviceReader(ctrl),
		ticketSigner: issueticketmocks.NewMockTicketSigner(ctrl),
		logger:       logger,
		logPath:      logPath,
	}
	f.issuer = issueticket.New(f.db, logger, f.deviceReader, f.ticketSigner, hubDescriptor)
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

// expectRead makes WithDB run the callback at once, and makes GetMeta return
// deviceMeta and readErr for testTokenID and testDeviceID.
func (f *fixture) expectRead(deviceMeta *issueticket.DeviceMeta, readErr error) {
	f.db.EXPECT().
		WithDB(gomock.Any(), sql.TxSourcePrimary, gomock.Any()).
		DoAndReturn(func(ctx context.Context, _ sql.TxSource, fn func(context.Context) error) error {
			return fn(ctx)
		})
	f.deviceReader.EXPECT().
		GetMeta(gomock.Any(), testTokenID, testDeviceID).
		Return(deviceMeta, readErr)
}

func TestIssueRejectsInvalidDeviceID(t *testing.T) {
	for _, tc := range []struct {
		name     string
		deviceID string
	}{
		{
			name:     "empty",
			deviceID: "",
		},
		{
			name:     "not a number",
			deviceID: "abc",
		},
		{
			name:     "zero",
			deviceID: "0",
		},
		{
			name:     "negative",
			deviceID: "-1",
		},
		{
			name:     "overflow",
			deviceID: "18446744073709551616",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The fixture sets no expectation. Thus a read of the database fails
			// the test.
			f := newFixture(t, validHub())

			resp, err := f.issuer.IssueTicket(context.Background(), testTokenID, testUserID, issueticket.Request{DeviceID: tc.deviceID})
			require.ErrorIs(t, err, issueticket.ErrRequestInvalid)
			require.Nil(t, resp)
		})
	}
}

func TestIssueRejectsInvalidTimestampAndSignature(t *testing.T) {
	now := time.Now().Unix()
	skew := int64(ticket.RequestTimestampSkew / time.Second)

	for _, tc := range []struct {
		name      string
		timestamp int64
		signature []byte
	}{
		{
			name:      "zero timestamp",
			timestamp: 0,
			signature: make([]byte, ed25519.SignatureSize),
		},
		{
			name:      "negative timestamp",
			timestamp: -1,
			signature: make([]byte, ed25519.SignatureSize),
		},
		{
			name:      "timestamp too old",
			timestamp: now - 2*skew,
			signature: make([]byte, ed25519.SignatureSize),
		},
		{
			name:      "timestamp too far ahead",
			timestamp: now + 2*skew,
			signature: make([]byte, ed25519.SignatureSize),
		},
		{
			name:      "missing signature",
			timestamp: now,
		},
		{
			name:      "short signature",
			timestamp: now,
			signature: make([]byte, ed25519.SignatureSize-1),
		},
		{
			name:      "long signature",
			timestamp: now,
			signature: make([]byte, ed25519.SignatureSize+1),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The fixture sets no expectation. Thus a read of the database fails
			// the test.
			f := newFixture(t, validHub())

			request := issueticket.Request{
				DeviceID:  "21",
				Timestamp: tc.timestamp,
				Signature: tc.signature,
			}
			resp, err := f.issuer.IssueTicket(context.Background(), testTokenID, testUserID, request)
			require.ErrorIs(t, err, issueticket.ErrRequestInvalid)
			require.Nil(t, resp)
		})
	}
}

func TestIssueRejectsInvalidSignature(t *testing.T) {
	now := time.Now().Unix()
	identityPub, identityPrivate := newIdentityKey(t)
	_, otherIdentityPrivate := newIdentityKey(t)
	otherTokenID := mustParseTokenID("f47ac10b-58cc-4372-a567-0e02b2c3d478")

	valid := signedRequest(t, identityPrivate, testTokenID, "21", now)
	flippedBit := valid
	flippedBit.Signature = bytes.Clone(valid.Signature)
	flippedBit.Signature[0] ^= 0xff

	wrongDeviceSignature := signedRequest(t, identityPrivate, testTokenID, "22", now)
	wrongDeviceSignature.DeviceID = "21"

	wrongTimestampSignature := signedRequest(t, identityPrivate, testTokenID, "21", now-1)
	wrongTimestampSignature.Timestamp = now

	for _, tc := range []struct {
		name    string
		request issueticket.Request
	}{
		{
			name:    "signature from another key",
			request: signedRequest(t, otherIdentityPrivate, testTokenID, "21", now),
		},
		{
			name:    "signature over another token",
			request: signedRequest(t, identityPrivate, otherTokenID, "21", now),
		},
		{
			name:    "signature over another device",
			request: wrongDeviceSignature,
		},
		{
			name:    "signature over another timestamp",
			request: wrongTimestampSignature,
		},
		{
			name:    "signature with a flipped bit",
			request: flippedBit,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, validHub())
			f.expectRead(
				&issueticket.DeviceMeta{
					UserID:      testUserID,
					UserState:   user.StateActive,
					State:       device.StateActive,
					IdentityPub: identityPub,
				},
				nil,
			)

			resp, err := f.issuer.IssueTicket(context.Background(), testTokenID, testUserID, tc.request)
			require.ErrorIs(t, err, issueticket.ErrRequestInvalid)
			require.Nil(t, resp)
		})
	}
}

func TestIssueRejectsInvalidStoredIdentityKey(t *testing.T) {
	for _, tc := range []struct {
		name        string
		identityPub []byte
	}{
		{
			name:        "wrong length",
			identityPub: make([]byte, ed25519.PublicKeySize-1),
		},
		{
			name:        "non-canonical encoding",
			identityPub: bytes.Repeat([]byte{0xff}, ed25519.PublicKeySize),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, validHub())
			f.expectRead(
				&issueticket.DeviceMeta{
					UserID:      testUserID,
					UserState:   user.StateActive,
					State:       device.StateActive,
					IdentityPub: tc.identityPub,
				},
				nil,
			)

			resp, err := f.issuer.IssueTicket(context.Background(), testTokenID, testUserID, unsignedRequest())
			require.ErrorIs(t, err, issueticket.ErrInternal)
			require.Nil(t, resp)
			require.Contains(t, f.logs(t), "stored device identity key is invalid")
		})
	}
}

func TestIssueRejectsDevice(t *testing.T) {
	identityPub, _ := newIdentityKey(t)

	for _, tc := range []struct {
		name       string
		deviceMeta *issueticket.DeviceMeta
		readErr    error
		wantErr    error
	}{
		{
			name:    "device not found",
			wantErr: issueticket.ErrDeviceNotFound,
		},
		{
			name: "device of another user",
			deviceMeta: &issueticket.DeviceMeta{
				UserID:      otherUserID,
				UserState:   user.StateActive,
				State:       device.StateActive,
				IdentityPub: identityPub,
			},
			wantErr: issueticket.ErrDeviceNotFound,
		},
		{
			name: "revoked token",
			deviceMeta: &issueticket.DeviceMeta{
				TokenRevoked: true,
				UserID:       testUserID,
				UserState:    user.StateActive,
				State:        device.StateActive,
				IdentityPub:  identityPub,
			},
			wantErr: issueticket.ErrTokenRevoked,
		},
		{
			// The token check comes before the device state check.
			name: "revoked token on a locked device",
			deviceMeta: &issueticket.DeviceMeta{
				TokenRevoked: true,
				UserID:       testUserID,
				UserState:    user.StateActive,
				State:        device.StateLocked,
				IdentityPub:  identityPub,
			},
			wantErr: issueticket.ErrTokenRevoked,
		},
		{
			name: "locked device",
			deviceMeta: &issueticket.DeviceMeta{
				UserID:      testUserID,
				UserState:   user.StateActive,
				State:       device.StateLocked,
				IdentityPub: identityPub,
			},
			wantErr: issueticket.ErrDeviceInactive,
		},
		{
			name: "locked user",
			deviceMeta: &issueticket.DeviceMeta{
				UserID:      testUserID,
				UserState:   user.StateLocked,
				State:       device.StateActive,
				IdentityPub: identityPub,
			},
			wantErr: issueticket.ErrDeviceInactive,
		},
		{
			name:    "database error",
			readErr: errors.New("connection refused"),
			wantErr: issueticket.ErrInternal,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The fixture sets no expectation on the signer. Thus a ticket for a
			// rejected device fails the test.
			f := newFixture(t, validHub())
			f.expectRead(tc.deviceMeta, tc.readErr)

			resp, err := f.issuer.IssueTicket(context.Background(), testTokenID, testUserID, unsignedRequest())
			require.ErrorIs(t, err, tc.wantErr)
			require.Nil(t, resp)
		})
	}
}

// TestIssueLogsReadError checks the result and the level of the log entry for
// a read error. A request that the client canceled is not a server error. An
// expired deadline makes the server busy, and it is not logged.
func TestIssueLogsReadError(t *testing.T) {
	for _, tc := range []struct {
		name      string
		makeCtx   func() (context.Context, context.CancelFunc)
		readErr   error
		wantErr   error
		wantError bool
	}{
		{
			name: "database error",
			makeCtx: func() (context.Context, context.CancelFunc) {
				return context.WithCancel(context.Background())
			},
			readErr:   errors.New("connection refused"),
			wantErr:   issueticket.ErrInternal,
			wantError: true,
		},
		{
			name: "client canceled",
			makeCtx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx, cancel
			},
			readErr:   context.Canceled,
			wantErr:   issueticket.ErrInternal,
			wantError: false,
		},
		{
			name: "server deadline",
			makeCtx: func() (context.Context, context.CancelFunc) {
				return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			},
			readErr:   context.DeadlineExceeded,
			wantErr:   issueticket.ErrBusy,
			wantError: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, validHub())
			f.expectRead(nil, tc.readErr)
			ctx, cancel := tc.makeCtx()
			defer cancel()

			resp, err := f.issuer.IssueTicket(ctx, testTokenID, testUserID, unsignedRequest())
			require.ErrorIs(t, err, tc.wantErr)
			require.Nil(t, resp)

			logs := f.logs(t)
			if tc.wantError {
				require.Contains(t, logs, `"level":"error"`)
				require.Contains(t, logs, `"msg":"failed to read device metadata"`)
			} else {
				require.NotContains(t, logs, `"level":"error"`)
			}
		})
	}
}

func TestIssueHidesSignError(t *testing.T) {
	identityPub, identityPrivate := newIdentityKey(t)
	f := newFixture(t, validHub())
	f.expectRead(
		&issueticket.DeviceMeta{
			UserID:      testUserID,
			UserState:   user.StateActive,
			State:       device.StateActive,
			IdentityPub: identityPub,
		},
		nil,
	)
	f.ticketSigner.EXPECT().
		Sign(gomock.Any()).
		Return(nil, ticket.ErrTicketInvalid)

	request := signedRequest(t, identityPrivate, testTokenID, "21", time.Now().Unix())
	resp, err := f.issuer.IssueTicket(context.Background(), testTokenID, testUserID, request)
	require.ErrorIs(t, err, issueticket.ErrInternal)
	require.NotErrorIs(t, err, ticket.ErrTicketInvalid)
	require.Nil(t, resp)
}

func TestIssueSuccess(t *testing.T) {
	hubDescriptor := validHub()
	originalHubKey := bytes.Clone(hubDescriptor.PublicKey)
	identityPub, identityPrivate := newIdentityKey(t)
	wire := []byte("signed ticket")

	f := newFixture(t, hubDescriptor)
	f.expectRead(
		&issueticket.DeviceMeta{
			UserID:      testUserID,
			UserState:   user.StateActive,
			State:       device.StateActive,
			IdentityPub: identityPub,
		},
		nil,
	)

	var signedInfo ticket.Info
	f.ticketSigner.EXPECT().
		Sign(gomock.Any()).
		DoAndReturn(func(info *ticket.Info) ([]byte, error) {
			signedInfo = *info
			return wire, nil
		})

	request := signedRequest(t, identityPrivate, testTokenID, "21", time.Now().Unix())
	before := time.Now().Unix()
	resp, err := f.issuer.IssueTicket(context.Background(), testTokenID, testUserID, request)
	after := time.Now().Unix()
	require.NoError(t, err)
	require.NotNil(t, resp)

	// The claims that the signer receives.
	require.Equal(t, testDeviceID, signedInfo.DeviceID)
	require.NotEqual(t, [ticket.IDSize]byte{}, signedInfo.TicketID)
	require.GreaterOrEqual(t, signedInfo.IssuedAt, before)
	require.LessOrEqual(t, signedInfo.IssuedAt, after)
	require.Equal(t, int64(ticket.MaxTTL/time.Second), signedInfo.ExpiresAt-signedInfo.IssuedAt)
	require.Equal(t, []byte(identityPub), signedInfo.IdentityPub[:])
	require.Equal(t, originalHubKey, signedInfo.HubPublicKey[:])
	require.Equal(t, "xchat-hub", signedInfo.HubAudience)
	require.Equal(t, uint32(7), signedInfo.HubKeyID)
	require.Equal(t, hub.WireVersion, signedInfo.HubWireVersion)

	// The response.
	require.Equal(t, wire, resp.Ticket)
	wantHub := validHub()
	wantHub.PublicKey = originalHubKey
	require.Equal(t, wantHub, resp.Hub)

	// The response shares the key with the descriptor of New. The use case
	// does not copy it for each request. See Response.Hub.
	require.Same(t, &hubDescriptor.PublicKey[0], &resp.Hub.PublicKey[0])
}
