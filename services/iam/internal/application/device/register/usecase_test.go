/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package register

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	registermocks "xchat/services/iam/internal/application/device/register/mocks"
	"xchat/services/iam/internal/domain/device"
	"xchat/services/iam/internal/domain/user"
	"xchat/services/internal/shared/ticket"

	"xchat/pkg/database/sql"
	sqlmocks "xchat/pkg/database/sql/mocks"
	generatormocks "xchat/pkg/generator/mocks"
	"xchat/pkg/log"
	"xchat/pkg/log/logtest"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestDeviceRegisterValidate(t *testing.T) {
	t.Parallel()

	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	peerErr := errors.New("invalid peer public key")

	for _, test := range []struct {
		name   string
		userID user.ID
		// phoneHash is the phone hash of the claims. If it is nil, the case uses
		// a valid one. To test an empty phone hash, use []byte{}.
		phoneHash  []byte
		prepare    func(req *Request)
		deriverErr error
		wantErr    error
		// wantCause is the error that wantErr wraps. Optional.
		wantCause error
	}{
		{
			name:   "valid",
			userID: testUserID,
		},
		{
			name:    "empty user ID",
			userID:  user.ID{},
			wantErr: ErrRequestInvalid,
		},
		{
			name:   "empty username",
			userID: testUserID,
			prepare: func(req *Request) {
				req.Username = ""
			},
			wantErr: ErrRequestInvalid,
		},
		{
			// user.IsValidUsername has the full list of cases. This case checks
			// that verifyInput calls it.
			name:   "upper case username",
			userID: testUserID,
			prepare: func(req *Request) {
				req.Username = "Username"
			},
			wantErr: ErrRequestInvalid,
		},
		{
			name:   "empty password",
			userID: testUserID,
			prepare: func(req *Request) {
				req.Password = nil
			},
			wantErr: ErrRequestInvalid,
		},
		{
			name:   "short password",
			userID: testUserID,
			prepare: func(req *Request) {
				req.Password = bytes.Repeat([]byte{'p'}, credentialSize-1)
			},
			wantErr: ErrRequestInvalid,
		},
		{
			name:   "long password",
			userID: testUserID,
			prepare: func(req *Request) {
				req.Password = bytes.Repeat([]byte{'p'}, credentialSize+1)
			},
			wantErr: ErrRequestInvalid,
		},
		{
			// user.IsValidPhoneHash has the length limits. An empty value is
			// never valid, so this case checks that verifyInput calls it.
			name:      "empty phone hash",
			userID:    testUserID,
			phoneHash: []byte{},
			wantErr:   ErrRequestInvalid,
		},
		{
			name:      "short phone hash",
			userID:    testUserID,
			phoneHash: bytes.Repeat([]byte{'h'}, testPhoneHashLength-1),
			wantErr:   ErrRequestInvalid,
		},
		{
			name:      "long phone hash",
			userID:    testUserID,
			phoneHash: bytes.Repeat([]byte{'h'}, testPhoneHashLength+1),
			wantErr:   ErrRequestInvalid,
		},
		{
			// device.IsValidName has the length limits. An empty value is never
			// valid, so this case checks that verifyInput calls it.
			name:   "empty device name",
			userID: testUserID,
			prepare: func(req *Request) {
				req.DeviceName = ""
			},
			wantErr: ErrRequestInvalid,
		},
		{
			name:   "invalid identity public key",
			userID: testUserID,
			prepare: func(req *Request) {
				req.DeviceIdentityPub = nil
			},
			wantErr:   ErrRequestInvalid,
			wantCause: ticket.ErrIdentityPubInvalid,
		},
		{
			name:       "invalid peer public key",
			userID:     testUserID,
			deriverErr: peerErr,
			wantErr:    ErrRequestInvalid,
			wantCause:  peerErr,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			keyDeriver := registermocks.NewMockKeyDeriver(gomock.NewController(t))
			keyDeriver.
				EXPECT().
				ValidatePeerPub(gomock.Any()).
				Return(test.deriverErr).
				AnyTimes()

			req := validRegisterRequest(publicKey)
			if test.prepare != nil {
				test.prepare(req)
			}

			phoneHash := test.phoneHash
			if phoneHash == nil {
				phoneHash = validPhoneHash()
			}

			identity := &Identity{
				UserID:    test.userID,
				PhoneHash: phoneHash,
			}
			register := Usecase{keyDeriver: keyDeriver}
			validationErr := register.verifyInput(identity, req)
			if test.wantErr == nil {
				require.NoError(t, validationErr)
				return
			}
			require.ErrorIs(t, validationErr, test.wantErr)
			if test.wantCause != nil {
				require.ErrorIs(t, validationErr, test.wantCause)
			}
		})
	}
}

// TestDeviceRegisterRegisterRejectsInvalidKey checks that Register gives
// ErrRequestInvalid for a key that is not valid. The user reader has no
// expectation, so a read of the user fails the test.
func TestDeviceRegisterRegisterRejectsInvalidKey(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	f := newRegisterFixture(t, nil, nil)
	req := validRegisterRequest(publicKey)
	req.DeviceIdentityPub = bytes.Repeat([]byte{0}, ed25519.PublicKeySize)

	resp, err := f.register.Register(t.Context(), testIdentity(), req)
	require.ErrorIs(t, err, ErrRequestInvalid)
	require.ErrorIs(t, err, ticket.ErrIdentityPubInvalid)
	// An invalid field is not a password guess, so the error has no mark.
	require.NotErrorIs(t, err, ErrCredentialsRejected)
	require.Nil(t, resp)
}

// TestDeviceRegisterRegisterExistingUserCredentialError checks that Register
// maps each error of the credential check of an existing user one time. The
// check runs on the locked row. A wrong credential writes the failed check, and
// the transaction commits this write. A server error rolls back the transaction.
// No device is written.
func TestDeviceRegisterRegisterExistingUserCredentialError(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)
	storedUser := activeStoredUser(req)
	otherUsername := *storedUser
	otherUsername.Username = "other"
	otherPhoneHash := *storedUser
	otherPhoneHash.PhoneHash = bytes.Repeat([]byte{'x'}, testPhoneHashLength)
	otherExternalID := *storedUser
	otherExternalID.ExternalID = "auth0|external-2"

	for _, test := range []struct {
		name       string
		storedUser *user.Info
		verifyErr  error
		wantErr    error
		// wantRecord is true if the use case writes a failed check.
		wantRecord bool
	}{
		{
			name:       "password mismatch",
			storedUser: storedUser,
			verifyErr:  ErrPasswordMismatch,
			wantErr:    ErrRequestInvalid,
			wantRecord: true,
		},
		{
			name:       "unknown password key version",
			storedUser: storedUser,
			verifyErr:  fmt.Errorf("%w: version 9", ErrPasswordKeyUnknown),
			wantErr:    ErrInternal,
		},
		{
			name:       "username mismatch",
			storedUser: &otherUsername,
			wantErr:    ErrRequestInvalid,
			wantRecord: true,
		},
		{
			name:       "phone hash mismatch",
			storedUser: &otherPhoneHash,
			wantErr:    ErrRequestInvalid,
			wantRecord: true,
		},
		{
			name:       "external ID mismatch",
			storedUser: &otherExternalID,
			wantErr:    ErrRequestInvalid,
			wantRecord: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterFixture(t, nil, nil)
			f.expectRead(false, test.storedUser, nil)
			calls := []any{
				f.expectRead(true, test.storedUser, nil),
				f.passwordHasher.
					EXPECT().
					Verify(req.Password, test.storedUser.PasswordHash, test.storedUser.PasswordKeyVersion).
					Return(test.verifyErr),
			}
			if test.wantRecord {
				calls = append(calls, f.expectFailedAttemptsUpdate(1, time.Time{}, nil))
			}
			gomock.InOrder(calls...)

			resp, err := f.register.Register(t.Context(), testIdentity(), req)
			require.ErrorIs(t, err, test.wantErr)
			if !errors.Is(test.wantErr, ErrInternal) {
				require.NotErrorIs(t, err, ErrInternal)
			}
			require.Nil(t, resp)
			require.Empty(t, f.devices)
			require.Len(t, f.callbackErrs, 1)
			if test.wantRecord {
				require.NoError(t, f.callbackErrs[0], "the transaction must commit the failed check")
			} else {
				require.Error(t, f.callbackErrs[0])
			}
		})
	}
}

const (
	// testExternalID is the "sub" claim of the token in the tests. Register
	// stores it as the external ID of a new user.
	testExternalID = "auth0|external-1"

	// testPhoneHashLength is the length of the phone hash in the claims of the
	// token: HMAC-SHA256 truncated to 128 bits. The user package does not export its
	// limit. The tests of the user package check the limit.
	testPhoneHashLength = 16
)

// validPhoneHash gives a phone hash that verifyInput accepts. It stands for
// the phone hash in the claims of the token.
func validPhoneHash() []byte {
	return bytes.Repeat([]byte{'h'}, testPhoneHashLength)
}

var (
	// testNow is the current time of the use case in the tests.
	testNow = time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	// testUserID is the user ID of testIdentity.
	testUserID = mustParseUserID("0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d")

	// otherUserID is the ID of a user that is not testUserID.
	otherUserID = mustParseUserID("0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0e")
)

// mustParseUserID parses the canonical text form of a UUIDv7. It panics if the
// text is not valid, because the text is a constant of the test.
func mustParseUserID(text string) user.ID {
	userID, err := user.ParseID(text)
	if err != nil {
		panic(err)
	}
	return userID
}

// testIdentity gives the identity of the token in the tests: testUserID,
// testExternalID, and validPhoneHash.
func testIdentity() *Identity {
	return &Identity{
		UserID:     testUserID,
		ExternalID: testExternalID,
		PhoneHash:  validPhoneHash(),
	}
}

// activeStoredUser gives the user that the user reader returns for req: an
// active user with the username of req and the phone hash of the claims. Thus,
// the credential check of Register passes for this user.
func activeStoredUser(req *Request) *user.Info {
	return &user.Info{
		ID:                 testUserID,
		ExternalID:         testExternalID,
		Username:           req.Username,
		PasswordKeyVersion: 2,
		PhoneHash:          validPhoneHash(),
		State:              user.StateActive,
	}
}

// validRegisterRequest gives a request that verifyInput accepts. The device
// name has the form that a real client sends: the model and the OS name, with
// upper case letters and spaces.
func validRegisterRequest(publicKey ed25519.PublicKey) *Request {
	return &Request{
		Username:          "username",
		Password:          bytes.Repeat([]byte{'p'}, credentialSize),
		DeviceName:        "iPhone 15 iOS 18",
		DeviceIdentityPub: publicKey,
		DevicePeerPub:     bytes.Repeat([]byte{1}, 32),
	}
}

// The tests below use a logger that writes to a file. Therefore, they must not
// call t.Parallel.

func TestDeviceRegisterValidateUserPassword(t *testing.T) {
	logger, closeFn, _ := logtest.New(t, log.Config{})
	t.Cleanup(func() { _ = closeFn() })

	storedUser := user.Info{
		ExternalID:         testExternalID,
		Username:           "username",
		PhoneHash:          validPhoneHash(),
		PasswordKeyVersion: 2,
	}
	cause := errors.New("hmac: internal failure")

	for _, test := range []struct {
		name      string
		verifyErr error
		wantErr   error
	}{
		{
			name: "match",
		},
		{
			name:      "mismatch",
			verifyErr: ErrPasswordMismatch,
			wantErr:   ErrRequestInvalid,
		},
		{
			// A stored hash with a version that the config does not have is a
			// server error.
			name:      "unknown key version",
			verifyErr: fmt.Errorf("%w: version 9", ErrPasswordKeyUnknown),
			wantErr:   ErrInternal,
		},
		{
			name:      "other error",
			verifyErr: cause,
			wantErr:   ErrInternal,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			passwordHasher := registermocks.NewMockPasswordHasher(gomock.NewController(t))
			passwordHasher.
				EXPECT().
				Verify(gomock.Any(), storedUser.PasswordHash, storedUser.PasswordKeyVersion).
				Return(test.verifyErr)

			register := Usecase{
				logger:         logger,
				passwordHasher: passwordHasher,
			}
			req := validRegisterRequest(nil)

			err := register.verifyCredentials(&storedUser, req, testIdentity())
			if test.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, test.wantErr)
			require.NotErrorIs(t, err, cause, "the cause must not reach the client")
			require.NotErrorIs(t, err, ErrBusy)
		})
	}
}

func TestDeviceRegisterRegisterPasswordHashError(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)
	cause := errors.New("hmac: internal failure")

	for _, test := range []struct {
		name    string
		hashErr error
		wantErr error
	}{
		{
			name:    "unknown key version",
			hashErr: fmt.Errorf("%w: version 9", ErrPasswordKeyUnknown),
			wantErr: ErrInternal,
		},
		{
			name:    "other error",
			hashErr: cause,
			wantErr: ErrInternal,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterFixture(t, nil, nil)
			f.expectRead(false, nil, nil)
			f.passwordHasher.
				EXPECT().
				Hash(req.Password).
				Return(nil, uint8(0), test.hashErr)

			resp, regErr := f.register.Register(t.Context(), testIdentity(), req)
			require.ErrorIs(t, regErr, test.wantErr)
			require.NotErrorIs(t, regErr, cause, "the cause must not reach the client")
			require.Nil(t, resp)
			require.Empty(t, f.users, "no user must be written after a hash error")
			require.Empty(t, f.devices)
		})
	}
}

func TestDeviceRegisterCreateUser(t *testing.T) {
	f := newRegisterFixture(t, nil, nil)
	req := validRegisterRequest(nil)

	identity := testIdentity()
	identity.UserID = otherUserID
	require.NoError(t, f.register.createUser(t.Context(), identity, req, []byte("hash"), 2))
	require.Len(t, f.users, 1)
	require.Equal(t, otherUserID, f.users[0].ID)
	require.Equal(t, testExternalID, f.users[0].ExternalID)
	require.Equal(t, []byte("hash"), f.users[0].PasswordHash)
	require.Equal(t, uint8(2), f.users[0].PasswordKeyVersion)
	require.Equal(t, validPhoneHash(), f.users[0].PhoneHash)
}

type registerFixture struct {
	register       *Usecase
	userReader     *registermocks.MockUserReader
	userWriter     *registermocks.MockUserWriter
	deviceReader   *registermocks.MockDeviceReader
	deviceWriter   *registermocks.MockDeviceWriter
	passwordHasher *registermocks.MockPasswordHasher
	keyDeriver     *registermocks.MockKeyDeriver
	intGenerator   *generatormocks.MockInteger

	users   []user.Info
	devices []device.Info

	// callbackErrs records the result of each transaction callback. A nil result
	// commits the transaction, and an error rolls it back.
	callbackErrs []error

	// commitErr is the error that the transaction mock returns after the
	// callback succeeds. It simulates an error at commit.
	commitErr error
	logger    *log.Logger
	logPath   string
}

// newRegisterFixture makes a Usecase with mocks. The WithDB mock expects the
// replica source of the first user read, and the Transaction mock expects the
// primary source of the writes. Both run the callback immediately. The fixture
// records each user and device that the use case writes.
func newRegisterFixture(t *testing.T, userWriterErr, deviceWriterErr error) *registerFixture {
	t.Helper()

	ctrl := gomock.NewController(t)
	logger, closeFn, logPath := logtest.New(t, log.Config{})
	t.Cleanup(func() { _ = closeFn() })

	f := &registerFixture{
		userReader:     registermocks.NewMockUserReader(ctrl),
		userWriter:     registermocks.NewMockUserWriter(ctrl),
		deviceReader:   registermocks.NewMockDeviceReader(ctrl),
		deviceWriter:   registermocks.NewMockDeviceWriter(ctrl),
		passwordHasher: registermocks.NewMockPasswordHasher(ctrl),
		keyDeriver:     registermocks.NewMockKeyDeriver(ctrl),
		intGenerator:   generatormocks.NewMockInteger(ctrl),
		logger:         logger,
		logPath:        logPath,
	}

	db := sqlmocks.NewMockDB(ctrl)
	db.
		EXPECT().
		WithDB(gomock.Any(), sql.TxSourceReplicas, gomock.Any()).
		DoAndReturn(func(ctx context.Context, _ sql.TxSource, fn func(context.Context) error) error {
			return fn(ctx)
		}).
		AnyTimes()
	db.
		EXPECT().
		Transaction(gomock.Any(), sql.TxSourcePrimary, gomock.Any()).
		DoAndReturn(func(ctx context.Context, _ sql.TxSource, fn func(context.Context) error) error {
			err := fn(ctx)
			f.callbackErrs = append(f.callbackErrs, err)
			if err != nil {
				return err
			}
			return f.commitErr
		}).
		AnyTimes()

	f.keyDeriver.
		EXPECT().
		ValidatePeerPub(gomock.Any()).
		Return(nil).
		AnyTimes()
	f.intGenerator.
		EXPECT().
		Next().
		Return(uint64(42), nil).
		AnyTimes()
	f.userWriter.
		EXPECT().
		Create(gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, info user.Info) error {
			f.users = append(f.users, info)
			return userWriterErr
		}).
		AnyTimes()
	f.deviceWriter.
		EXPECT().
		Create(gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, info device.Info) error {
			f.devices = append(f.devices, info)
			return deviceWriterErr
		}).
		AnyTimes()

	f.register = New(
		db,
		logger,
		f.intGenerator,
		f.keyDeriver,
		f.passwordHasher,
		f.userReader,
		f.userWriter,
		f.deviceReader,
		f.deviceWriter,
	)
	f.register.now = func() time.Time { return testNow }
	return f
}

// expectFailedAttemptsUpdate expects one write of the failed credential checks
// of the user of testIdentity.
func (f *registerFixture) expectFailedAttemptsUpdate(
	failedAttempts uint8,
	retryAfter time.Time,
	err error,
) *gomock.Call {
	return f.userWriter.
		EXPECT().
		UpdateFailedAttempts(gomock.Any(), testUserID, failedAttempts, retryAfter).
		Return(err)
}

// expectRead expects one read of the user. In a transaction, the locking read
// must come before each non-locking read. Otherwise, InnoDB makes the read view
// before the lock, and the use case can miss a device that a parallel request
// added. Thus, the tests order the reads of a transaction with gomock.InOrder.
func (f *registerFixture) expectRead(locking bool, info *user.Info, err error) *gomock.Call {
	return f.userReader.
		EXPECT().
		Get(gomock.Any(), gomock.Any(), locking).
		Return(info, err)
}

// expectDeviceRead expects one read of the device with the identity public key
// of req. A test without this expectation fails if the use case reads the
// device.
func (f *registerFixture) expectDeviceRead(req *Request, info *device.Info, err error) *gomock.Call {
	return f.deviceReader.
		EXPECT().
		GetByIdentityPub(gomock.Any(), req.DeviceIdentityPub).
		Return(info, err)
}

// expectCount expects one count of the devices of the user of testIdentity. A
// test without this expectation fails if the use case counts the devices.
func (f *registerFixture) expectCount(numDevices uint8, err error) *gomock.Call {
	return f.userReader.
		EXPECT().
		CountDevices(gomock.Any(), testIdentity().UserID).
		Return(numDevices, err)
}

// expectNewDeviceReads expects the reads of the transaction for a device that
// does not exist: the locking read of the user, the read of the device, and the
// count of the devices, in this order.
func (f *registerFixture) expectNewDeviceReads(locked *user.Info, req *Request, numDevices uint8, countErr error) {
	gomock.InOrder(
		f.expectRead(true, locked, nil),
		f.expectDeviceRead(req, nil, nil),
		f.expectCount(numDevices, countErr),
	)
}

func TestDeviceRegisterRegisterLocksExistingUser(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)
	activeUser := activeStoredUser(req)
	otherPasswordHash := *activeUser
	otherPasswordHash.PasswordHash = []byte("other hash")
	otherUsername := *activeUser
	otherUsername.Username = "other"
	otherPhoneHash := *activeUser
	otherPhoneHash.PhoneHash = bytes.Repeat([]byte{'x'}, testPhoneHashLength)
	otherExternalID := *activeUser
	otherExternalID.ExternalID = "auth0|external-2"

	for _, test := range []struct {
		name      string
		locked    *user.Info
		verifyErr error
		// readsDevice is true if the use case reads the device and counts the
		// devices after the checks of the user.
		readsDevice bool
		// recordsFailure is true if the credential check fails and the use case
		// writes the failed check.
		recordsFailure bool
		// numDevices is the result of the count. The device limit is 5.
		numDevices     uint8
		wantErr        error
		wantDeviceSize int
	}{
		{
			name:           "user is under the limit",
			locked:         activeUser,
			readsDevice:    true,
			numDevices:     4,
			wantDeviceSize: 1,
		},
		{
			// The first read does not see the device that a parallel request
			// added. The count after the locking read sees it.
			name:        "locking read reaches the device limit",
			locked:      activeUser,
			readsDevice: true,
			numDevices:  5,
			wantErr:     ErrUserReachMaxDevices,
		},
		{
			name: "locking read finds a locked user",
			locked: &user.Info{
				ID:                 testUserID,
				ExternalID:         testExternalID,
				Username:           req.Username,
				PasswordKeyVersion: 2,
				PhoneHash:          validPhoneHash(),
				State:              user.StateLocked,
			},
			wantErr: ErrUserLocked,
		},
		{
			name:    "user disappears before the locking read",
			locked:  nil,
			wantErr: ErrBusy,
		},
		{
			// The check uses the locked row, so a new password gives a mismatch
			// and not a temporary error.
			name:           "password hash changes before the locking read",
			locked:         &otherPasswordHash,
			verifyErr:      ErrPasswordMismatch,
			recordsFailure: true,
			wantErr:        ErrRequestInvalid,
		},
		{
			name:           "username changes before the locking read",
			locked:         &otherUsername,
			recordsFailure: true,
			wantErr:        ErrRequestInvalid,
		},
		{
			name:           "phone hash changes before the locking read",
			locked:         &otherPhoneHash,
			recordsFailure: true,
			wantErr:        ErrRequestInvalid,
		},
		{
			name:           "external ID changes before the locking read",
			locked:         &otherExternalID,
			recordsFailure: true,
			wantErr:        ErrRequestInvalid,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterFixture(t, nil, nil)
			f.expectRead(false, activeUser, nil)

			// The credential check runs on the locked row. Therefore, the
			// locking read comes first.
			if test.locked == nil {
				f.expectRead(true, nil, nil)
			} else {
				verifyCall := f.passwordHasher.
					EXPECT().
					Verify(req.Password, test.locked.PasswordHash, test.locked.PasswordKeyVersion).
					Return(test.verifyErr)
				if test.readsDevice {
					gomock.InOrder(
						f.expectRead(true, test.locked, nil),
						verifyCall,
						f.expectDeviceRead(req, nil, nil),
						f.expectCount(test.numDevices, nil),
					)
				} else if test.recordsFailure {
					gomock.InOrder(
						f.expectRead(true, test.locked, nil),
						verifyCall,
						f.expectFailedAttemptsUpdate(1, time.Time{}, nil),
					)
				} else {
					gomock.InOrder(
						f.expectRead(true, test.locked, nil),
						verifyCall,
					)
				}
			}

			resp, regErr := f.register.Register(t.Context(), testIdentity(), req)
			require.Len(t, f.devices, test.wantDeviceSize)
			if test.wantErr != nil {
				require.ErrorIs(t, regErr, test.wantErr)
				require.Nil(t, resp)
				return
			}
			require.NoError(t, regErr)
			require.Equal(t, device.ID(42).String(), resp.DeviceID)
		})
	}
}

// TestDeviceRegisterRegisterExistingDevice checks the read of the device with
// the identity public key of the request. An active device of the same user
// with the same peer public key gives its ID and no new device. Any other
// device with the key is a conflict. The device check comes before the device
// limit. Thus, the use case does not count the devices when it finds a device.
// The tests do not expect a count, so a count fails the test.
func TestDeviceRegisterRegisterExistingDevice(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)
	activeUser := activeStoredUser(req)
	cause := errors.New("driver: connection reset")
	otherPeerPub := bytes.Repeat([]byte{0x7f}, len(req.DevicePeerPub))

	storedDevice := func(state device.State) *device.Info {
		return &device.Info{
			ID:          device.ID(99),
			UserID:      testUserID,
			State:       state,
			IdentityPub: req.DeviceIdentityPub,
			PeerPub:     req.DevicePeerPub,
		}
	}
	otherUserDevice := storedDevice(device.StateActive)
	otherUserDevice.UserID = otherUserID
	otherPeerDevice := storedDevice(device.StateActive)
	otherPeerDevice.PeerPub = otherPeerPub

	for _, test := range []struct {
		name         string
		storedDevice *device.Info
		readErr      error
		commitErr    error
		wantErr      error
		wantDeviceID device.ID
	}{
		{
			name:         "active device gives its ID",
			storedDevice: storedDevice(device.StateActive),
			wantDeviceID: device.ID(99),
		},
		{
			name:         "locked device",
			storedDevice: storedDevice(device.StateLocked),
			wantErr:      ErrDeviceExists,
		},
		{
			// The public keys are not secret. The ID of the device of another
			// user must not go to the client.
			name:         "active device of another user",
			storedDevice: otherUserDevice,
			wantErr:      ErrDeviceExists,
		},
		{
			name:         "active device with a different peer public key",
			storedDevice: otherPeerDevice,
			wantErr:      ErrDeviceExists,
		},
		{
			name:    "device read has a lock conflict",
			readErr: fmt.Errorf("%w: mysql error 1205", sql.ErrLockConflict),
			wantErr: ErrBusy,
		},
		{
			name:    "device read fails",
			readErr: cause,
			wantErr: ErrInternal,
		},
		{
			// The client must not get the ID if the transaction fails.
			name:         "commit fails after the device is found",
			storedDevice: storedDevice(device.StateActive),
			commitErr:    cause,
			wantErr:      ErrInternal,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterFixture(t, nil, nil)
			f.commitErr = test.commitErr
			f.expectRead(false, activeUser, nil)
			f.passwordHasher.
				EXPECT().
				Verify(req.Password, activeUser.PasswordHash, activeUser.PasswordKeyVersion).
				Return(nil)
			gomock.InOrder(
				f.expectRead(true, activeUser, nil),
				f.expectDeviceRead(req, test.storedDevice, test.readErr),
			)

			resp, regErr := f.register.Register(t.Context(), testIdentity(), req)
			require.Empty(t, f.devices, "no device must be written")
			if test.wantErr != nil {
				require.ErrorIs(t, regErr, test.wantErr)
				require.NotErrorIs(t, regErr, cause, "the cause must not reach the client")
				require.Nil(t, resp)
				return
			}
			require.NoError(t, regErr)
			require.Equal(t, test.wantDeviceID.String(), resp.DeviceID)
		})
	}
}

func TestDeviceRegisterRegisterNewUser(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)
	lockConflict := fmt.Errorf("%w: mysql error 1205", sql.ErrLockConflict)

	for _, test := range []struct {
		name          string
		userWriterErr error
		wantErr       error
	}{
		{
			name: "creates user without a locking read",
		},
		{
			name:          "parallel request created the user first",
			userWriterErr: fmt.Errorf("%w: duplicate entry", user.ErrAlreadyExists),
			wantErr:       ErrBusy,
		},
		{
			name:          "user insert has a lock conflict",
			userWriterErr: lockConflict,
			wantErr:       ErrBusy,
		},
		{
			name:          "another user has the same username",
			userWriterErr: fmt.Errorf("%w: duplicate entry", user.ErrUsernameConflict),
			wantErr:       ErrUserExists,
		},
		{
			name:          "another user has the same phone",
			userWriterErr: fmt.Errorf("%w: duplicate entry", user.ErrPhoneConflict),
			wantErr:       ErrPhoneExists,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterFixture(t, test.userWriterErr, nil)
			f.expectRead(false, nil, nil)
			f.passwordHasher.
				EXPECT().
				Hash(req.Password).
				Return([]byte("hash"), uint8(1), nil)

			resp, regErr := f.register.Register(t.Context(), testIdentity(), req)
			if test.wantErr != nil {
				require.ErrorIs(t, regErr, test.wantErr)
				require.Nil(t, resp)
				require.Empty(t, f.devices, "no device must be written after a user conflict")
				return
			}
			require.NoError(t, regErr)
			require.Len(t, f.users, 1)
			require.Equal(t, testUserID, f.users[0].ID)
			require.Equal(t, testExternalID, f.users[0].ExternalID)
			require.Len(t, f.devices, 1)
			require.Equal(t, device.ID(42).String(), resp.DeviceID)
		})
	}
}

func TestDeviceRegisterRegisterReadError(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)
	activeUser := activeStoredUser(req)
	cause := errors.New("driver: connection reset")
	lockConflict := fmt.Errorf("%w: mysql error 1205", sql.ErrLockConflict)

	for _, test := range []struct {
		name       string
		firstErr   error
		lockingErr error
		countErr   error
		wantErr    error
	}{
		{
			name:     "first read has a lock conflict",
			firstErr: lockConflict,
			wantErr:  ErrBusy,
		},
		{
			name:     "first read fails",
			firstErr: cause,
			wantErr:  ErrInternal,
		},
		{
			name:       "locking read has a lock conflict",
			lockingErr: lockConflict,
			wantErr:    ErrBusy,
		},
		{
			name:       "locking read fails",
			lockingErr: cause,
			wantErr:    ErrInternal,
		},
		{
			name:     "count has a lock conflict",
			countErr: lockConflict,
			wantErr:  ErrBusy,
		},
		{
			name:     "count fails",
			countErr: cause,
			wantErr:  ErrInternal,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterFixture(t, nil, nil)
			if test.firstErr != nil {
				f.expectRead(false, nil, test.firstErr)
			} else {
				f.expectRead(false, activeUser, nil)
				if test.countErr != nil {
					f.passwordHasher.
						EXPECT().
						Verify(gomock.Any(), gomock.Any(), gomock.Any()).
						Return(nil)
					f.expectNewDeviceReads(activeUser, req, 0, test.countErr)
				} else {
					// The locking read fails, so the credential check does not
					// run.
					f.expectRead(true, nil, test.lockingErr)
				}
			}

			resp, regErr := f.register.Register(t.Context(), testIdentity(), req)
			require.ErrorIs(t, regErr, test.wantErr)
			require.NotErrorIs(t, regErr, cause, "the cause must not reach the client")
			require.Nil(t, resp)
			require.Empty(t, f.devices)
		})
	}
}

func TestDeviceRegisterRegisterDeviceError(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)
	activeUser := activeStoredUser(req)
	cause := errors.New("driver: connection reset")

	for _, test := range []struct {
		name      string
		deviceErr error
		wantErr   error
	}{
		{
			name:      "device is registered before",
			deviceErr: fmt.Errorf("%w: duplicate entry", device.ErrAlreadyExists),
			wantErr:   ErrDeviceExists,
		},
		{
			name:      "device insert has a lock conflict",
			deviceErr: fmt.Errorf("%w: mysql error 1205", sql.ErrLockConflict),
			wantErr:   ErrBusy,
		},
		{
			name:      "other error",
			deviceErr: cause,
			wantErr:   ErrInternal,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterFixture(t, nil, test.deviceErr)
			f.expectRead(false, activeUser, nil)
			f.expectNewDeviceReads(activeUser, req, 0, nil)
			f.passwordHasher.
				EXPECT().
				Verify(gomock.Any(), gomock.Any(), gomock.Any()).
				Return(nil)

			resp, regErr := f.register.Register(t.Context(), testIdentity(), req)
			require.ErrorIs(t, regErr, test.wantErr)
			require.NotErrorIs(t, regErr, cause, "the cause must not reach the client")
			require.Nil(t, resp)
		})
	}
}

// TestDeviceRegisterMapReadErrorLogLevel checks the result and the level of
// the log entry for a read error. A request that the client canceled is not a
// server error. An expired deadline makes the server busy, and it is not
// logged.
func TestDeviceRegisterMapReadErrorLogLevel(t *testing.T) {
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
				return context.WithCancel(t.Context())
			},
			readErr:   errors.New("connection refused"),
			wantErr:   ErrInternal,
			wantError: true,
		},
		{
			name: "client canceled",
			makeCtx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				return ctx, cancel
			},
			readErr:   context.Canceled,
			wantErr:   ErrInternal,
			wantError: false,
		},
		{
			name: "server deadline",
			makeCtx: func() (context.Context, context.CancelFunc) {
				return context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			},
			readErr:   context.DeadlineExceeded,
			wantErr:   ErrBusy,
			wantError: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger, closeFn, logPath := logtest.New(t, log.Config{})
			t.Cleanup(func() { _ = closeFn() })
			ctx, cancel := tc.makeCtx()
			defer cancel()

			usecase := &Usecase{logger: logger}
			err := usecase.mapDatabaseError(ctx, "failed to read user", tc.readErr)
			require.ErrorIs(t, err, tc.wantErr)

			require.NoError(t, logger.Sync())
			raw, err := os.ReadFile(logPath)
			require.NoError(t, err)
			if tc.wantError {
				require.Contains(t, string(raw), `"level":"error"`)
				require.Contains(t, string(raw), `"msg":"failed to read user"`)
			} else {
				require.NotContains(t, string(raw), `"level":"error"`)
			}
		})
	}
}

// TestDeviceRegisterRegisterTransactionError checks an error that the
// transaction returns after the callback succeeds, for example at commit. The
// cause must not reach the client.
func TestDeviceRegisterRegisterTransactionError(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)
	cause := errors.New("driver: bad connection at commit")

	for _, test := range []struct {
		name      string
		commitErr error
		wantErr   error
		wantLog   bool
	}{
		{
			name:      "commit has a lock conflict",
			commitErr: fmt.Errorf("%w: mysql error 1213", sql.ErrLockConflict),
			wantErr:   ErrBusy,
			wantLog:   false,
		},
		{
			name:      "commit fails",
			commitErr: cause,
			wantErr:   ErrInternal,
			wantLog:   true,
		},
		{
			name:      "database is closed",
			commitErr: sql.ErrDBClosed,
			wantErr:   ErrInternal,
			wantLog:   true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterFixture(t, nil, nil)
			f.commitErr = test.commitErr
			f.expectRead(false, nil, nil)
			f.passwordHasher.
				EXPECT().
				Hash(req.Password).
				Return([]byte("hash"), uint8(1), nil)

			resp, regErr := f.register.Register(t.Context(), testIdentity(), req)
			require.ErrorIs(t, regErr, test.wantErr)
			require.NotErrorIs(t, regErr, test.commitErr, "the cause must not reach the client")
			require.Nil(t, resp)

			require.NoError(t, f.logger.Sync())
			raw, err := os.ReadFile(f.logPath)
			require.NoError(t, err)
			if test.wantLog {
				require.Contains(t, string(raw), `"level":"error"`)
				require.Contains(t, string(raw), `"msg":"failed to run the register transaction"`)
			} else {
				require.NotContains(t, string(raw), `"level":"error"`)
			}
		})
	}
}

// TestDeviceRegisterRegisterDeadline checks an error of the database after the
// deadline of the request expired. The server is busy, so the client gets
// ErrBusy and no error is logged. An error that the use case defines, such as a
// duplicate device, still has priority.
func TestDeviceRegisterRegisterDeadline(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)
	activeUser := activeStoredUser(req)
	driverErr := errors.New("driver: invalid connection")

	for _, test := range []struct {
		name            string
		existingUser    bool
		firstReadErr    error
		userWriterErr   error
		deviceWriterErr error
		commitErr       error
		wantErr         error
	}{
		{
			name:         "first read fails",
			firstReadErr: context.DeadlineExceeded,
			wantErr:      ErrBusy,
		},
		{
			name:          "user insert fails",
			userWriterErr: driverErr,
			wantErr:       ErrBusy,
		},
		{
			name:            "device insert fails",
			existingUser:    true,
			deviceWriterErr: driverErr,
			wantErr:         ErrBusy,
		},
		{
			name:      "commit fails",
			commitErr: context.DeadlineExceeded,
			wantErr:   ErrBusy,
		},
		{
			name:            "duplicate device has priority",
			existingUser:    true,
			deviceWriterErr: fmt.Errorf("%w: duplicate entry", device.ErrAlreadyExists),
			wantErr:         ErrDeviceExists,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterFixture(t, test.userWriterErr, test.deviceWriterErr)
			f.commitErr = test.commitErr
			switch {
			case test.firstReadErr != nil:
				f.expectRead(false, nil, test.firstReadErr)
			case test.existingUser:
				f.expectRead(false, activeUser, nil)
				f.passwordHasher.
					EXPECT().
					Verify(req.Password, activeUser.PasswordHash, activeUser.PasswordKeyVersion).
					Return(nil)
				f.expectNewDeviceReads(activeUser, req, 0, nil)
			default:
				f.expectRead(false, nil, nil)
				f.passwordHasher.
					EXPECT().
					Hash(req.Password).
					Return([]byte("hash"), uint8(1), nil)
			}

			ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer cancel()

			resp, regErr := f.register.Register(ctx, testIdentity(), req)
			require.ErrorIs(t, regErr, test.wantErr)
			require.NotErrorIs(t, regErr, driverErr, "the cause must not reach the client")
			require.Nil(t, resp)

			require.NoError(t, f.logger.Sync())
			raw, err := os.ReadFile(f.logPath)
			require.NoError(t, err)
			require.NotContains(t, string(raw), `"level":"error"`)
		})
	}
}
