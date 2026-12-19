/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package register

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"xchat/services/iam/internal/domain/device"
	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/database/sql"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// The tests in this file use the fixture of usecase_test.go. Its logger writes
// to a file. Therefore, they must not call t.Parallel.

// storedUserWithFailures gives the active user of req with failedAttempts and
// retryAfter. Each call gives a new value, because the use case changes the
// user that the locking read returns.
func storedUserWithFailures(req *Request, failedAttempts uint8, retryAfter time.Time) *user.Info {
	storedUser := activeStoredUser(req)
	storedUser.FailedAttempts = failedAttempts
	storedUser.RetryAfter = retryAfter
	return storedUser
}

// TestDeviceRegisterRegisterRecordsFailedAttempt checks the write of a failed
// credential check. The callback returns no error, so that the transaction
// commits the write. Register returns ErrRequestInvalid with the mark
// ErrCredentialsRejected after the commit. The log has the user ID and the new
// count. A failure that sets a wait is a warning, so that an alert can find a
// password guess.
func TestDeviceRegisterRegisterRecordsFailedAttempt(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)

	for _, test := range []struct {
		name               string
		failedAttempts     uint8
		retryAfter         time.Time
		wantFailedAttempts uint8
		wantRetryAfter     time.Time
		wantLevel          string
		wantMessage        string
	}{
		{
			name:               "first failure has no wait",
			failedAttempts:     0,
			wantFailedAttempts: 1,
			wantLevel:          "info",
			wantMessage:        "credential check failed",
		},
		{
			name:               "third failure waits 15 minutes",
			failedAttempts:     2,
			wantFailedAttempts: 3,
			wantRetryAfter:     testNow.Add(15 * time.Minute),
			wantLevel:          "warn",
			wantMessage:        "credential check failed, user must wait",
		},
		{
			name:               "failure after the short wait waits 15 minutes again",
			failedAttempts:     3,
			retryAfter:         testNow.Add(-time.Minute),
			wantFailedAttempts: 4,
			wantRetryAfter:     testNow.Add(15 * time.Minute),
			wantLevel:          "warn",
			wantMessage:        "credential check failed, user must wait",
		},
		{
			name:               "sixth failure waits 24 hours",
			failedAttempts:     5,
			retryAfter:         testNow.Add(-time.Minute),
			wantFailedAttempts: 6,
			wantRetryAfter:     testNow.Add(24 * time.Hour),
			wantLevel:          "warn",
			wantMessage:        "credential check failed, user must wait",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterFixture(t, nil, nil)
			f.expectRead(false, storedUserWithFailures(req, test.failedAttempts, test.retryAfter), nil)
			locked := storedUserWithFailures(req, test.failedAttempts, test.retryAfter)
			gomock.InOrder(
				f.expectRead(true, locked, nil),
				f.passwordHasher.
					EXPECT().
					Verify(req.Password, locked.PasswordHash, locked.PasswordKeyVersion).
					Return(ErrPasswordMismatch),
				f.expectFailedAttemptsUpdate(test.wantFailedAttempts, test.wantRetryAfter, nil),
			)

			resp, err := f.register.Register(t.Context(), testIdentity(), req)
			require.ErrorIs(t, err, ErrRequestInvalid)
			require.ErrorIs(t, err, ErrCredentialsRejected)
			require.NotErrorIs(t, err, ErrTooManyAttempts, "the failure that starts the wait still gives ErrRequestInvalid")
			require.Nil(t, resp)
			require.Empty(t, f.devices)
			require.Len(t, f.callbackErrs, 1)
			require.NoError(t, f.callbackErrs[0], "the transaction must commit the failed check")

			logText := f.readLog(t)
			require.Contains(t, logText, `"level":"`+test.wantLevel+`"`)
			require.Contains(t, logText, `"msg":"`+test.wantMessage+`"`)
			require.Contains(t, logText, `"user_id":"`+testUserID.String()+`"`)
			require.Contains(t, logText, fmt.Sprintf(`"failed_attempts":%d`, test.wantFailedAttempts))
			if test.wantRetryAfter.IsZero() {
				require.NotContains(t, logText, `"retry_after"`)
			} else {
				require.Contains(t, logText, `"retry_after"`)
			}
			// The log must not help a guess or show personal data.
			require.NotContains(t, logText, req.Username)
		})
	}
}

// readLog gives the text that the logger of the fixture wrote.
func (f *registerFixture) readLog(t *testing.T) string {
	t.Helper()

	require.NoError(t, f.logger.Sync())
	raw, err := os.ReadFile(f.logPath)
	require.NoError(t, err)
	return string(raw)
}

// TestDeviceRegisterRegisterFailedAttemptWriteError checks an error of the
// write of a failed check and an error of the commit after it. The client must
// not get ErrRequestInvalid, because the failed check is not stored.
func TestDeviceRegisterRegisterFailedAttemptWriteError(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)
	cause := errors.New("driver: connection reset")
	lockConflict := fmt.Errorf("%w: mysql error 1205", sql.ErrLockConflict)

	for _, test := range []struct {
		name      string
		updateErr error
		commitErr error
		wantErr   error
		// wantCommit is true if the callback returns no error.
		wantCommit bool
	}{
		{
			name:      "write has a lock conflict",
			updateErr: lockConflict,
			wantErr:   ErrBusy,
		},
		{
			name:      "write fails",
			updateErr: cause,
			wantErr:   ErrInternal,
		},
		{
			name:       "commit has a lock conflict",
			commitErr:  lockConflict,
			wantErr:    ErrBusy,
			wantCommit: true,
		},
		{
			name:       "commit fails",
			commitErr:  cause,
			wantErr:    ErrInternal,
			wantCommit: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRegisterFixture(t, nil, nil)
			f.commitErr = test.commitErr
			f.expectRead(false, activeStoredUser(req), nil)
			locked := activeStoredUser(req)
			gomock.InOrder(
				f.expectRead(true, locked, nil),
				f.passwordHasher.
					EXPECT().
					Verify(req.Password, locked.PasswordHash, locked.PasswordKeyVersion).
					Return(ErrPasswordMismatch),
				f.expectFailedAttemptsUpdate(1, time.Time{}, test.updateErr),
			)

			resp, err := f.register.Register(t.Context(), testIdentity(), req)
			require.ErrorIs(t, err, test.wantErr)
			require.NotErrorIs(t, err, ErrRequestInvalid)
			require.NotErrorIs(t, err, ErrCredentialsRejected)
			require.NotErrorIs(t, err, cause, "the cause must not reach the client")
			require.Nil(t, resp)
			// The database does not have the failed check, so no log shows it.
			require.NotContains(t, f.readLog(t), "credential check failed")
			require.Len(t, f.callbackErrs, 1)
			if test.wantCommit {
				require.NoError(t, f.callbackErrs[0])
			} else {
				require.Error(t, f.callbackErrs[0], "the transaction must roll back")
			}
		})
	}
}

// TestDeviceRegisterRegisterDuringWait checks a request while the user must
// wait. Register does not check the credentials and does not write. The
// password hasher and the user writer have no expectation for it, so a call
// fails the test.
func TestDeviceRegisterRegisterDuringWait(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)

	t.Run("replica read shows the wait", func(t *testing.T) {
		f := newRegisterFixture(t, nil, nil)
		f.expectRead(false, storedUserWithFailures(req, 3, testNow.Add(10*time.Minute)), nil)

		resp, err := f.register.Register(t.Context(), testIdentity(), req)
		require.ErrorIs(t, err, ErrTooManyAttempts)
		var attemptsErr *TooManyAttemptsError
		require.ErrorAs(t, err, &attemptsErr)
		require.Equal(t, 10*time.Minute, attemptsErr.RetryAfter)
		require.Nil(t, resp)
		require.Empty(t, f.callbackErrs, "the transaction must not run")
	})

	t.Run("only the locked row shows the wait", func(t *testing.T) {
		// The replica does not have the failed check of a parallel request yet.
		f := newRegisterFixture(t, nil, nil)
		f.expectRead(false, storedUserWithFailures(req, 5, time.Time{}), nil)
		f.expectRead(true, storedUserWithFailures(req, 6, testNow.Add(24*time.Hour)), nil)

		resp, err := f.register.Register(t.Context(), testIdentity(), req)
		require.ErrorIs(t, err, ErrTooManyAttempts)
		var attemptsErr *TooManyAttemptsError
		require.ErrorAs(t, err, &attemptsErr)
		require.Equal(t, 24*time.Hour, attemptsErr.RetryAfter)
		require.Nil(t, resp)
		require.Empty(t, f.devices)
		require.Len(t, f.callbackErrs, 1)
		require.Error(t, f.callbackErrs[0], "the transaction must roll back")
	})
}

// TestDeviceRegisterRegisterResetsFailedAttempts checks that a successful
// credential check clears the failed checks. The reset is in the transaction
// of the device. A user without a failed check gets no reset write. The other
// tests of a successful check have no expectation for it.
func TestDeviceRegisterRegisterResetsFailedAttempts(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	req := validRegisterRequest(publicKey)
	cause := errors.New("driver: connection reset")

	t.Run("reset after the wait", func(t *testing.T) {
		f := newRegisterFixture(t, nil, nil)
		f.expectRead(false, storedUserWithFailures(req, 7, testNow.Add(-time.Minute)), nil)
		locked := storedUserWithFailures(req, 7, testNow.Add(-time.Minute))
		gomock.InOrder(
			f.expectRead(true, locked, nil),
			f.passwordHasher.
				EXPECT().
				Verify(req.Password, locked.PasswordHash, locked.PasswordKeyVersion).
				Return(nil),
			f.expectFailedAttemptsUpdate(0, time.Time{}, nil),
			f.expectDeviceRead(req, nil, nil),
			f.expectCount(0, nil),
		)

		resp, err := f.register.Register(t.Context(), testIdentity(), req)
		require.NoError(t, err)
		require.Equal(t, device.ID(42).String(), resp.DeviceID)
		require.Len(t, f.devices, 1)
	})

	t.Run("reset fails", func(t *testing.T) {
		f := newRegisterFixture(t, nil, nil)
		f.expectRead(false, storedUserWithFailures(req, 3, time.Time{}), nil)
		locked := storedUserWithFailures(req, 3, time.Time{})
		gomock.InOrder(
			f.expectRead(true, locked, nil),
			f.passwordHasher.
				EXPECT().
				Verify(req.Password, locked.PasswordHash, locked.PasswordKeyVersion).
				Return(nil),
			f.expectFailedAttemptsUpdate(0, time.Time{}, cause),
		)

		resp, err := f.register.Register(t.Context(), testIdentity(), req)
		require.ErrorIs(t, err, ErrInternal)
		require.NotErrorIs(t, err, cause, "the cause must not reach the client")
		require.Nil(t, resp)
		require.Empty(t, f.devices)
	})

	t.Run("locked user gets no reset", func(t *testing.T) {
		f := newRegisterFixture(t, nil, nil)
		lockedUser := storedUserWithFailures(req, 3, time.Time{})
		lockedUser.State = user.StateLocked
		f.expectRead(false, lockedUser, nil)
		gomock.InOrder(
			f.expectRead(true, lockedUser, nil),
			f.passwordHasher.
				EXPECT().
				Verify(req.Password, lockedUser.PasswordHash, lockedUser.PasswordKeyVersion).
				Return(nil),
		)

		resp, err := f.register.Register(t.Context(), testIdentity(), req)
		require.ErrorIs(t, err, ErrUserLocked)
		require.Nil(t, resp)
	})
}
