/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package register

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"xchat/services/iam/internal/domain/device"
	"xchat/services/iam/internal/domain/user"
	"xchat/services/internal/shared/ticket"

	"xchat/pkg/bytesconv"
	"xchat/pkg/database/sql"
	"xchat/pkg/generator"
	"xchat/pkg/log"

	"go.uber.org/zap"
)

// credentialSize is the length of the Argon2id credential that the client
// sends. The password-credential spec fixes this length.
const credentialSize = 32

// errRejectedCredentials is the error of Register for a wrong credential,
// username, phone hash, or external ID of an existing user. It matches
// ErrRequestInvalid and ErrCredentialsRejected.
var errRejectedCredentials = fmt.Errorf("%w: %w", ErrRequestInvalid, ErrCredentialsRejected)

// failedAttemptError tells checkAndCreateDevice that lockAndCheck wrote a
// failed credential check. The transaction must commit this write. Thus, the
// callback returns no error, and checkAndCreateDevice returns
// errRejectedCredentials after the commit. This error does not go out of the
// use case.
type failedAttemptError struct {
	// failedAttempts is the number of failed checks after this check.
	failedAttempts uint8

	// retryAfter is the end of the wait after this check. The zero value means
	// no wait.
	retryAfter time.Time
}

func (e *failedAttemptError) Error() string {
	return "credentials are rejected"
}

// Usecase registers a device for a user. It creates the user if the user
// does not exist. For an existing user, it checks the credentials, the state,
// the existing devices, and the number of devices before it adds the device.
type Usecase struct {
	db             sql.DB
	logger         *log.Logger
	intGenerator   generator.Integer
	keyDeriver     KeyDeriver
	passwordHasher PasswordHasher
	userReader     UserReader
	userWriter     UserWriter
	deviceReader   DeviceReader
	deviceWriter   DeviceWriter

	// now gives the current time for the wait after failed credential checks.
	// A test replaces it to get a fixed time.
	now func() time.Time
}

// New creates a Usecase. All arguments are required.
func New(
	db sql.DB,
	log *log.Logger,
	intGenerator generator.Integer,
	keyDeriver KeyDeriver,
	passwordHasher PasswordHasher,
	userReader UserReader,
	userWriter UserWriter,
	deviceReader DeviceReader,
	deviceWriter DeviceWriter,
) *Usecase {
	return &Usecase{
		db:             db,
		logger:         log,
		intGenerator:   intGenerator,
		keyDeriver:     keyDeriver,
		passwordHasher: passwordHasher,
		userReader:     userReader,
		userWriter:     userWriter,
		deviceReader:   deviceReader,
		deviceWriter:   deviceWriter,
		now:            time.Now,
	}
}

// Register registers a device for the user in identity. It reads the user
// before the transaction. Then it runs the writes and the locking check in one
// transaction.
//
// If the user has an active device with the same identity public key and peer
// public key, Register returns the ID of that device and adds no device. Thus,
// a client can send the request again after a lost response.
//
// Each failed credential check of an existing user increases the wait before
// the next check. During the wait, Register does not check the credentials.
//
// Register returns ErrRequestInvalid if the input or the credentials are not
// valid. For the credentials, the error also matches ErrCredentialsRejected.
// It returns a TooManyAttemptsError, which matches ErrTooManyAttempts,
// if the user must wait before the next credential check. It returns
// ErrUserLocked, ErrUserReachMaxDevices, ErrUserExists, ErrPhoneExists, or
// ErrDeviceExists if the data does not permit the request. It returns ErrBusy
// if a new try can succeed. It returns ErrInternal for any other failure.
func (u *Usecase) Register(
	ctx context.Context,
	identity *Identity,
	req *Request,
) (*Response, error) {
	err := u.verifyInput(identity, req)
	if err != nil {
		return nil, err
	}

	storedUser, err := u.getUser(ctx, identity)
	if err != nil {
		return nil, err
	}
	// This check uses the replica and stops a request during the wait before
	// the transaction. Only a successful check clears the wait, and it runs
	// after the wait. Thus, an old replica row does not show a wait that the
	// primary does not have. lockAndCheck checks the wait again on the locked row.
	err = u.checkRetryWait(storedUser)
	if err != nil {
		return nil, err
	}

	deviceID, err := u.generateDeviceID()
	if err != nil {
		return nil, err
	}

	if storedUser == nil {
		if err = u.createUserAndDevice(ctx, identity, req, deviceID); err != nil {
			return nil, err
		}
		return &Response{DeviceID: deviceID.String()}, nil
	}

	existingID, err := u.checkAndCreateDevice(ctx, identity, req, deviceID)
	if err != nil {
		return nil, err
	}
	if existingID != 0 {
		deviceID = existingID
	}
	return &Response{DeviceID: deviceID.String()}, nil
}

func (u *Usecase) verifyInput(
	identity *Identity,
	req *Request,
) error {
	if identity == nil || req == nil {
		return ErrRequestInvalid
	}
	// The client sends the Argon2id credential, not the password. Thus, a
	// credential of a different length does not come from a valid client.
	if identity.UserID.IsZero() ||
		len(req.Password) != credentialSize ||
		!user.IsValidUsername(req.Username) ||
		!user.IsValidPhoneHash(identity.PhoneHash) ||
		!device.IsValidName(req.DeviceName) {
		return ErrRequestInvalid
	}

	// A key that is not valid is an error of the client. The error wraps the
	// cause for errors.Is. The HTTP adapter does not send the cause to the client.
	err := ticket.ValidateIdentity(req.DeviceIdentityPub)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRequestInvalid, err)
	}

	err = u.keyDeriver.ValidatePeerPub(req.DevicePeerPub)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRequestInvalid, err)
	}
	return nil
}

func (u *Usecase) verifyCredentials(
	storedUser *user.Info,
	req *Request,
	identity *Identity,
) error {
	// The credential check always runs, even if the username, phone hash, or
	// external ID is wrong. Therefore, the response time does not show the cause.
	err := u.passwordHasher.Verify(
		req.Password,
		storedUser.PasswordHash,
		storedUser.PasswordKeyVersion,
	)
	usernameMatch := subtle.ConstantTimeCompare(
		bytesconv.StringToBytes(req.Username),
		bytesconv.StringToBytes(storedUser.Username),
	)
	phoneHashMatch := subtle.ConstantTimeCompare(identity.PhoneHash, storedUser.PhoneHash)
	externalIDMatch := subtle.ConstantTimeCompare(
		bytesconv.StringToBytes(identity.ExternalID),
		bytesconv.StringToBytes(storedUser.ExternalID),
	)
	identityOK := usernameMatch&phoneHashMatch&externalIDMatch == 1

	if err != nil {
		return u.mapPasswordError(err)
	}
	if !identityOK {
		return ErrRequestInvalid
	}
	return nil
}

func (u *Usecase) generateDeviceID() (device.ID, error) {
	id, err := u.intGenerator.Next()
	if err != nil || id == 0 {
		u.logger.Error("failed to generate ID", zap.Error(err))
		return 0, ErrInternal
	}
	return device.ID(id), nil
}

// getUser reads the user without a lock. This read selects the path: a new
// user or an existing user. Do not replace it with a locking read. InnoDB in
// REPEATABLE READ then takes a gap lock for a user ID without a row. UUIDv7
// user IDs increase with time, so two first registrations hold the same gap.
// Each insert then waits for the gap lock of the other, and InnoDB ends one
// with a deadlock.
func (u *Usecase) getUser(
	ctx context.Context,
	identity *Identity,
) (*user.Info, error) {
	var storedUser *user.Info
	var err error

	err = u.db.WithDB(ctx, sql.TxSourceReplicas, func(dbCtx context.Context) error {
		storedUser, err = u.userReader.Get(dbCtx, identity.UserID, false)
		return err
	})
	if err != nil {
		return nil, u.mapDatabaseError(ctx, "failed to read user", err)
	}
	return storedUser, nil
}

func (u *Usecase) createUser(
	dbCtx context.Context,
	identity *Identity,
	req *Request,
	passwordHash []byte,
	passwordKeyVersion uint8,
) error {
	err := u.userWriter.Create(dbCtx, user.Info{
		ID:                 identity.UserID,
		ExternalID:         identity.ExternalID,
		Username:           req.Username,
		PasswordHash:       passwordHash,
		PasswordKeyVersion: passwordKeyVersion,
		PhoneHash:          identity.PhoneHash,
		State:              user.StateActive,
	})
	if err == nil {
		return nil
	}
	// Another request created the user with the same ID after the first
	// read. A new try finds the user and can succeed.
	if errors.Is(err, user.ErrAlreadyExists) {
		return ErrBusy
	}
	// Another user has the same username. A new try cannot succeed.
	if errors.Is(err, user.ErrUsernameConflict) {
		return ErrUserExists
	}
	// Another user has the phone hash of the token. A new try cannot succeed.
	// The client cannot change the phone hash, because it comes from the token.
	if errors.Is(err, user.ErrPhoneConflict) {
		return ErrPhoneExists
	}
	return u.mapDatabaseError(dbCtx, "failed to register user", err)
}

func (u *Usecase) createDevice(
	dbCtx context.Context,
	userID user.ID,
	deviceID device.ID,
	req *Request,
) error {
	err := u.deviceWriter.Create(dbCtx, device.Info{
		ID:          deviceID,
		UserID:      userID,
		Name:        req.DeviceName,
		State:       device.StateActive,
		IdentityPub: req.DeviceIdentityPub,
		PeerPub:     req.DevicePeerPub,
	})
	if err == nil {
		return nil
	}
	// A device with the same unique value, such as the identity public
	// key, exists. A new try cannot succeed.
	if errors.Is(err, device.ErrAlreadyExists) {
		return ErrDeviceExists
	}
	return u.mapDatabaseError(dbCtx, "failed to register device", err)
}

func (u *Usecase) createUserAndDevice(
	ctx context.Context,
	identity *Identity,
	req *Request,
	deviceID device.ID,
) error {
	passwordHash, passwordKeyVersion, err := u.passwordHasher.Hash(req.Password)
	if err != nil {
		return u.mapPasswordError(err)
	}

	return u.runTransaction(ctx, func(dbCtx context.Context) error {
		err = u.createUser(dbCtx, identity, req, passwordHash, passwordKeyVersion)
		if err != nil {
			return err
		}
		return u.createDevice(dbCtx, identity.UserID, deviceID, req)
	})
}

func (u *Usecase) checkAndCreateDevice(
	ctx context.Context,
	identity *Identity,
	req *Request,
	deviceID device.ID,
) (device.ID, error) {
	var (
		existingDeviceID device.ID
		failedAttempt    *failedAttemptError
		err              error
	)
	err = u.runTransaction(ctx, func(dbCtx context.Context) error {
		existingDeviceID, err = u.lockAndCheck(dbCtx, identity, req)
		// An error of the callback rolls back the transaction. The failed
		// credential check must stay, so the callback returns no error here.
		if errors.As(err, &failedAttempt) {
			return nil
		}
		if err != nil || existingDeviceID != 0 {
			return err
		}
		return u.createDevice(dbCtx, identity.UserID, deviceID, req)
	})
	if err != nil {
		return 0, err
	}
	if failedAttempt != nil {
		// The log comes after the commit. Thus, it does not show a failed check
		// that the database does not have.
		u.logFailedAttempt(identity.UserID, failedAttempt)
		return 0, errRejectedCredentials
	}
	return existingDeviceID, nil
}

// logFailedAttempt logs a failed credential check of userID. A check that sets
// a wait is a warning, because an alert uses it to find a password guess. The
// log does not contain the username, the phone hash, or the credential.
func (u *Usecase) logFailedAttempt(userID user.ID, failedAttempt *failedAttemptError) {
	if failedAttempt.retryAfter.IsZero() {
		u.logger.Info(
			"credential check failed",
			zap.String("user_id", userID.String()),
			zap.Uint8("failed_attempts", failedAttempt.failedAttempts),
		)
		return
	}
	u.logger.Warn(
		"credential check failed, user must wait",
		zap.String("user_id", userID.String()),
		zap.Uint8("failed_attempts", failedAttempt.failedAttempts),
		zap.Time("retry_after", failedAttempt.retryAfter),
	)
}

// runTransaction runs fn in one transaction. fn must return only errors of
// this use case. Transaction can also return an error of the database, for
// example if it cannot begin or commit the transaction. mappedErr keeps the
// error of fn, so that the two kinds stay separate. runTransaction converts
// only the error of the database.
func (u *Usecase) runTransaction(
	ctx context.Context,
	fn func(dbCtx context.Context) error,
) error {
	var mappedErr error
	err := u.db.Transaction(ctx, sql.TxSourcePrimary, func(dbCtx context.Context) error {
		mappedErr = fn(dbCtx)
		return mappedErr
	})
	if mappedErr != nil {
		return mappedErr
	}
	if err != nil {
		return u.mapDatabaseError(ctx, "failed to run the register transaction", err)
	}
	return nil
}

// lockAndCheck locks the user row and checks that the user can add the device
// of req. It returns the ID of the device if the user already has it as an
// active device. Then the caller must not add the device.
//
// If the credentials are not valid, lockAndCheck writes the failed check and
// returns a failedAttemptError. The caller must commit the transaction.
func (u *Usecase) lockAndCheck(
	dbCtx context.Context,
	identity *Identity,
	req *Request,
) (device.ID, error) {
	locked, err := u.userReader.Get(dbCtx, identity.UserID, true)
	if err != nil {
		return 0, u.mapDatabaseError(dbCtx, "failed to read user", err)
	}
	// locked can not be null because there is no API delete user and the existence
	// of the user was already checked before reaching at here.
	//
	// But userReader can be failed. So it just defenses.
	if locked == nil {
		return 0, ErrBusy
	}

	// The lock of the row makes the read and the write of the failed checks
	// atomic. Thus, parallel requests cannot skip the wait.
	err = u.checkRetryWait(locked)
	if err != nil {
		return 0, err
	}

	// The check uses the row that this transaction holds. Thus, the stored
	// credentials cannot change between the check and the insert.
	err = u.verifyCredentials(locked, req, identity)
	if errors.Is(err, ErrRequestInvalid) {
		return 0, u.recordFailedAttempt(dbCtx, locked)
	}
	if err != nil {
		return 0, err
	}
	if locked.State == user.StateLocked {
		return 0, ErrUserLocked
	}

	// The write is part of the transaction. If a later check fails, the
	// rollback also removes the reset.
	err = u.resetFailedAttempts(dbCtx, locked)
	if err != nil {
		return 0, err
	}

	// InnoDB REPEATABLE READ makes the read view at the first non-locking read
	// of the transaction. This read is that read, and it runs after the locking
	// read of the user. Each request adds a device of the user only while it
	// holds the user lock. Thus, this read and the count below see each device
	// that such a request added. Do not add a non-locking read before the
	// locking read. Such a read makes an older read view. The count can then
	// miss a new device, and the user can then exceed the device limit.
	//
	// A device of another user can appear after this read. Then the unique
	// index rejects the insert, and createDevice returns ErrDeviceExists.
	storedDevice, err := u.deviceReader.GetByIdentityPub(dbCtx, req.DeviceIdentityPub)
	if err != nil {
		return 0, u.mapDatabaseError(dbCtx, "failed to read device", err)
	}
	if storedDevice != nil {
		// A request that the client sent again finds the device of the first
		// request. The device check comes before the device limit, so that
		// the user with the maximum number of devices also gets the ID.
		if storedDevice.UserID == identity.UserID &&
			bytes.Equal(storedDevice.PeerPub, req.DevicePeerPub) &&
			storedDevice.State == device.StateActive {
			return storedDevice.ID, nil
		}
		// The public keys are not secret, and the request does not prove the
		// possession of the private key. Thus, the ID of a device of another
		// user must not go to the client.
		return 0, ErrDeviceExists
	}

	// The count uses the read view of the device read above.
	numDevices, err := u.userReader.CountDevices(dbCtx, identity.UserID)
	if err != nil {
		return 0, u.mapDatabaseError(dbCtx, "failed to count devices in user", err)
	}
	if user.ReachMaxDevices(numDevices) {
		return 0, ErrUserReachMaxDevices
	}
	return 0, nil
}

// checkRetryWait returns a TooManyAttemptsError if storedUser must wait before
// the next credential check. storedUser can be nil for a user that does not
// exist.
func (u *Usecase) checkRetryWait(storedUser *user.Info) error {
	wait := storedUser.RetryWait(u.now())
	if wait > 0 {
		return &TooManyAttemptsError{RetryAfter: wait}
	}
	return nil
}

// recordFailedAttempt writes one more failed credential check of locked. It
// returns a failedAttemptError with the new values after the write.
func (u *Usecase) recordFailedAttempt(dbCtx context.Context, locked *user.Info) error {
	locked.RecordFailedAttempt(u.now())
	err := u.userWriter.UpdateFailedAttempts(dbCtx, locked.ID, locked.FailedAttempts, locked.RetryAfter)
	if err != nil {
		return u.mapDatabaseError(dbCtx, "failed to record failed attempt", err)
	}
	return &failedAttemptError{
		failedAttempts: locked.FailedAttempts,
		retryAfter:     locked.RetryAfter,
	}
}

// resetFailedAttempts clears the failed credential checks of locked after a
// successful check. It does not write if locked has no failed check.
func (u *Usecase) resetFailedAttempts(dbCtx context.Context, locked *user.Info) error {
	if !locked.HasFailedAttempts() {
		return nil
	}
	err := u.userWriter.UpdateFailedAttempts(dbCtx, locked.ID, 0, time.Time{})
	if err != nil {
		return u.mapDatabaseError(dbCtx, "failed to reset failed attempts", err)
	}
	return nil
}

// mapDatabaseError converts an error of the database to an error of this use
// case. A lock conflict, for example a deadlock at commit, is temporary. The
// client can try again. mapUnknownError converts any other error. message is
// the log message for a server error.
func (u *Usecase) mapDatabaseError(
	ctx context.Context,
	message string,
	err error,
) error {
	if sql.IsLockConflict(err) {
		return ErrBusy
	}
	return u.mapUnknownError(ctx, message, err)
}

// mapUnknownError converts an error that this use case does not define to an
// error of this use case. If the deadline of ctx expired, the server is busy
// and the client can try again. mapUnknownError does not log this case,
// because the access log records each response status. Any other error is a
// server error. mapUnknownError logs it and hides the cause from the client.
func (u *Usecase) mapUnknownError(
	ctx context.Context,
	message string,
	err error,
) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrBusy
	}

	if errors.Is(ctx.Err(), context.Canceled) {
		u.logger.Debug(message, zap.Error(err))
	} else {
		u.logger.Error(message, zap.Error(err))
	}

	return ErrInternal
}

// mapPasswordError converts an error of the password hasher to an error of
// this use case. A wrong credential is a client error. Any other error is a
// server error. mapPasswordError logs it and hides the cause from the client.
// The error of ErrPasswordKeyUnknown contains the key version, and not the hash
// or the key.
func (u *Usecase) mapPasswordError(err error) error {
	if errors.Is(err, ErrPasswordMismatch) {
		return ErrRequestInvalid
	}
	u.logger.Error("failed to hash or verify password", zap.Error(err))
	return ErrInternal
}
