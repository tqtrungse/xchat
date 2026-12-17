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
// Register returns ErrRequestInvalid if the input or the credentials are not
// valid. It returns ErrUserLocked, ErrUserReachMaxDevices, ErrUserExists,
// ErrPhoneExists, or ErrDeviceExists if the data does not permit the request.
// It returns ErrBusy if a new try can succeed. It returns ErrInternal for any
// other failure.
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
	phoneHash []byte,
) error {
	// The credential check always runs, even if the username or the phone is
	// wrong. Therefore, the response time does not show the cause.
	err := u.passwordHasher.Verify(
		req.Password,
		storedUser.PasswordHash,
		storedUser.PasswordKeyVersion,
	)
	usernameMatch := subtle.ConstantTimeCompare(
		bytesconv.StringToBytes(req.Username),
		bytesconv.StringToBytes(storedUser.Username),
	)
	phoneHashMatch := subtle.ConstantTimeCompare(phoneHash, storedUser.PhoneHash)
	identityOK := usernameMatch&phoneHashMatch == 1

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
// REPEATABLE READ then takes a gap lock for a user ID without a row. Snowflake
// IDs increase, so two first registrations hold the same gap. Each insert then
// waits for the gap lock of the other, and InnoDB ends one with a deadlock.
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
		err              error
	)
	err = u.runTransaction(ctx, func(dbCtx context.Context) error {
		existingDeviceID, err = u.lockAndCheck(dbCtx, identity.UserID, req, identity.PhoneHash)
		if err != nil || existingDeviceID != 0 {
			return err
		}
		return u.createDevice(dbCtx, identity.UserID, deviceID, req)
	})
	if err != nil {
		return 0, err
	}
	return existingDeviceID, nil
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
func (u *Usecase) lockAndCheck(
	dbCtx context.Context,
	userID user.ID,
	req *Request,
	phoneHash []byte,
) (device.ID, error) {
	locked, err := u.userReader.Get(dbCtx, userID, true)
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

	// The check uses the row that this transaction holds. Thus, the stored
	// credentials cannot change between the check and the insert.
	err = u.verifyCredentials(locked, req, phoneHash)
	if err != nil {
		return 0, err
	}
	if locked.State == user.StateLocked {
		return 0, ErrUserLocked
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
		if storedDevice.UserID == userID &&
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
	numDevices, err := u.userReader.CountDevices(dbCtx, userID)
	if err != nil {
		return 0, u.mapDatabaseError(dbCtx, "failed to count devices in user", err)
	}
	if user.ReachMaxDevices(numDevices) {
		return 0, ErrUserReachMaxDevices
	}
	return 0, nil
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
