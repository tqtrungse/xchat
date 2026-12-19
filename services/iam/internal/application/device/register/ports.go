/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package register

import (
	"context"
	"time"

	"xchat/services/iam/internal/domain/device"
	"xchat/services/iam/internal/domain/user"
)

type KeyDeriver interface {
	ValidatePeerPub(peerPub []byte) error
}

type PasswordHasher interface {
	// Hash returns the keyed hash of credential and the version of the key.
	Hash(credential []byte) (hash []byte, version uint8, err error)

	// Verify returns ErrPasswordMismatch if credential does not match hash. It
	// returns ErrPasswordKeyUnknown if the key of version is not configured.
	Verify(credential, hash []byte, version uint8) error
}

type UserReader interface {
	// Get reads the user. It returns nil if the user does not exist. If locking
	// is true, Get locks the user row until the transaction ends.
	Get(dbCtx context.Context, userID user.ID, locking bool) (*user.Info, error)

	// CountDevices returns the number of devices of the user that are not
	// deleted. It returns math.MaxUint8 for a larger number. In a transaction,
	// the caller must not run a non-locking read before Get with locking true.
	// Then the count sees each device from a commit that released the user lock.
	CountDevices(dbCtx context.Context, userID user.ID) (uint8, error)
}

type UserWriter interface {
	Create(dbCtx context.Context, user user.Info) error

	// UpdateFailedAttempts writes the number of failed credential checks and the
	// retry time of the user. A zero retryAfter means no wait. The caller must
	// hold the lock of the user row.
	UpdateFailedAttempts(dbCtx context.Context, userID user.ID, failedAttempts uint8, retryAfter time.Time) error
}

type DeviceReader interface {
	// GetByIdentityPub reads the device that has identityPub. The device can
	// belong to any user. It returns nil if no such device exists. It does not
	// return a deleted device.
	GetByIdentityPub(dbCtx context.Context, identityPub []byte) (*device.Info, error)
}

type DeviceWriter interface {
	Create(dbCtx context.Context, device device.Info) error
}
