/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package register

import (
	"context"

	"xchat/services/iam/internal/domain/device"
	"xchat/services/iam/internal/domain/user"
)

type KeyDeriver interface {
	ValidatePeerPub(peerPub []byte) error
}

type PasswordHasher interface {
	// Hash returns ErrPasswordTooLong if password is longer than the hasher
	// accepts. It returns ErrPasswordHasherBusy if ctx ends before the hasher
	// has free capacity.
	Hash(ctx context.Context, password []byte) ([]byte, error)
	// Verify returns ErrPasswordMismatch if password does not match hash. It
	// returns ErrPasswordTooLong if password is longer than the hasher accepts.
	// It returns ErrPasswordHasherBusy if ctx ends before the hasher has free
	// capacity.
	Verify(ctx context.Context, password []byte, hash []byte) error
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
