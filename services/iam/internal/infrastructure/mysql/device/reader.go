/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package device

import (
	"context"
	"errors"

	"xchat/services/iam/internal/application/device/issueticket"
	"xchat/services/iam/internal/domain/device"
	"xchat/services/iam/internal/domain/token"
	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/database/sql"

	"gorm.io/gorm"
)

type Reader struct{}

// NewReader creates the MySQL reader used to get device.
func NewReader() Reader {
	return Reader{}
}

// GetMeta reads the user ID of the owner, the state, and the identity public
// key of the device. It returns nil if the device does not exist or is
// deleted. The soft delete of Device adds the deleted_at condition.
func (r *Reader) GetMeta(dbCtx context.Context, tokenID token.ID, deviceID device.ID) (*issueticket.DeviceMeta, error) {
	val, err := sql.ExtractDB(dbCtx)
	if err != nil {
		return nil, err
	}
	db := val.(*gorm.DB)

	type record struct {
		TokenRevoked bool
		UserID       user.ID
		UserState    user.State
		State        device.State
		IdentityPub  []byte
	}

	// The users table also has the columns id and state. Each column must
	// have its table name, or MySQL rejects the query as ambiguous.
	var deviceRecord record

	subQuery := db.
		Table("revoked_tokens").
		Select("1").
		Where("id = ?", tokenID).
		Where("expires_at > CURRENT_TIMESTAMP(3)")

	err = db.
		Model(&Device{}).
		Select(
			"EXISTS(?) AS token_revoked, users.id AS user_id, users.state AS user_state, devices.state, devices.identity_pub",
			subQuery,
		).
		Joins("INNER JOIN users ON users.id = devices.user_id").
		Where("devices.id = ?", deviceID).
		Take(&deviceRecord).
		Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}

	return &issueticket.DeviceMeta{
		TokenRevoked: deviceRecord.TokenRevoked,
		UserID:       deviceRecord.UserID,
		UserState:    deviceRecord.UserState,
		State:        deviceRecord.State,
		IdentityPub:  deviceRecord.IdentityPub,
	}, nil
}

// GetByIdentityPub reads the device that has identityPub. The device can
// belong to any user. It returns nil if the device does not exist or is
// deleted. The soft delete of Device adds the deleted_at condition.
//
// The query uses unique_index_devices_on_identity_pub. The index permits only
// one device that is not deleted for each identity public key.
func (r *Reader) GetByIdentityPub(dbCtx context.Context, identityPub []byte) (*device.Info, error) {
	db, err := sql.ExtractDB(dbCtx)
	if err != nil {
		return nil, err
	}

	var deviceRecord Device
	err = db.(*gorm.DB).
		Where("identity_pub = ?", identityPub).
		Take(&deviceRecord).
		Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}

	return &device.Info{
		ID:          deviceRecord.ID,
		UserID:      deviceRecord.UserID,
		Name:        deviceRecord.Name,
		State:       deviceRecord.State,
		PeerPub:     deviceRecord.PeerPub,
		IdentityPub: deviceRecord.IdentityPub,
		CreatedAt:   deviceRecord.CreatedAt,
		UpdatedAt:   deviceRecord.UpdatedAt,
		SeenAt:      deviceRecord.SeenAt,
	}, nil
}
