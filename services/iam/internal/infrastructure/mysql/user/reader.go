/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package user

import (
	"context"
	"errors"
	"math"

	"xchat/services/iam/internal/domain/user"
	"xchat/services/iam/internal/infrastructure/mysql/device"

	"xchat/pkg/database/sql"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Reader struct{}

// NewReader creates the MySQL reader used to get/list user.
func NewReader() Reader {
	return Reader{}
}

func (r *Reader) Get(dbCtx context.Context, userID user.ID, locking bool) (*user.Info, error) {
	db, err := sql.ExtractDB(dbCtx)
	if err != nil {
		return nil, err
	}

	userQuery := db.(*gorm.DB).Where("id = ?", userID)
	if locking {
		userQuery = userQuery.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate})
	}

	var record User
	err = userQuery.
		Take(&record).
		Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}

	// InnoDB REPEATABLE READ makes the read view at the first non-locking read
	// of the transaction. For a caller that passes locking=true, this count is
	// that read. It runs after the locking read of the user. Thus, it sees each
	// device from a commit that released the user lock. Do not add a non-locking
	// read before this count. Such a read makes an older read view. The count
	// can then miss a new device. The user can then exceed the device limit.
	var numDevices int64
	err = db.(*gorm.DB).
		Model(&device.Device{}).
		Where("user_id = ?", userID).
		Count(&numDevices).
		Error
	if err != nil {
		return nil, err
	}

	return &user.Info{
		ID:               record.ID,
		ExternalID:       record.ExternalID,
		Username:         record.Username,
		PasswordHash:     record.PasswordHash,
		PhoneHash:        record.PhoneHash,
		State:            record.State,
		AllowSearchPhone: record.AllowSearchPhone,
		// numDevices above math.MaxUint8 must not wrap. A wrapped value can pass
		// the device limit.
		NumDevices: uint8(min(numDevices, math.MaxUint8)),
		CreatedAt:  record.CreatedAt,
		UpdatedAt:  record.UpdatedAt,
	}, nil
}
