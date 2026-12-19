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

	userQuery := db.(*gorm.DB)
	userQuery = userQuery.Where("id = ?", userID)
	if locking {
		userQuery = userQuery.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate})
	}

	var record User
	if err = userQuery.Take(&record).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}

	info := &user.Info{
		ID:                 record.ID,
		ExternalID:         record.ExternalID,
		Username:           record.Username,
		PasswordHash:       record.PasswordHash,
		PasswordKeyVersion: record.PasswordKeyVersion,
		PhoneHash:          record.PhoneHash,
		State:              record.State,
		AllowSearchPhone:   record.AllowSearchPhone,
		CreatedAt:          record.CreatedAt,
		UpdatedAt:          record.UpdatedAt,
		FailedAttempts:     record.FailedAttempts,
	}
	if record.RetryAfter != nil {
		info.RetryAfter = *record.RetryAfter
	}
	return info, nil
}

func (r *Reader) CountDevices(dbCtx context.Context, userID user.ID) (uint8, error) {
	db, err := sql.ExtractDB(dbCtx)
	if err != nil {
		return 0, err
	}

	var numDevices int64
	err = db.(*gorm.DB).
		Model(&device.Device{}).
		Where("user_id = ?", userID).
		Count(&numDevices).
		Error
	if err != nil {
		return 0, err
	}
	// numDevices above math.MaxUint8 must not wrap. A wrapped value can pass
	// the device limit.
	return uint8(min(numDevices, math.MaxUint8)), nil
}
