/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package mysql

import (
	"context"
	"errors"
	"time"

	"xchat/services/iam/internal/domain/user"
	"xchat/services/iam/internal/infrastructure/mysql/model"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type UserReader struct{}

// NewUserReader creates the MySQL reader used to get/list user.
func NewUserReader() UserReader {
	return UserReader{}
}

func (ur *UserReader) Get(dbCtx context.Context, userID user.ID, locking bool) (*user.Info, error) {
	db, err := gormDB(dbCtx)
	if err != nil {
		return nil, err
	}

	type Record struct {
		ID               user.ID
		ExternalID       string
		Username         string
		PasswordHash     []byte
		PhoneHash        []byte
		State            user.State
		AllowSearchPhone bool
		NumDevices       uint8
		CreatedAt        time.Time
		UpdatedAt        time.Time
	}

	if locking {
		db = db.Clauses(clause.Locking{
			Strength: clause.LockingStrengthUpdate,
		})
	}

	var record Record
	err = db.
		Model(&model.User{}).
		Select([]string{
			"users.id",
			"users.external_id",
			"users.username",
			"users.password_hash",
			"users.phone_hash",
			"users.state",
			"users.allow_search_phone",
			"COUNT(devices.id) AS num_devices",
			"users.created_at",
			"users.updated_at",
		}).
		Joins("LEFT JOIN devices ON users.id = devices.user_id AND devices.deleted_at IS NULL").
		Where("users.id = ?", userID).
		Group("users.id").
		Take(&record).
		Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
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
		NumDevices:       record.NumDevices,
		CreatedAt:        record.CreatedAt,
		UpdatedAt:        record.UpdatedAt,
	}, nil
}
