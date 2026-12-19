/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package user

import (
	"context"
	"fmt"
	"time"

	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/database/sql"

	"gorm.io/gorm"
)

// The names of the unique indexes of the users table. The file
// db/schemas/users.schema defines them.
const (
	usernameIndexName  = "unique_index_users_on_username"
	phoneHashIndexName = "unique_index_users_on_phone_hash"
)

type Writer struct{}

// NewWriter creates the MySQL writer used to create/update/delete user.
func NewWriter() Writer {
	return Writer{}
}

func (w *Writer) Create(dbCtx context.Context, info user.Info) error {
	db, err := sql.ExtractDB(dbCtx)
	if err != nil {
		return err
	}

	err = db.(*gorm.DB).
		Create(&User{
			ID:                 info.ID,
			ExternalID:         info.ExternalID,
			Username:           info.Username,
			PasswordHash:       info.PasswordHash,
			PasswordKeyVersion: info.PasswordKeyVersion,
			PhoneHash:          info.PhoneHash,
			State:              info.State,
			AllowSearchPhone:   info.AllowSearchPhone,
		}).
		Error
	if err == nil {
		return nil
	}

	key, duplicate := sql.DuplicateKey(err)
	if !duplicate {
		return err
	}

	switch key {
	case "PRIMARY":
		return fmt.Errorf("%w: %w", user.ErrAlreadyExists, err)
	case usernameIndexName:
		return fmt.Errorf("%w: %w", user.ErrUsernameConflict, err)
	case phoneHashIndexName:
		return fmt.Errorf("%w: %w", user.ErrPhoneConflict, err)
	default:
		return err
	}
}

// UpdateFailedAttempts writes the number of failed credential checks and the
// retry time of the user. A zero retryAfter writes NULL. The value is stored in
// UTC.
func (w *Writer) UpdateFailedAttempts(
	dbCtx context.Context,
	userID user.ID,
	failedAttempts uint8,
	retryAfter time.Time,
) error {
	db, err := sql.ExtractDB(dbCtx)
	if err != nil {
		return err
	}

	var storedRetryAfter *time.Time
	if !retryAfter.IsZero() {
		utcRetryAfter := retryAfter.UTC()
		storedRetryAfter = &utcRetryAfter
	}

	return db.(*gorm.DB).
		Model(&User{}).
		Where("id = ?", userID).
		Updates(map[string]any{
			"failed_attempts": failedAttempts,
			"retry_after":     storedRetryAfter,
		}).
		Error
}
