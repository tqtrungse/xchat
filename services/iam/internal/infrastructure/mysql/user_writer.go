/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package mysql

import (
	"context"
	"fmt"

	"xchat/services/iam/internal/domain/user"
	"xchat/services/iam/internal/infrastructure/mysql/model"

	"xchat/pkg/database/sql"
)

// The names of the unique indexes of the users table. The file
// db/schemas/users.schema defines them.
const (
	usernameIndexName  = "unique_index_users_on_username"
	phoneHashIndexName = "unique_index_users_on_phone_hash"
)

type UserWriter struct{}

// NewUserWriter creates the MySQL writer used to create/update/delete user.
func NewUserWriter() UserWriter {
	return UserWriter{}
}

func (uw *UserWriter) Create(dbCtx context.Context, info user.Info) error {
	db, err := gormDB(dbCtx)
	if err != nil {
		return err
	}

	userModel := &model.User{
		ID:               info.ID,
		ExternalID:       info.ExternalID,
		Username:         info.Username,
		PasswordHash:     info.PasswordHash,
		PhoneHash:        info.PhoneHash,
		State:            info.State,
		AllowSearchPhone: info.AllowSearchPhone,
	}
	err = db.Create(userModel).Error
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
