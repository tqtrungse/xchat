/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package revoketoken

import (
	"context"
	"time"

	"xchat/services/iam/internal/domain/token"

	"xchat/pkg/database/sql"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Writer struct{}

// NewWriter creates the MySQL writer used to create/update/delete token.
func NewWriter() Writer {
	return Writer{}
}

// Upsert records that the token is revoked until expiresAt. If the token is
// already revoked, Upsert keeps the old row and returns no error.
func (w *Writer) Upsert(dbCtx context.Context, id token.ID, expiresAt time.Time) error {
	db, err := sql.ExtractDB(dbCtx)
	if err != nil {
		return err
	}

	return db.(*gorm.DB).
		Clauses(clause.OnConflict{DoNothing: true}).
		Create(&RevokedToken{
			ID:        id,
			ExpiresAt: expiresAt,
		}).
		Error
}
