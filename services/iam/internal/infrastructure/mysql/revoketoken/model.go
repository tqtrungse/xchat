/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package revoketoken

import (
	"time"

	"xchat/services/iam/internal/domain/token"
)

// RevokedToken is a row of the revoked_tokens table.
type RevokedToken struct {
	ID        token.ID `gorm:"primaryKey"`
	ExpiresAt time.Time
	CreatedAt time.Time `gorm:"->"`
}
