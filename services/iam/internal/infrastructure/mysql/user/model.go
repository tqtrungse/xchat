/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package user

import (
	"time"

	"xchat/services/iam/internal/domain/user"
)

type User struct {
	ID                 user.ID `gorm:"primaryKey"`
	ExternalID         string  `gorm:"<-:create"`
	Username           string
	PasswordHash       []byte
	PasswordKeyVersion uint8
	PhoneHash          []byte
	State              user.State
	AllowSearchPhone   bool
	FailedAttempts     uint8      `gorm:"<-:update"`
	RetryAfter         *time.Time `gorm:"<-:update"`
	CreatedAt          time.Time  `gorm:"->"`
	UpdatedAt          time.Time  `gorm:"->;<-:update"`
}
