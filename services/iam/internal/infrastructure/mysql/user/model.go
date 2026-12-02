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
	ID               user.ID `gorm:"primaryKey;autoIncrement:false"`
	ExternalID       string  `gorm:"<-:create"`
	Username         string  `gorm:"<-:create"`
	PasswordHash     []byte
	PhoneHash        []byte `gorm:"<-:create"`
	State            user.State
	AllowSearchPhone bool
	CreatedAt        time.Time `gorm:"->"`
	UpdatedAt        time.Time `gorm:"->;<-:update"`
}
