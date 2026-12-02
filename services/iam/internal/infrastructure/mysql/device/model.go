/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package device

import (
	"time"

	"xchat/services/iam/internal/domain/device"
	"xchat/services/iam/internal/domain/user"

	"gorm.io/gorm"
)

type Device struct {
	ID          device.ID `gorm:"primaryKey;autoIncrement:false"`
	UserID      user.ID   `gorm:"<-:create"`
	Name        string
	State       device.State
	PeerPub     []byte         `gorm:"<-:create"`
	IdentityPub []byte         `gorm:"<-:create"`
	CreatedAt   time.Time      `gorm:"->"`
	UpdatedAt   time.Time      `gorm:"<-:update"`
	SeenAt      time.Time      `gorm:"<-:update"`
	DeletedAt   gorm.DeletedAt `gorm:"->"`
}
