/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 *  SPDX-License-Identifier: Apache-2.0
 */

package user

import "time"

const maxDevices = 5

type Info struct {
	ID                 ID
	ExternalID         string
	Username           string
	PasswordHash       []byte
	PasswordKeyVersion uint8
	PhoneHash          []byte
	State              State
	AllowSearchPhone   bool
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

func ReachMaxDevices(numDevices uint8) bool {
	return numDevices >= maxDevices
}
