/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package user

import "errors"

var (
	// ErrAlreadyExists means that a user with the same ID exists.
	ErrAlreadyExists = errors.New("user already exists")

	// ErrUsernameConflict means that another user has the same username.
	ErrUsernameConflict = errors.New("username conflicts with another user")

	// ErrPhoneConflict means that another user has the same phone hash.
	ErrPhoneConflict = errors.New("phone hash conflicts with another user")
)
