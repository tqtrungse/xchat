/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package register

import (
	"errors"
	"time"
)

// The use case returns these errors to the HTTP adapter.
var (
	ErrRequestInvalid      = errors.New("invalid client request")
	ErrUserLocked          = errors.New("user is locked")
	ErrUserReachMaxDevices = errors.New("user reach max devices")
	ErrUserExists          = errors.New("user is already registered or username is already in use")
	ErrPhoneExists         = errors.New("phone number is already registered to another user")
	ErrDeviceExists        = errors.New("device is already registered or peer-pub/identity-pub is already in use")
	ErrInternal            = errors.New("internal error")
	ErrBusy                = errors.New("retry again")
	ErrTooManyAttempts     = errors.New("too many failed credential attempts")

	// ErrCredentialsRejected marks an ErrRequestInvalid that comes from a wrong
	// credential, username, phone hash, or external ID. An error with it also matches
	// ErrRequestInvalid. The response must be the same as for ErrRequestInvalid.
	// The HTTP adapter uses the mark only for the rejection stats.
	ErrCredentialsRejected = errors.New("credentials are rejected")
)

// TooManyAttemptsError is the error for a user that must wait before the next
// credential check. errors.Is(err, ErrTooManyAttempts) is true for it.
type TooManyAttemptsError struct {
	// RetryAfter is the time that remains before the next credential check.
	RetryAfter time.Duration
}

func (e *TooManyAttemptsError) Error() string {
	return ErrTooManyAttempts.Error()
}

func (e *TooManyAttemptsError) Unwrap() error {
	return ErrTooManyAttempts
}

// The PasswordHasher port returns these errors to the use case. They are not
// errors of the use case. mapPasswordError converts them.
var (
	// ErrPasswordMismatch means that the credential does not match the stored
	// hash.
	ErrPasswordMismatch = errors.New("password does not match")

	// ErrPasswordKeyUnknown means that no configured key has the version of a
	// stored hash.
	ErrPasswordKeyUnknown = errors.New("password key version is not configured")
)
