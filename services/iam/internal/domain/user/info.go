/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 *  SPDX-License-Identifier: Apache-2.0
 */

package user

import (
	"math"
	"time"
)

const maxDevices = 5

// The wait after a failed credential check increases with the number of
// failures. It slows a password guess for one user.
const (
	// shortWaitAttempts is the number of failures that starts shortWait.
	shortWaitAttempts = 3
	shortWait         = 15 * time.Minute

	// longWaitAttempts is the number of failures that starts longWait.
	longWaitAttempts = 6
	longWait         = 24 * time.Hour
)

type Info struct {
	ID                 ID
	ExternalID         string
	Username           string
	PasswordHash       []byte
	PasswordKeyVersion uint8
	PhoneHash          []byte
	State              State
	AllowSearchPhone   bool

	// FailedAttempts is the number of failed credential checks since the last
	// successful check. The value stops at math.MaxUint8.
	FailedAttempts uint8

	// RetryAfter is the time before which a credential check must not run. The
	// zero value means no wait.
	RetryAfter time.Time

	CreatedAt time.Time
	UpdatedAt time.Time
}

func ReachMaxDevices(numDevices uint8) bool {
	return numDevices >= maxDevices
}

// RetryWait returns the time that remains at now before a credential check can
// run. It returns zero if no wait remains.
func (info *Info) RetryWait(now time.Time) time.Duration {
	if info == nil || info.RetryAfter.IsZero() {
		return 0
	}
	return max(info.RetryAfter.Sub(now), 0)
}

// RecordFailedAttempt adds one failed credential check at now. It sets
// RetryAfter from the new number of failures: shortWait from shortWaitAttempts,
// and longWait from longWaitAttempts. The counter does not wrap, because a
// wrapped counter removes the wait.
func (info *Info) RecordFailedAttempt(now time.Time) {
	if info == nil {
		return
	}
	if info.FailedAttempts < math.MaxUint8 {
		info.FailedAttempts++
	}

	switch {
	case info.FailedAttempts >= longWaitAttempts:
		info.RetryAfter = now.Add(longWait)

	case info.FailedAttempts >= shortWaitAttempts:
		info.RetryAfter = now.Add(shortWait)

	default:
		info.RetryAfter = time.Time{}
	}
}

// HasFailedAttempts returns true if the user has a failed credential check or a
// wait that a successful check must clear.
func (info *Info) HasFailedAttempts() bool {
	return info != nil && (info.FailedAttempts != 0 || !info.RetryAfter.IsZero())
}
