/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package ratelimit

// Reason tells if the limiter allows a request, or which limit rejects it.
type Reason uint8

const (
	// Allowed means the limiter allows the request.
	Allowed Reason = iota

	// Limited means the bucket of the key has no token.
	Limited

	// Capacity means the key has no bucket and the table is full.
	Capacity

	// GroupCapacity means the key has no bucket and its group has the
	// maximum number of buckets. See GroupLimit.
	GroupCapacity
)

// Decision is the result of Allow. The zero value allows the request.
type Decision struct {
	Reason Reason

	// RetryAfter is the time in whole seconds that the caller must wait
	// before it tries again. It is 0 for an allowed request, and 1 or more
	// for a rejection.
	RetryAfter int
}

// Overloaded reports if a full table rejects the request. A full table is a
// server problem, not a caller quota. An HTTP server answers 503 for it, and
// 429 for other rejections.
func (d Decision) Overloaded() bool {
	return d.Reason == Capacity
}
