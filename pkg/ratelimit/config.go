/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package ratelimit

import "time"

const (
	defaultInterval   = 5 * time.Second
	defaultBurst      = 20
	defaultMaxEntries = 16384
)

// Config sets the quota and the table size of a Limiter. New replaces a zero
// or negative field with its default.
type Config struct {
	// Interval is the time to refill one token. After a key uses its full
	// burst, it can send one request in each Interval.
	//
	// Default: 5s
	Interval time.Duration

	// Burst is the maximum number of tokens in a bucket. Each request uses
	// one token.
	//
	// Default: 20
	Burst int

	// MaxEntries is the maximum number of buckets in memory. When the table
	// is full, Allow rejects a new key with Capacity. The limiter does not
	// remove an active bucket to make space, so new keys cannot reset the
	// quota of other keys.
	//
	// Default: 16384
	MaxEntries int
}

// WithDefaults gives a copy of c with the default in each zero or negative
// field. New uses the same values, so a caller can check the config that the
// Limiter uses, for example the table size at startup.
func (c Config) WithDefaults() Config {
	c.applyDefault()
	return c
}

// applyDefault replaces each zero or negative field with its default.
func (c *Config) applyDefault() {
	if c.Interval <= 0 {
		c.Interval = defaultInterval
	}
	if c.Burst <= 0 {
		c.Burst = defaultBurst
	}
	if c.MaxEntries <= 0 {
		c.MaxEntries = defaultMaxEntries
	}
}
