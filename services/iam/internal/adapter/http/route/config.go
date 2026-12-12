/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"fmt"
	"math"
	"time"

	"xchat/pkg/config"
	"xchat/pkg/ratelimit"
)

const (
	defaultRegisterDeviceTimeout    = 3 * time.Second
	defaultIssueDeviceTicketTimeout = time.Second
)

// Config holds the settings of the API routes.
type Config struct {
	// RegisterDeviceTimeout is the maximum time that POST /api/device/register
	// gives to the use case. After this time, the client gets 503 and can try
	// again. The value must be less than the HTTP write timeout, so that the
	// server can write the error response. A negative value disables the
	// deadline.
	//
	// Default: 3s
	RegisterDeviceTimeout time.Duration

	// IssueDeviceTicketTimeout is the maximum time that POST /api/device/ticket
	// gives to the use case. After this time, the client gets 503 and can try
	// again. The value must be less than the HTTP write timeout, so that the
	// server can write the error response. A negative value disables the
	// deadline.
	//
	// Default: 1s
	IssueDeviceTicketTimeout time.Duration

	// IssueDeviceTicketRateLimitInterval is the time that POST /api/device/ticket
	// takes to refill one token of a user. Zero or a negative value uses the
	// default of pkg/ratelimit.
	IssueDeviceTicketRateLimitInterval time.Duration

	// IssueDeviceTicketRateLimitBurst is the maximum number of tickets that a
	// user can request before the limit applies. Zero or a negative value uses
	// the default of pkg/ratelimit.
	IssueDeviceTicketRateLimitBurst int

	// IssueDeviceTicketRateLimitMaxEntries is the maximum number of users with
	// an active bucket at once. Zero or a negative value uses the default of
	// pkg/ratelimit.
	IssueDeviceTicketRateLimitMaxEntries int

	// IssueDeviceTicketRateLimitPeakUsersPerSecond is the highest number of
	// different users per second that IAM must accept on POST
	// /api/device/ticket, for example when the hub restarts and all devices
	// connect again. Validate uses it to check the size of the limiter table.
	// Zero disables the check.
	IssueDeviceTicketRateLimitPeakUsersPerSecond int
}

// LoadConfig reads the settings of the API routes and applies the defaults. A
// nil loader is an empty source. The caller must call Validate before it uses
// the config. LoadConfig returns an error if a value has a wrong type.
func LoadConfig(loader config.Loader) (Config, error) {
	var (
		c   Config
		err error
	)
	if loader != nil {
		c.RegisterDeviceTimeout, err = loader.GetDuration("HTTP_REGISTER_DEVICE_TIMEOUT")
		if err != nil {
			return Config{}, err
		}

		c.IssueDeviceTicketTimeout, err = loader.GetDuration("HTTP_ISSUE_DEVICE_TICKET_TIMEOUT")
		if err != nil {
			return Config{}, err
		}

		c.IssueDeviceTicketRateLimitInterval, err = loader.GetDuration("HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_INTERVAL")
		if err != nil {
			return Config{}, err
		}

		c.IssueDeviceTicketRateLimitBurst, err = loader.GetInt("HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_BURST")
		if err != nil {
			return Config{}, err
		}

		c.IssueDeviceTicketRateLimitMaxEntries, err = loader.GetInt("HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_MAX_ENTRIES")
		if err != nil {
			return Config{}, err
		}

		c.IssueDeviceTicketRateLimitPeakUsersPerSecond, err = loader.GetInt("HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_PEAK_USERS_PER_SECOND")
		if err != nil {
			return Config{}, err
		}
	}
	c.applyDefault()
	return c, nil
}

// IssueDeviceTicketRateLimit gives the limiter config of POST
// /api/device/ticket. Each zero or negative field has the default of
// pkg/ratelimit, so the values are the ones that the Limiter uses.
func (c *Config) IssueDeviceTicketRateLimit() ratelimit.Config {
	return ratelimit.Config{
		Interval:   c.IssueDeviceTicketRateLimitInterval,
		Burst:      c.IssueDeviceTicketRateLimitBurst,
		MaxEntries: c.IssueDeviceTicketRateLimitMaxEntries,
	}.WithDefaults()
}

// Validate checks that the limiter table of POST /api/device/ticket has room
// for the peak number of users.
//
// A user keeps a slot for at least one interval after one request, and for k
// intervals after k requests. Thus, at the peak, the table holds at least
// peak users per second * interval in seconds. A smaller table answers 503 to
// users that did not use their quota. The check is a lower bound: a user that
// sends more requests needs more room, so give the peak with headroom.
func (c *Config) Validate() error {
	peak := c.IssueDeviceTicketRateLimitPeakUsersPerSecond
	if peak < 0 {
		return fmt.Errorf(
			"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_PEAK_USERS_PER_SECOND must not be negative, got %d",
			peak,
		)
	}
	if peak == 0 {
		return nil
	}

	limit := c.IssueDeviceTicketRateLimit()
	// Float math, because peak * interval in nanoseconds can overflow int64.
	need := math.Ceil(float64(peak) * limit.Interval.Seconds())
	if float64(limit.MaxEntries) < need {
		return fmt.Errorf(
			"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_MAX_ENTRIES is %d, but %d users per second with an interval of %s need at least %.0f entries",
			limit.MaxEntries,
			peak,
			limit.Interval,
			need,
		)
	}
	return nil
}

// applyDefault puts the default value in each timeout that is zero. A negative
// timeout stays negative, because it disables that deadline.
func (c *Config) applyDefault() {
	if c.RegisterDeviceTimeout == 0 {
		c.RegisterDeviceTimeout = defaultRegisterDeviceTimeout
	}
	if c.IssueDeviceTicketTimeout == 0 {
		c.IssueDeviceTicketTimeout = defaultIssueDeviceTicketTimeout
	}
}
