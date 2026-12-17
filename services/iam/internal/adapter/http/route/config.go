/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"xchat/pkg/config"
	"xchat/pkg/ratelimit"
)

const (
	defaultRegisterDeviceTimeout    = 3 * time.Second
	defaultIssueDeviceTicketTimeout = time.Second
	defaultLogoutTimeout            = time.Second
)

// Config holds the settings of the API routes.
type Config struct {
	// RegisterDeviceTimeout is the maximum time that POST /api/device/register
	// gives to the use case. After this time, the client gets 503 and can try
	// again. The value must be positive and less than the HTTP write timeout,
	// so that the server can write the error response.
	//
	// Default: 3s
	RegisterDeviceTimeout time.Duration

	// IssueDeviceTicketTimeout is the maximum time that POST /api/device/ticket
	// gives to the use case. After this time, the client gets 503 and can try
	// again. The value must be positive and less than the HTTP write timeout,
	// so that the server can write the error response.
	//
	// Default: 1s
	IssueDeviceTicketTimeout time.Duration

	// LogoutTimeout is the maximum time that POST /api/logout gives to the use
	// case. After this time, the client gets 503 and can try again. The value
	// must be positive and less than the HTTP write timeout, so that the server
	// can write the error response.
	//
	// Default: 1s
	LogoutTimeout time.Duration

	// LogoutURL is the Auth0 logout URL that POST /api/logout returns to the
	// client. It must be an absolute URL with the client ID in the client_id
	// query parameter and the post-logout redirect URL in the returnTo query
	// parameter. It must use https, or http only for a loopback host.
	//
	// Required.
	LogoutURL string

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
// nil loader is an empty source. The caller must call Validate with the HTTP
// write timeout before it uses the config. LoadConfig returns an error if a
// value has a wrong type.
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

		c.LogoutTimeout, err = loader.GetDuration("HTTP_LOGOUT_TIMEOUT")
		if err != nil {
			return Config{}, err
		}

		c.LogoutURL, err = loader.GetStringTrimmed("HTTP_SERVER_OIDC_LOGOUT_URL")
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

// Validate checks the deadline of each use case and the limiter table of POST
// /api/device/ticket.
//
// A deadline must be positive and less than writeTimeout, so that the server
// can write the 503 response. A negative writeTimeout disables the write
// timeout of the server, so it puts no upper limit on a deadline.
//
// A user keeps a slot for at least one interval after one request, and for k
// intervals after k requests. Thus, at the peak, the table holds at least
// peak users per second * interval in seconds. A smaller table answers 503 to
// users that did not use their quota. The check is a lower bound: a user that
// sends more requests needs more room, so give the peak with headroom.
func (c *Config) Validate(writeTimeout time.Duration) error {
	err := validateDeadline(
		"HTTP_REGISTER_DEVICE_TIMEOUT",
		c.RegisterDeviceTimeout,
		writeTimeout,
	)
	if err != nil {
		return err
	}

	err = validateDeadline(
		"HTTP_ISSUE_DEVICE_TICKET_TIMEOUT",
		c.IssueDeviceTicketTimeout,
		writeTimeout,
	)
	if err != nil {
		return err
	}

	err = validateDeadline(
		"HTTP_LOGOUT_TIMEOUT",
		c.LogoutTimeout,
		writeTimeout,
	)
	if err != nil {
		return err
	}

	err = validateLogoutURL(c.LogoutURL)
	if err != nil {
		return err
	}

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

// validateLogoutURL checks that raw is an absolute Auth0 logout URL with the
// client ID and the post-logout redirect URL. It allows http only for a
// loopback host, as request-authentication does for the OIDC URLs.
func validateLogoutURL(raw string) error {
	if raw == "" {
		return errors.New("HTTP_SERVER_OIDC_LOGOUT_URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("HTTP_SERVER_OIDC_LOGOUT_URL %q is not an absolute URL", raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopbackHost(u.Hostname())) {
		return errors.New("HTTP_SERVER_OIDC_LOGOUT_URL must use https, or http for a loopback host")
	}
	query := u.Query()
	if query.Get("client_id") == "" || query.Get("returnTo") == "" {
		return errors.New("HTTP_SERVER_OIDC_LOGOUT_URL must have client_id and returnTo query parameters")
	}
	return nil
}

// isLoopbackHost reports whether host names the local host.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// validateDeadline checks that deadline is positive and, when the server has a
// write timeout, less than it. A negative write timeout disables the server
// limit, so every positive deadline fits.
func validateDeadline(key string, deadline time.Duration, writeTimeout time.Duration) error {
	if deadline <= 0 {
		return fmt.Errorf("%s must be positive, got %s", key, deadline)
	}
	if writeTimeout <= 0 || deadline < writeTimeout {
		return nil
	}
	return fmt.Errorf(
		"%s is %s, but it must be less than HTTP_WRITE_TIMEOUT, %s",
		key,
		deadline,
		writeTimeout,
	)
}

// applyDefault puts the default value in each timeout that is zero. A negative
// timeout stays negative, so Validate reports it.
func (c *Config) applyDefault() {
	if c.RegisterDeviceTimeout == 0 {
		c.RegisterDeviceTimeout = defaultRegisterDeviceTimeout
	}
	if c.IssueDeviceTicketTimeout == 0 {
		c.IssueDeviceTicketTimeout = defaultIssueDeviceTicketTimeout
	}
	if c.LogoutTimeout == 0 {
		c.LogoutTimeout = defaultLogoutTimeout
	}
}
