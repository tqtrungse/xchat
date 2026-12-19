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
	"path"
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

	// LogoutTimeout is the maximum time that POST /api/device/logout gives to
	// the use case. After this time, the client gets 503 and can try again. The
	// value must be positive and less than the HTTP write timeout, so that the
	// server can write the error response.
	//
	// Default: 1s
	LogoutTimeout time.Duration

	// LogoutURL is the logout URL of the identity provider that POST
	// /api/device/logout returns to the client. It must be under the OIDC
	// issuer and have the client ID in client_id. It must have the post-logout
	// redirect URL in returnTo for the Auth0 endpoint /v2/logout, or in
	// post_logout_redirect_uri for an OIDC RP-Initiated Logout endpoint, such as
	// the one of Keycloak. It must use https, or http only for a loopback host.
	//
	// Required.
	LogoutURL string

	// RegisterDeviceRateLimitInterval is the time that POST /api/device/register
	// takes to refill one token of a user. Zero or a negative value uses the
	// default of pkg/ratelimit.
	RegisterDeviceRateLimitInterval time.Duration

	// RegisterDeviceRateLimitBurst is the maximum number of register requests
	// that a user can send before the limit applies. Zero or a negative value
	// uses the default of pkg/ratelimit.
	RegisterDeviceRateLimitBurst int

	// RegisterDeviceRateLimitMaxEntries is the maximum number of users with an
	// active bucket of POST /api/device/register at once. Zero or a negative
	// value uses the default of pkg/ratelimit.
	RegisterDeviceRateLimitMaxEntries int

	// RegisterDeviceRateLimitPeakUsersPerSecond is the highest number of
	// different users per second that IAM must accept on POST
	// /api/device/register. Validate uses it to check the size of the limiter
	// table. Zero disables the check.
	RegisterDeviceRateLimitPeakUsersPerSecond int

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

		c.RegisterDeviceRateLimitInterval, err = loader.GetDuration("HTTP_REGISTER_DEVICE_RATE_LIMIT_INTERVAL")
		if err != nil {
			return Config{}, err
		}

		c.RegisterDeviceRateLimitBurst, err = loader.GetInt("HTTP_REGISTER_DEVICE_RATE_LIMIT_BURST")
		if err != nil {
			return Config{}, err
		}

		c.RegisterDeviceRateLimitMaxEntries, err = loader.GetInt("HTTP_REGISTER_DEVICE_RATE_LIMIT_MAX_ENTRIES")
		if err != nil {
			return Config{}, err
		}

		c.RegisterDeviceRateLimitPeakUsersPerSecond, err = loader.GetInt("HTTP_REGISTER_DEVICE_RATE_LIMIT_PEAK_USERS_PER_SECOND")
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

// RegisterDeviceRateLimit gives the limiter config of POST
// /api/device/register. Each zero or negative field has the default of
// pkg/ratelimit, so the values are the ones that the Limiter uses.
func (c *Config) RegisterDeviceRateLimit() ratelimit.Config {
	return ratelimit.Config{
		Interval:   c.RegisterDeviceRateLimitInterval,
		Burst:      c.RegisterDeviceRateLimitBurst,
		MaxEntries: c.RegisterDeviceRateLimitMaxEntries,
	}.WithDefaults()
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

// Validate checks the deadline of each use case, the logout URL, and the
// limiter tables of POST /api/device/register and POST /api/device/ticket.
//
// A deadline must be positive and less than writeTimeout, so that the server
// can write the 503 response. A negative writeTimeout disables the write
// timeout of the server, so it puts no upper limit on a deadline.
//
// oidcIssuer is the issuer URL of the access tokens. The logout URL must be
// under it.
//
// Each limiter table has its own peak. validateLimiterTable gives the rule of
// the check.
func (c *Config) Validate(writeTimeout time.Duration, oidcIssuer string) error {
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

	err = validateLogoutURL(c.LogoutURL, oidcIssuer)
	if err != nil {
		return err
	}

	err = validateLimiterTable(
		"HTTP_REGISTER_DEVICE_RATE_LIMIT",
		c.RegisterDeviceRateLimitPeakUsersPerSecond,
		c.RegisterDeviceRateLimit(),
	)
	if err != nil {
		return err
	}

	return validateLimiterTable(
		"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT",
		c.IssueDeviceTicketRateLimitPeakUsersPerSecond,
		c.IssueDeviceTicketRateLimit(),
	)
}

// validateLimiterTable checks that the table of limit holds the users of the
// peak. keyPrefix is the prefix of the config keys of the limiter, for the
// error message. A peak of zero disables the check. A negative peak is an
// error.
//
// A user keeps a slot for at least one interval after one request, and for k
// intervals after k requests. Thus, at the peak, the table holds at least
// peak users per second * interval in seconds. A smaller table answers 503 to
// users that did not use their quota. The check is a lower bound: a user that
// sends more requests needs more room, so give the peak with headroom.
func validateLimiterTable(keyPrefix string, peak int, limit ratelimit.Config) error {
	if peak < 0 {
		return fmt.Errorf(
			"%s_PEAK_USERS_PER_SECOND must not be negative, got %d",
			keyPrefix,
			peak,
		)
	}
	if peak == 0 {
		return nil
	}

	// Float math, because peak * interval in nanoseconds can overflow int64.
	need := math.Ceil(float64(peak) * limit.Interval.Seconds())
	if float64(limit.MaxEntries) < need {
		return fmt.Errorf(
			"%s_MAX_ENTRIES is %d, but %d users per second with an interval of %s need at least %.0f entries",
			keyPrefix,
			limit.MaxEntries,
			peak,
			limit.Interval,
			need,
		)
	}
	return nil
}

// validateLogoutURL checks that raw is the logout endpoint of issuer, with the
// client ID and the post-logout redirect URL. It accepts two forms:
//
//   - the Auth0 endpoint /v2/logout, with client_id and returnTo;
//   - each other path is an OIDC RP-Initiated Logout endpoint, with client_id
//     and post_logout_redirect_uri. Keycloak and /oidc/logout of Auth0 use it.
//
// The URL must have the scheme and the host of issuer, and a path under the
// path of issuer. A logout URL of another tenant or provider does not end the
// session that issued the tokens. The browser then keeps that session, and the
// next login needs no password. Nothing shows this mistake at run time, so the
// check must find it at start.
//
// validateLogoutURL allows http only for a loopback host, as
// request-authentication does for the OIDC URLs.
func validateLogoutURL(raw string, issuer string) error {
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

	issuerURL, err := url.Parse(issuer)
	if err != nil || issuerURL.Host == "" {
		return fmt.Errorf("HTTP_SERVER_OIDC_ISSUER %q is not an absolute URL", issuer)
	}

	// The path of an Auth0 issuer ends with a slash, and the path of a Keycloak
	// issuer does not. The added slash stops the path of another realm, such as
	// /realms/iam-local-2, from matching the issuer path /realms/iam-local.
	// path.Clean removes the dot segments, so /realms/iam-local/../other does
	// not match.
	issuerPath := strings.TrimSuffix(issuerURL.Path, "/") + "/"
	logoutPath := path.Clean(u.Path)
	if !strings.EqualFold(u.Scheme, issuerURL.Scheme) ||
		!strings.EqualFold(u.Host, issuerURL.Host) ||
		!strings.HasPrefix(logoutPath, issuerPath) {
		return fmt.Errorf("HTTP_SERVER_OIDC_LOGOUT_URL must be under HTTP_SERVER_OIDC_ISSUER %q", issuer)
	}

	query := u.Query()
	if query.Get("client_id") == "" {
		return errors.New("HTTP_SERVER_OIDC_LOGOUT_URL must have the client_id query parameter")
	}

	// Only the Auth0 endpoint /v2/logout uses returnTo. Each other endpoint
	// follows OIDC RP-Initiated Logout. It ignores returnTo, so the user stays on
	// the page of the identity provider after the logout.
	wantParam, otherParam := "post_logout_redirect_uri", "returnTo"
	if strings.HasSuffix(logoutPath, "/v2/logout") {
		wantParam, otherParam = otherParam, wantParam
	}
	if query.Get(wantParam) == "" || query.Has(otherParam) {
		return fmt.Errorf(
			"HTTP_SERVER_OIDC_LOGOUT_URL must have the %s query parameter and not %s",
			wantParam,
			otherParam,
		)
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
