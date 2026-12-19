/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"math"
	"testing"
	"time"

	"xchat/pkg/config"
	"xchat/pkg/ratelimit"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

const (
	// testOIDCIssuer is an Auth0 issuer. Its path ends with a slash.
	testOIDCIssuer = "https://auth.example.com/"
	testLogoutURL  = "https://auth.example.com/v2/logout?client_id=client-1&returnTo=https%3A%2F%2Fapp.example.com"

	// testKeycloakIssuer is the issuer of the local Keycloak realm. Its path
	// does not end with a slash.
	testKeycloakIssuer    = "http://localhost:8180/realms/iam-local"
	testKeycloakLogoutURL = testKeycloakIssuer + "/protocol/openid-connect/logout?client_id=iam-test&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8180%2Frealms%2Fiam-local%2Faccount%2F"
)

func TestLoadConfig(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name                                     string
		values                                   map[string]string
		nilLoader                                bool
		wantRegisterDeviceTimeout                time.Duration
		wantIssueDeviceTicketTimeout             time.Duration
		wantLogoutTimeout                        time.Duration
		wantLogoutURL                            string
		wantIssueDeviceTicketRateLimitInterval   time.Duration
		wantIssueDeviceTicketRateLimitBurst      int
		wantIssueDeviceTicketRateLimitMaxEntries int
	}{
		{
			name:                         "nil loader gives the defaults",
			nilLoader:                    true,
			wantRegisterDeviceTimeout:    3 * time.Second,
			wantIssueDeviceTicketTimeout: time.Second,
			wantLogoutTimeout:            time.Second,
		},
		{
			name:                         "empty loader gives the defaults",
			values:                       map[string]string{},
			wantRegisterDeviceTimeout:    3 * time.Second,
			wantIssueDeviceTicketTimeout: time.Second,
			wantLogoutTimeout:            time.Second,
		},
		{
			name: "loader values replace the defaults",
			values: map[string]string{
				"HTTP_REGISTER_DEVICE_TIMEOUT":                    "5s",
				"HTTP_ISSUE_DEVICE_TICKET_TIMEOUT":                "500ms",
				"HTTP_LOGOUT_TIMEOUT":                             "2s",
				"HTTP_SERVER_OIDC_LOGOUT_URL":                     testLogoutURL,
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_INTERVAL":    "2s",
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_BURST":       "5",
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_MAX_ENTRIES": "100",
			},
			wantRegisterDeviceTimeout:                5 * time.Second,
			wantIssueDeviceTicketTimeout:             500 * time.Millisecond,
			wantLogoutTimeout:                        2 * time.Second,
			wantLogoutURL:                            testLogoutURL,
			wantIssueDeviceTicketRateLimitInterval:   2 * time.Second,
			wantIssueDeviceTicketRateLimitBurst:      5,
			wantIssueDeviceTicketRateLimitMaxEntries: 100,
		},
		{
			name: "zero gives the default",
			values: map[string]string{
				"HTTP_REGISTER_DEVICE_TIMEOUT":     "0s",
				"HTTP_ISSUE_DEVICE_TICKET_TIMEOUT": "0s",
				"HTTP_LOGOUT_TIMEOUT":              "0s",
			},
			wantRegisterDeviceTimeout:    3 * time.Second,
			wantIssueDeviceTicketTimeout: time.Second,
			wantLogoutTimeout:            time.Second,
		},
		{
			name: "negative value stays negative",
			values: map[string]string{
				"HTTP_REGISTER_DEVICE_TIMEOUT":                 "-1s",
				"HTTP_ISSUE_DEVICE_TICKET_TIMEOUT":             "-1s",
				"HTTP_LOGOUT_TIMEOUT":                          "-1s",
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_INTERVAL": "-1s",
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_BURST":    "-1",
			},
			wantRegisterDeviceTimeout:              -time.Second,
			wantIssueDeviceTicketTimeout:           -time.Second,
			wantLogoutTimeout:                      -time.Second,
			wantIssueDeviceTicketRateLimitInterval: -time.Second,
			wantIssueDeviceTicketRateLimitBurst:    -1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var (
				got Config
				err error
			)
			if test.nilLoader {
				got, err = LoadConfig(nil)
			} else {
				loader := viper.New()
				for key, value := range test.values {
					loader.Set(key, value)
				}
				got, err = LoadConfig(config.NewViperLoader(loader))
			}
			require.NoError(t, err)

			require.Equal(t, test.wantRegisterDeviceTimeout, got.RegisterDeviceTimeout)
			require.Equal(t, test.wantIssueDeviceTicketTimeout, got.IssueDeviceTicketTimeout)
			require.Equal(t, test.wantLogoutTimeout, got.LogoutTimeout)
			require.Equal(t, test.wantLogoutURL, got.LogoutURL)
			require.Equal(t, test.wantIssueDeviceTicketRateLimitInterval, got.IssueDeviceTicketRateLimitInterval)
			require.Equal(t, test.wantIssueDeviceTicketRateLimitBurst, got.IssueDeviceTicketRateLimitBurst)
			require.Equal(t, test.wantIssueDeviceTicketRateLimitMaxEntries, got.IssueDeviceTicketRateLimitMaxEntries)
		})
	}
}

func TestLoadConfigReadsPeakUsers(t *testing.T) {
	t.Parallel()

	loader := viper.New()
	loader.Set("HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_PEAK_USERS_PER_SECOND", "300")

	got, err := LoadConfig(config.NewViperLoader(loader))
	require.NoError(t, err)
	require.Equal(t, 300, got.IssueDeviceTicketRateLimitPeakUsersPerSecond)
}

func TestLoadConfigRejectsEmptyValue(t *testing.T) {
	t.Parallel()

	for _, key := range []string{
		"HTTP_REGISTER_DEVICE_TIMEOUT",
		"HTTP_ISSUE_DEVICE_TICKET_TIMEOUT",
		"HTTP_LOGOUT_TIMEOUT",
	} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()

			loader := viper.New()
			loader.Set(key, "")

			_, err := LoadConfig(config.NewViperLoader(loader))
			require.ErrorContains(t, err, key+": value must not be empty")
		})
	}
}

func TestLoadConfigRejectsWrongType(t *testing.T) {
	t.Parallel()

	loader := viper.New()
	loader.Set("HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_BURST", "not-a-number")

	_, err := LoadConfig(config.NewViperLoader(loader))
	require.ErrorContains(t, err, "HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_BURST:")
}

func TestLoadConfigReadsRegisterDeviceRateLimit(t *testing.T) {
	t.Parallel()

	loader := viper.New()
	loader.Set("HTTP_REGISTER_DEVICE_RATE_LIMIT_INTERVAL", "1m")
	loader.Set("HTTP_REGISTER_DEVICE_RATE_LIMIT_BURST", "3")
	loader.Set("HTTP_REGISTER_DEVICE_RATE_LIMIT_MAX_ENTRIES", "200")
	loader.Set("HTTP_REGISTER_DEVICE_RATE_LIMIT_PEAK_USERS_PER_SECOND", "3")

	got, err := LoadConfig(config.NewViperLoader(loader))
	require.NoError(t, err)
	require.Equal(t, time.Minute, got.RegisterDeviceRateLimitInterval)
	require.Equal(t, 3, got.RegisterDeviceRateLimitBurst)
	require.Equal(t, 200, got.RegisterDeviceRateLimitMaxEntries)
	require.Equal(t, 3, got.RegisterDeviceRateLimitPeakUsersPerSecond)
	require.Zero(t, got.IssueDeviceTicketRateLimitPeakUsersPerSecond)

	// The limiter of the ticket route keeps its own values.
	require.Zero(t, got.IssueDeviceTicketRateLimitInterval)
	require.Zero(t, got.IssueDeviceTicketRateLimitBurst)
	require.Zero(t, got.IssueDeviceTicketRateLimitMaxEntries)
}

func TestLoadConfigRejectsWrongRegisterDeviceRateLimitType(t *testing.T) {
	t.Parallel()

	for _, key := range []string{
		"HTTP_REGISTER_DEVICE_RATE_LIMIT_INTERVAL",
		"HTTP_REGISTER_DEVICE_RATE_LIMIT_BURST",
		"HTTP_REGISTER_DEVICE_RATE_LIMIT_MAX_ENTRIES",
		"HTTP_REGISTER_DEVICE_RATE_LIMIT_PEAK_USERS_PER_SECOND",
	} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()

			loader := viper.New()
			loader.Set(key, "not-a-number")

			_, err := LoadConfig(config.NewViperLoader(loader))
			require.ErrorContains(t, err, key+":")
		})
	}
}

func TestConfigRegisterDeviceRateLimit(t *testing.T) {
	t.Parallel()

	t.Run("zero values give the defaults of pkg/ratelimit", func(t *testing.T) {
		t.Parallel()

		zero := Config{}
		require.Equal(t, ratelimit.Config{}.WithDefaults(), zero.RegisterDeviceRateLimit())
	})

	t.Run("set values stay", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			RegisterDeviceRateLimitInterval:   time.Minute,
			RegisterDeviceRateLimitBurst:      3,
			RegisterDeviceRateLimitMaxEntries: 200,
		}
		want := ratelimit.Config{
			Interval:   time.Minute,
			Burst:      3,
			MaxEntries: 200,
		}
		require.Equal(t, want, cfg.RegisterDeviceRateLimit())
	})
}

func TestConfigIssueDeviceTicketRateLimit(t *testing.T) {
	t.Parallel()

	t.Run("zero values give the defaults of pkg/ratelimit", func(t *testing.T) {
		t.Parallel()

		zero := Config{}
		require.Equal(t, ratelimit.Config{}.WithDefaults(), zero.IssueDeviceTicketRateLimit())
	})

	t.Run("set values stay", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			IssueDeviceTicketRateLimitInterval:   2 * time.Second,
			IssueDeviceTicketRateLimitBurst:      5,
			IssueDeviceTicketRateLimitMaxEntries: 100,
		}
		got := cfg.IssueDeviceTicketRateLimit()

		require.Equal(t, ratelimit.Config{Interval: 2 * time.Second, Burst: 5, MaxEntries: 100}, got)
	})
}

// withDeadlines gives cfg the default deadlines and a valid logout URL when it
// has none, so a test of the limiter table does not depend on the deadline and
// URL rules.
func withDeadlines(cfg Config) Config {
	if cfg.RegisterDeviceTimeout == 0 {
		cfg.RegisterDeviceTimeout = defaultRegisterDeviceTimeout
	}
	if cfg.IssueDeviceTicketTimeout == 0 {
		cfg.IssueDeviceTicketTimeout = defaultIssueDeviceTicketTimeout
	}
	if cfg.LogoutTimeout == 0 {
		cfg.LogoutTimeout = defaultLogoutTimeout
	}
	if cfg.LogoutURL == "" {
		cfg.LogoutURL = testLogoutURL
	}
	return cfg
}

func TestConfigValidate(t *testing.T) {
	t.Parallel()

	defaults := ratelimit.Config{}.WithDefaults()

	for _, test := range []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{
			name: "zero peak disables the check",
			cfg: Config{
				IssueDeviceTicketRateLimitInterval:   time.Hour,
				IssueDeviceTicketRateLimitMaxEntries: 1,
			},
		},
		{
			name:    "negative peak",
			cfg:     Config{IssueDeviceTicketRateLimitPeakUsersPerSecond: -1},
			wantErr: "PEAK_USERS_PER_SECOND must not be negative",
		},
		{
			name: "table holds exactly one interval of the peak",
			cfg: Config{
				IssueDeviceTicketRateLimitInterval:           5 * time.Second,
				IssueDeviceTicketRateLimitMaxEntries:         500,
				IssueDeviceTicketRateLimitPeakUsersPerSecond: 100,
			},
		},
		{
			name: "table is one entry too small",
			cfg: Config{
				IssueDeviceTicketRateLimitInterval:           5 * time.Second,
				IssueDeviceTicketRateLimitMaxEntries:         499,
				IssueDeviceTicketRateLimitPeakUsersPerSecond: 100,
			},
			wantErr: "MAX_ENTRIES is 499, but 100 users per second with an interval of 5s need at least 500 entries",
		},
		{
			name: "long interval needs a large table",
			cfg: Config{
				IssueDeviceTicketRateLimitInterval:           time.Hour,
				IssueDeviceTicketRateLimitPeakUsersPerSecond: 10,
			},
			wantErr: "need at least 36000 entries",
		},
		{
			// The check must use the defaults of pkg/ratelimit, not the zero
			// values of the config.
			name:    "unset table size uses the default",
			cfg:     Config{IssueDeviceTicketRateLimitPeakUsersPerSecond: defaults.MaxEntries},
			wantErr: "MAX_ENTRIES is 16384",
		},
		{
			name: "fractional interval rounds the need up",
			cfg: Config{
				IssueDeviceTicketRateLimitInterval:           1500 * time.Millisecond,
				IssueDeviceTicketRateLimitMaxEntries:         1,
				IssueDeviceTicketRateLimitPeakUsersPerSecond: 1,
			},
			wantErr: "need at least 2 entries",
		},
		{
			name:    "negative register peak",
			cfg:     Config{RegisterDeviceRateLimitPeakUsersPerSecond: -1},
			wantErr: "HTTP_REGISTER_DEVICE_RATE_LIMIT_PEAK_USERS_PER_SECOND must not be negative, got -1",
		},
		{
			name: "register table holds exactly one interval of the peak",
			cfg: Config{
				RegisterDeviceRateLimitInterval:           time.Minute,
				RegisterDeviceRateLimitMaxEntries:         600,
				RegisterDeviceRateLimitPeakUsersPerSecond: 10,
			},
		},
		{
			name: "register table is one entry too small",
			cfg: Config{
				RegisterDeviceRateLimitInterval:           time.Minute,
				RegisterDeviceRateLimitMaxEntries:         599,
				RegisterDeviceRateLimitPeakUsersPerSecond: 10,
			},
			wantErr: "HTTP_REGISTER_DEVICE_RATE_LIMIT_MAX_ENTRIES is 599, but 10 users per second with an interval of 1m0s need at least 600 entries",
		},
		{
			// The register limiter has its own table. A large ticket table does
			// not hide a small register table.
			name: "register check runs when the ticket check passes",
			cfg: Config{
				RegisterDeviceRateLimitInterval:              time.Minute,
				RegisterDeviceRateLimitMaxEntries:            1,
				RegisterDeviceRateLimitPeakUsersPerSecond:    1,
				IssueDeviceTicketRateLimitInterval:           time.Second,
				IssueDeviceTicketRateLimitMaxEntries:         1000,
				IssueDeviceTicketRateLimitPeakUsersPerSecond: 1,
			},
			wantErr: "HTTP_REGISTER_DEVICE_RATE_LIMIT_MAX_ENTRIES is 1",
		},
		{
			// A disabled register check does not stop the ticket check.
			name: "ticket check runs when the register check is disabled",
			cfg: Config{
				IssueDeviceTicketRateLimitInterval:           time.Minute,
				IssueDeviceTicketRateLimitMaxEntries:         1,
				IssueDeviceTicketRateLimitPeakUsersPerSecond: 1,
			},
			wantErr: "HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_MAX_ENTRIES is 1",
		},
		{
			// peak * interval in nanoseconds overflows int64.
			name: "very long interval does not overflow",
			cfg: Config{
				IssueDeviceTicketRateLimitInterval:           time.Duration(math.MaxInt64),
				IssueDeviceTicketRateLimitMaxEntries:         math.MaxInt,
				IssueDeviceTicketRateLimitPeakUsersPerSecond: math.MaxInt32,
			},
			wantErr: "need at least",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := withDeadlines(test.cfg)
			err := cfg.Validate(30*time.Second, testOIDCIssuer)
			if test.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, test.wantErr)
		})
	}
}

// TestConfigValidateLogoutURL checks the rules of the logout URL: its form, its
// place under the OIDC issuer, and its query parameters.
func TestConfigValidateLogoutURL(t *testing.T) {
	t.Parallel()

	valid := Config{
		RegisterDeviceTimeout:    time.Second,
		IssueDeviceTicketTimeout: time.Second,
		LogoutTimeout:            time.Second,
	}
	const returnTo = "returnTo=https%3A%2F%2Fapp.example.com"
	const postLogoutRedirect = "post_logout_redirect_uri=https%3A%2F%2Fapp.example.com"

	for _, test := range []struct {
		name string
		url  string
		// issuer is the OIDC issuer. Empty uses testOIDCIssuer.
		issuer  string
		wantErr string
	}{
		{
			name: "Auth0 v2 logout URL",
			url:  testLogoutURL,
		},
		{
			name: "Auth0 OIDC logout URL",
			url:  "https://auth.example.com/oidc/logout?client_id=client-1&" + postLogoutRedirect,
		},
		{
			name:   "issuer without the final slash",
			url:    testLogoutURL,
			issuer: "https://auth.example.com",
		},
		{
			name: "host in upper case",
			url:  "https://AUTH.example.com/v2/logout?client_id=client-1&" + returnTo,
		},
		{
			name:   "Keycloak logout URL",
			url:    testKeycloakLogoutURL,
			issuer: testKeycloakIssuer,
		},
		{
			name:    "missing URL",
			wantErr: "HTTP_SERVER_OIDC_LOGOUT_URL is required",
		},
		{
			name:    "relative URL",
			url:     "/v2/logout",
			wantErr: "is not an absolute URL",
		},
		{
			name:    "malformed URL",
			url:     "https://auth.example.com/%zz",
			wantErr: "is not an absolute URL",
		},
		{
			name:   "http loopback URL",
			url:    "http://localhost:8080/v2/logout?client_id=client-1&" + returnTo,
			issuer: "http://localhost:8080/",
		},
		{
			name:   "http IPv4 loopback URL",
			url:    "http://127.0.0.1:8080/v2/logout?client_id=client-1&" + returnTo,
			issuer: "http://127.0.0.1:8080/",
		},
		{
			name:   "http IPv6 loopback URL",
			url:    "http://[::1]:8080/v2/logout?client_id=client-1&" + returnTo,
			issuer: "http://[::1]:8080/",
		},
		{
			name:    "http URL for a remote host",
			url:     "http://auth.example.com/v2/logout?client_id=client-1&" + returnTo,
			issuer:  "http://auth.example.com/",
			wantErr: "must use https",
		},
		{
			name:    "issuer that is not an absolute URL",
			url:     testLogoutURL,
			issuer:  "/realms/iam-local",
			wantErr: "HTTP_SERVER_OIDC_ISSUER \"/realms/iam-local\" is not an absolute URL",
		},
		{
			// A logout URL of another tenant does not end the session that
			// issued the tokens.
			name:    "host of another tenant",
			url:     "https://other.example.com/v2/logout?client_id=client-1&" + returnTo,
			wantErr: "must be under HTTP_SERVER_OIDC_ISSUER",
		},
		{
			name:    "host that only ends with the issuer host",
			url:     "https://evil-auth.example.com/v2/logout?client_id=client-1&" + returnTo,
			wantErr: "must be under HTTP_SERVER_OIDC_ISSUER",
		},
		{
			name:    "user info before another host",
			url:     "https://auth.example.com@other.example.com/v2/logout?client_id=client-1&" + returnTo,
			wantErr: "must be under HTTP_SERVER_OIDC_ISSUER",
		},
		{
			name:    "another port",
			url:     "http://localhost:8181/realms/iam-local/protocol/openid-connect/logout?client_id=iam-test&" + postLogoutRedirect,
			issuer:  testKeycloakIssuer,
			wantErr: "must be under HTTP_SERVER_OIDC_ISSUER",
		},
		{
			name:    "another scheme",
			url:     "http://localhost:8180/realms/iam-local/protocol/openid-connect/logout?client_id=iam-test&" + postLogoutRedirect,
			issuer:  "https://localhost:8180/realms/iam-local",
			wantErr: "must be under HTTP_SERVER_OIDC_ISSUER",
		},
		{
			name:    "another Keycloak realm",
			url:     "http://localhost:8180/realms/other/protocol/openid-connect/logout?client_id=iam-test&" + postLogoutRedirect,
			issuer:  testKeycloakIssuer,
			wantErr: "must be under HTTP_SERVER_OIDC_ISSUER",
		},
		{
			name:    "realm name that starts with the issuer realm",
			url:     "http://localhost:8180/realms/iam-local-2/protocol/openid-connect/logout?client_id=iam-test&" + postLogoutRedirect,
			issuer:  testKeycloakIssuer,
			wantErr: "must be under HTTP_SERVER_OIDC_ISSUER",
		},
		{
			name:    "dot segments out of the issuer path",
			url:     "http://localhost:8180/realms/iam-local/../other/protocol/openid-connect/logout?client_id=iam-test&" + postLogoutRedirect,
			issuer:  testKeycloakIssuer,
			wantErr: "must be under HTTP_SERVER_OIDC_ISSUER",
		},
		{
			name:    "issuer itself without a logout path",
			url:     "http://localhost:8180/realms/iam-local?client_id=iam-test&" + postLogoutRedirect,
			issuer:  testKeycloakIssuer,
			wantErr: "must be under HTTP_SERVER_OIDC_ISSUER",
		},
		{
			name:    "URL without client ID",
			url:     "https://auth.example.com/v2/logout?" + returnTo,
			wantErr: "must have the client_id query parameter",
		},
		{
			name:    "URL with empty client ID",
			url:     "https://auth.example.com/v2/logout?client_id=&" + returnTo,
			wantErr: "must have the client_id query parameter",
		},
		{
			name:    "Auth0 v2 URL without a redirect URL",
			url:     "https://auth.example.com/v2/logout?client_id=client-1",
			wantErr: "HTTP_SERVER_OIDC_LOGOUT_URL must have the returnTo query parameter and not post_logout_redirect_uri",
		},
		{
			name:    "Auth0 v2 URL with an empty return URL",
			url:     "https://auth.example.com/v2/logout?client_id=client-1&returnTo=",
			wantErr: "must have the returnTo query parameter",
		},
		{
			name:    "Auth0 v2 URL with both redirect parameters",
			url:     "https://auth.example.com/v2/logout?client_id=client-1&" + returnTo + "&" + postLogoutRedirect,
			wantErr: "must have the returnTo query parameter and not post_logout_redirect_uri",
		},
		{
			// /v2/logout does not know post_logout_redirect_uri.
			name:    "Auth0 v2 URL with the OIDC redirect parameter",
			url:     "https://auth.example.com/v2/logout?client_id=client-1&" + postLogoutRedirect,
			wantErr: "must have the returnTo query parameter and not post_logout_redirect_uri",
		},
		{
			name:    "Auth0 OIDC URL with the Auth0 redirect parameter",
			url:     "https://auth.example.com/oidc/logout?client_id=client-1&" + returnTo,
			wantErr: "must have the post_logout_redirect_uri query parameter and not returnTo",
		},
		{
			// Keycloak does not know returnTo, so it does not redirect.
			name:    "Keycloak URL with the Auth0 redirect parameter",
			url:     testKeycloakIssuer + "/protocol/openid-connect/logout?client_id=iam-test&" + returnTo,
			issuer:  testKeycloakIssuer,
			wantErr: "must have the post_logout_redirect_uri query parameter and not returnTo",
		},
		{
			name:    "Keycloak URL with both redirect parameters",
			url:     testKeycloakLogoutURL + "&" + returnTo,
			issuer:  testKeycloakIssuer,
			wantErr: "must have the post_logout_redirect_uri query parameter and not returnTo",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			issuer := test.issuer
			if issuer == "" {
				issuer = testOIDCIssuer
			}

			cfg := valid
			cfg.LogoutURL = test.url
			err := cfg.Validate(30*time.Second, issuer)
			if test.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, test.wantErr)
		})
	}
}

func TestConfigValidateDeadlines(t *testing.T) {
	t.Parallel()

	const writeTimeout = 30 * time.Second

	valid := Config{
		RegisterDeviceTimeout:    3 * time.Second,
		IssueDeviceTicketTimeout: time.Second,
		LogoutTimeout:            time.Second,
		LogoutURL:                testLogoutURL,
	}

	for _, test := range []struct {
		name         string
		cfg          Config
		writeTimeout time.Duration
		wantErr      string
	}{
		{
			name:         "deadlines less than the write timeout",
			cfg:          valid,
			writeTimeout: writeTimeout,
		},
		{
			name: "deadline just below the write timeout",
			cfg: Config{
				RegisterDeviceTimeout:    writeTimeout - time.Millisecond,
				IssueDeviceTicketTimeout: writeTimeout - time.Millisecond,
				LogoutTimeout:            writeTimeout - time.Millisecond,
				LogoutURL:                testLogoutURL,
			},
			writeTimeout: writeTimeout,
		},
		{
			name:         "zero register deadline",
			cfg:          Config{IssueDeviceTicketTimeout: time.Second},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_REGISTER_DEVICE_TIMEOUT must be positive, got 0s",
		},
		{
			name: "negative register deadline",
			cfg: Config{
				RegisterDeviceTimeout:    -time.Second,
				IssueDeviceTicketTimeout: time.Second,
			},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_REGISTER_DEVICE_TIMEOUT must be positive, got -1s",
		},
		{
			name:         "zero ticket deadline",
			cfg:          Config{RegisterDeviceTimeout: time.Second},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_ISSUE_DEVICE_TICKET_TIMEOUT must be positive, got 0s",
		},
		{
			name: "negative ticket deadline",
			cfg: Config{
				RegisterDeviceTimeout:    time.Second,
				IssueDeviceTicketTimeout: -time.Second,
			},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_ISSUE_DEVICE_TICKET_TIMEOUT must be positive, got -1s",
		},
		{
			name: "register deadline equals the write timeout",
			cfg: Config{
				RegisterDeviceTimeout:    writeTimeout,
				IssueDeviceTicketTimeout: time.Second,
			},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_REGISTER_DEVICE_TIMEOUT is 30s, but it must be less than HTTP_WRITE_TIMEOUT, 30s",
		},
		{
			name: "register deadline exceeds the write timeout",
			cfg: Config{
				RegisterDeviceTimeout:    writeTimeout + time.Second,
				IssueDeviceTicketTimeout: time.Second,
			},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_REGISTER_DEVICE_TIMEOUT",
		},
		{
			name: "ticket deadline equals the write timeout",
			cfg: Config{
				RegisterDeviceTimeout:    time.Second,
				IssueDeviceTicketTimeout: writeTimeout,
			},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_ISSUE_DEVICE_TICKET_TIMEOUT is 30s, but it must be less than HTTP_WRITE_TIMEOUT, 30s",
		},
		{
			name: "ticket deadline exceeds the write timeout",
			cfg: Config{
				RegisterDeviceTimeout:    time.Second,
				IssueDeviceTicketTimeout: writeTimeout + time.Second,
			},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_ISSUE_DEVICE_TICKET_TIMEOUT",
		},
		{
			name: "zero logout deadline",
			cfg: Config{
				RegisterDeviceTimeout:    time.Second,
				IssueDeviceTicketTimeout: time.Second,
				LogoutURL:                testLogoutURL,
			},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_LOGOUT_TIMEOUT must be positive, got 0s",
		},
		{
			name: "negative logout deadline",
			cfg: Config{
				RegisterDeviceTimeout:    time.Second,
				IssueDeviceTicketTimeout: time.Second,
				LogoutTimeout:            -time.Second,
				LogoutURL:                testLogoutURL,
			},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_LOGOUT_TIMEOUT must be positive, got -1s",
		},
		{
			name: "logout deadline equals the write timeout",
			cfg: Config{
				RegisterDeviceTimeout:    time.Second,
				IssueDeviceTicketTimeout: time.Second,
				LogoutTimeout:            writeTimeout,
				LogoutURL:                testLogoutURL,
			},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_LOGOUT_TIMEOUT is 30s, but it must be less than HTTP_WRITE_TIMEOUT, 30s",
		},
		{
			name: "logout deadline exceeds the write timeout",
			cfg: Config{
				RegisterDeviceTimeout:    time.Second,
				IssueDeviceTicketTimeout: time.Second,
				LogoutTimeout:            writeTimeout + time.Second,
				LogoutURL:                testLogoutURL,
			},
			writeTimeout: writeTimeout,
			wantErr:      "HTTP_LOGOUT_TIMEOUT",
		},
		{
			name:         "disabled write timeout accepts a positive deadline",
			cfg:          valid,
			writeTimeout: -time.Second,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := test.cfg.Validate(test.writeTimeout, testOIDCIssuer)
			if test.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, test.wantErr)
		})
	}
}
