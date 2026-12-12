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

func TestLoadConfig(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name                                     string
		values                                   map[string]string
		nilLoader                                bool
		wantRegisterDeviceTimeout                time.Duration
		wantIssueDeviceTicketTimeout             time.Duration
		wantIssueDeviceTicketRateLimitInterval   time.Duration
		wantIssueDeviceTicketRateLimitBurst      int
		wantIssueDeviceTicketRateLimitMaxEntries int
	}{
		{
			name:                         "nil loader gives the defaults",
			nilLoader:                    true,
			wantRegisterDeviceTimeout:    3 * time.Second,
			wantIssueDeviceTicketTimeout: time.Second,
		},
		{
			name:                         "empty loader gives the defaults",
			values:                       map[string]string{},
			wantRegisterDeviceTimeout:    3 * time.Second,
			wantIssueDeviceTicketTimeout: time.Second,
		},
		{
			name: "loader values replace the defaults",
			values: map[string]string{
				"HTTP_REGISTER_DEVICE_TIMEOUT":                    "5s",
				"HTTP_ISSUE_DEVICE_TICKET_TIMEOUT":                "500ms",
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_INTERVAL":    "2s",
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_BURST":       "5",
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_MAX_ENTRIES": "100",
			},
			wantRegisterDeviceTimeout:                5 * time.Second,
			wantIssueDeviceTicketTimeout:             500 * time.Millisecond,
			wantIssueDeviceTicketRateLimitInterval:   2 * time.Second,
			wantIssueDeviceTicketRateLimitBurst:      5,
			wantIssueDeviceTicketRateLimitMaxEntries: 100,
		},
		{
			name: "zero gives the default",
			values: map[string]string{
				"HTTP_REGISTER_DEVICE_TIMEOUT":     "0s",
				"HTTP_ISSUE_DEVICE_TICKET_TIMEOUT": "0s",
			},
			wantRegisterDeviceTimeout:    3 * time.Second,
			wantIssueDeviceTicketTimeout: time.Second,
		},
		{
			name: "negative value stays negative",
			values: map[string]string{
				"HTTP_REGISTER_DEVICE_TIMEOUT":                 "-1s",
				"HTTP_ISSUE_DEVICE_TICKET_TIMEOUT":             "-1s",
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_INTERVAL": "-1s",
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_BURST":    "-1",
			},
			wantRegisterDeviceTimeout:              -time.Second,
			wantIssueDeviceTicketTimeout:           -time.Second,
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

	loader := viper.New()
	loader.Set("HTTP_REGISTER_DEVICE_TIMEOUT", "")

	_, err := LoadConfig(config.NewViperLoader(loader))
	require.ErrorContains(t, err, "HTTP_REGISTER_DEVICE_TIMEOUT: value must not be empty")
}

func TestLoadConfigRejectsWrongType(t *testing.T) {
	t.Parallel()

	loader := viper.New()
	loader.Set("HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_BURST", "not-a-number")

	_, err := LoadConfig(config.NewViperLoader(loader))
	require.ErrorContains(t, err, "HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_BURST:")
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

// withDeadlines gives cfg the default deadlines when it has none, so a test of
// the limiter table does not depend on the deadline rules.
func withDeadlines(cfg Config) Config {
	if cfg.RegisterDeviceTimeout == 0 {
		cfg.RegisterDeviceTimeout = defaultRegisterDeviceTimeout
	}
	if cfg.IssueDeviceTicketTimeout == 0 {
		cfg.IssueDeviceTicketTimeout = defaultIssueDeviceTicketTimeout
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
			err := cfg.Validate(30 * time.Second)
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
			name:         "disabled write timeout accepts a positive deadline",
			cfg:          valid,
			writeTimeout: -time.Second,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := test.cfg.Validate(test.writeTimeout)
			if test.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, test.wantErr)
		})
	}
}
