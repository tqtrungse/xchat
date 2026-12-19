/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package bootstrap

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	configmocks "xchat/pkg/config/mocks"
	secretmocks "xchat/pkg/secret/mocks"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// testOIDCIssuer is the issuer URL that the tests give to buildRoutes. The
// logout URL of the tests must be under it.
const testOIDCIssuer = "https://auth.example.com/"

// writeHubDescriptor writes a valid hub descriptor to a temporary file and
// gives its path.
func writeHubDescriptor(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "hub.json")
	require.NoError(t, os.WriteFile(path, []byte(prettyDescriptor(t, "")), 0o600))
	return path
}

// newMockLoader gives a config.Loader mock that reads from values. An absent
// key or a value that does not parse gives the zero value and no error.
func newMockLoader(controller *gomock.Controller, values map[string]string) *configmocks.MockLoader {
	loader := configmocks.NewMockLoader(controller)
	loader.EXPECT().IsSet(gomock.Any()).DoAndReturn(func(key string) bool {
		_, exists := values[key]
		return exists
	}).AnyTimes()
	loader.EXPECT().GetString(gomock.Any()).DoAndReturn(func(key string) (string, error) {
		return values[key], nil
	}).AnyTimes()
	loader.EXPECT().GetStringTrimmed(gomock.Any()).DoAndReturn(func(key string) (string, error) {
		return strings.TrimSpace(values[key]), nil
	}).AnyTimes()
	loader.EXPECT().GetUint8(gomock.Any()).DoAndReturn(func(key string) (uint8, error) {
		text, exists := values[key]
		if !exists {
			return 0, nil
		}
		if strings.TrimSpace(text) == "" {
			return 0, fmt.Errorf("%s: value must not be empty", key)
		}
		value, err := strconv.ParseUint(text, 10, 8)
		if err != nil {
			return 0, fmt.Errorf("%s: must be a decimal integer in 0..255", key)
		}
		return uint8(value), nil
	}).AnyTimes()
	loader.EXPECT().GetInt(gomock.Any()).DoAndReturn(func(key string) (int, error) {
		value, _ := strconv.Atoi(values[key])
		return value, nil
	}).AnyTimes()
	loader.EXPECT().GetUint64(gomock.Any()).DoAndReturn(func(key string) (uint64, error) {
		value, _ := strconv.ParseUint(values[key], 10, 64)
		return value, nil
	}).AnyTimes()
	loader.EXPECT().GetBool(gomock.Any()).DoAndReturn(func(string) (bool, error) {
		return false, nil
	}).AnyTimes()
	loader.EXPECT().GetDuration(gomock.Any()).DoAndReturn(func(key string) (time.Duration, error) {
		text, exists := values[key]
		if !exists {
			return 0, nil
		}
		if strings.TrimSpace(text) == "" {
			return 0, fmt.Errorf("%s: value must not be empty", key)
		}
		value, err := time.ParseDuration(strings.TrimSpace(text))
		if err != nil {
			return 0, fmt.Errorf("%s: must be a duration with a unit, such as 5s or 1m30s", key)
		}
		return value, nil
	}).AnyTimes()
	loader.EXPECT().ListStrings(gomock.Any(), gomock.Any()).DoAndReturn(func(name, sep string) ([]string, error) {
		var items []string
		for _, item := range strings.Split(values[name], sep) {
			if item = strings.TrimSpace(item); item != "" {
				items = append(items, item)
			}
		}
		return items, nil
	}).AnyTimes()
	return loader
}

// TestBuildRoutesFailsBeforeOpeningTheDatabase checks that buildRoutes reads
// and validates all config before it connects to the database. The test has no
// database, so a call that reached db.Open would fail with another error.
func TestBuildRoutesFailsBeforeOpeningTheDatabase(t *testing.T) {
	t.Parallel()

	database := map[string]string{
		"SQL_DATABASE_USER":            "iam",
		"SQL_DATABASE_NAME":            "iam",
		"SQL_DATABASE_PRIMARY_ADDRESS": "127.0.0.1:1",
	}

	machine := map[string]string{
		"SERVICE_ID":  "2",
		"INSTANCE_ID": "0",
	}

	// The ticket signing secret holds a key ring with version 1 and a Base64
	// Ed25519 seed of 32 zero bytes. The pepper secret holds version 1 with 32 zero
	// bytes. They are test values only.
	validTicketSigningKeys := "1:" + strings.Repeat("A", 43) + "="
	validPasswordPeppers := "1:" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	ticketSigning := map[string]string{
		"TICKET_SIGNING_KEY_ID":    "1",
		"TICKET_SIGNING_SECRET_ID": testTicketSigningSecretID,
	}
	passwordPeppers := map[string]string{
		"PASSWORD_PEPPER_CURRENT":   "1",
		"PASSWORD_PEPPER_SECRET_ID": testPasswordPepperSecretID,
	}
	logoutConfig := map[string]string{
		"HTTP_SERVER_OIDC_LOGOUT_URL": "https://auth.example.com/v2/logout?client_id=client-1&returnTo=https%3A%2F%2Fapp.example.com",
	}

	merge := func(parts ...map[string]string) map[string]string {
		merged := map[string]string{}
		for _, part := range parts {
			for key, value := range part {
				merged[key] = value
			}
		}
		return merged
	}

	for _, test := range []struct {
		name   string
		values map[string]string
		// writeTimeout is the write timeout of the HTTP server. Zero uses the
		// default of 30s.
		writeTimeout time.Duration
		// secrets holds the value of each secret that the test expects a read
		// for, by secret ID.
		secrets map[string]string
		wantErr string
	}{
		{
			name:    "missing database config",
			values:  map[string]string{"SERVICE_ID": "2", "INSTANCE_ID": "0"},
			wantErr: "SQL_DATABASE_PRIMARY_ADDRESS is required",
		},
		{
			name:    "missing service ID",
			values:  merge(database, map[string]string{"INSTANCE_ID": "0"}),
			wantErr: "SERVICE_ID is required",
		},
		{
			name:    "service ID out of range",
			values:  merge(database, map[string]string{"SERVICE_ID": "256", "INSTANCE_ID": "0"}),
			wantErr: "service ID is out of range",
		},
		{
			name:    "instance ID out of range",
			values:  merge(database, map[string]string{"SERVICE_ID": "2", "INSTANCE_ID": "256"}),
			wantErr: "instance ID is out of range",
		},
		{
			name:    "missing ticket signing key ID",
			values:  merge(database, machine),
			wantErr: "invalid TICKET_SIGNING_KEY_ID: must be in 1..255",
		},
		{
			name:    "missing ticket signing secret ID",
			values:  merge(database, machine, map[string]string{"TICKET_SIGNING_KEY_ID": "1"}),
			wantErr: "TICKET_SIGNING_SECRET_ID is required",
		},
		{
			name:    "invalid ticket signing key ring",
			values:  merge(database, machine, ticketSigning),
			secrets: map[string]string{testTicketSigningSecretID: "1:not-base64"},
			wantErr: "decode ticket signing seed",
		},
		{
			name:    "missing hub descriptor file",
			values:  merge(database, machine, ticketSigning),
			secrets: map[string]string{testTicketSigningSecretID: validTicketSigningKeys},
			wantErr: "HUB_NOISE_DESCRIPTOR_FILE is required",
		},
		{
			name: "missing password pepper secret ID",
			values: merge(database, machine, ticketSigning, map[string]string{
				"HUB_NOISE_DESCRIPTOR_FILE": writeHubDescriptor(t),
				"PASSWORD_PEPPER_CURRENT":   "1",
			}),
			secrets: map[string]string{testTicketSigningSecretID: validTicketSigningKeys},
			wantErr: "PASSWORD_PEPPER_SECRET_ID is required",
		},
		{
			name: "invalid password pepper",
			values: merge(database, machine, ticketSigning, passwordPeppers, map[string]string{
				"HUB_NOISE_DESCRIPTOR_FILE": writeHubDescriptor(t),
			}),
			secrets: map[string]string{
				testTicketSigningSecretID:  validTicketSigningKeys,
				testPasswordPepperSecretID: "1:" + base64.StdEncoding.EncodeToString(make([]byte, 31)),
			},
			wantErr: "has fewer than 32 bytes",
		},
		{
			name: "current password pepper is absent",
			values: merge(database, machine, ticketSigning, passwordPeppers, map[string]string{
				"HUB_NOISE_DESCRIPTOR_FILE": writeHubDescriptor(t),
				"PASSWORD_PEPPER_CURRENT":   "2",
			}),
			secrets: map[string]string{
				testTicketSigningSecretID:  validTicketSigningKeys,
				testPasswordPepperSecretID: validPasswordPeppers,
			},
			wantErr: "PASSWORD_PEPPER_CURRENT version 2",
		},
		{
			// The default register deadline is 3s, which is not less than this
			// write timeout.
			name:         "register deadline is not less than the write timeout",
			writeTimeout: 2 * time.Second,
			values: merge(database, machine, ticketSigning, passwordPeppers, map[string]string{
				"HUB_NOISE_DESCRIPTOR_FILE": writeHubDescriptor(t),
			}),
			secrets: map[string]string{
				testTicketSigningSecretID:  validTicketSigningKeys,
				testPasswordPepperSecretID: validPasswordPeppers,
			},
			wantErr: "HTTP_REGISTER_DEVICE_TIMEOUT is 3s, but it must be less than HTTP_WRITE_TIMEOUT, 2s",
		},
		{
			name: "missing logout URL",
			values: merge(database, machine, ticketSigning, passwordPeppers, map[string]string{
				"HUB_NOISE_DESCRIPTOR_FILE": writeHubDescriptor(t),
			}),
			secrets: map[string]string{
				testTicketSigningSecretID:  validTicketSigningKeys,
				testPasswordPepperSecretID: validPasswordPeppers,
			},
			wantErr: "HTTP_SERVER_OIDC_LOGOUT_URL is required",
		},
		{
			// A logout URL of another tenant does not end the session that
			// issued the tokens.
			name: "logout URL of another issuer",
			values: merge(database, machine, ticketSigning, passwordPeppers, map[string]string{
				"HUB_NOISE_DESCRIPTOR_FILE":   writeHubDescriptor(t),
				"HTTP_SERVER_OIDC_LOGOUT_URL": "https://other.example.com/v2/logout?client_id=client-1&returnTo=https%3A%2F%2Fapp.example.com",
			}),
			secrets: map[string]string{
				testTicketSigningSecretID:  validTicketSigningKeys,
				testPasswordPepperSecretID: validPasswordPeppers,
			},
			wantErr: "HTTP_SERVER_OIDC_LOGOUT_URL must be under HTTP_SERVER_OIDC_ISSUER",
		},
		{
			// 10 users per second for the default interval of 5s need 50
			// entries.
			name: "rate limit table too small for the peak",
			values: merge(database, machine, ticketSigning, passwordPeppers, logoutConfig, map[string]string{
				"HUB_NOISE_DESCRIPTOR_FILE":                                 writeHubDescriptor(t),
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_MAX_ENTRIES":           "49",
				"HTTP_ISSUE_DEVICE_TICKET_RATE_LIMIT_PEAK_USERS_PER_SECOND": "10",
			}),
			secrets: map[string]string{
				testTicketSigningSecretID:  validTicketSigningKeys,
				testPasswordPepperSecretID: validPasswordPeppers,
			},
			wantErr: "need at least 50 entries",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// A read that the test does not expect fails the test. Thus, the
			// cases that fail earlier also check that no secret read happens.
			controller := gomock.NewController(t)
			reader := secretmocks.NewMockReader(controller)
			for secretID, value := range test.secrets {
				reader.EXPECT().Read(gomock.Any(), secretID).Return(value, nil)
			}

			writeTimeout := test.writeTimeout
			if writeTimeout == 0 {
				writeTimeout = 30 * time.Second
			}

			routes, closeFn, err := buildRoutes(
				t.Context(),
				newMockLoader(controller, test.values),
				writeTimeout,
				testOIDCIssuer,
				reader,
				nil,
				nil,
			)

			require.ErrorContains(t, err, test.wantErr)
			require.Nil(t, routes)
			require.Nil(t, closeFn, "no database is open, so there is nothing to close")
		})
	}
}
