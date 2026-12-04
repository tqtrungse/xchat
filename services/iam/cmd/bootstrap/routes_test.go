/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package bootstrap

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xchat/pkg/config"
	secretmocks "xchat/pkg/secret/mocks"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// writeHubDescriptor writes a valid hub descriptor to a temporary file and
// gives its path.
func writeHubDescriptor(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "hub.json")
	require.NoError(t, os.WriteFile(path, []byte(prettyDescriptor(t, "")), 0o600))
	return path
}

// mapLoader is a config.Loader that reads strings and integers from a map. A
// call to another method panics, because the embedded interface is nil.
type mapLoader struct {
	config.Loader
	values map[string]string
}

func (l mapLoader) IsSet(key string) bool {
	_, ok := l.values[key]
	return ok
}

func (l mapLoader) GetString(key string) string { return l.values[key] }

func (l mapLoader) GetBool(string) bool { return false }

func (l mapLoader) GetInt(string) int { return 0 }

func (l mapLoader) GetDuration(string) time.Duration { return 0 }

func (l mapLoader) GetUint64(key string) uint64 {
	var value uint64
	for _, char := range l.values[key] {
		value = value*10 + uint64(char-'0')
	}
	return value
}

func (l mapLoader) GetUint8(key string) uint8 { return uint8(l.GetUint64(key)) }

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
			wantErr: "invalid TICKET_SIGNING_KEY_ID",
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

			routes, closeFn, err := buildRoutes(
				t.Context(),
				mapLoader{values: test.values},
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
