/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package bootstrap

import (
	"bytes"
	"encoding/base64"
	"errors"
	"maps"
	"testing"

	secretmocks "xchat/pkg/secret/mocks"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const testPasswordPepperSecretID = "xchat/iam/test/password-peppers"

func TestClearPasswordPeppers(t *testing.T) {
	t.Parallel()

	first := []byte{1, 2, 3}
	keysByVersion := map[uint8][]byte{
		1: first,
		2: {4, 5, 6},
	}

	clearPasswordPeppers(keysByVersion)

	require.Empty(t, keysByVersion)
	require.Equal(t, make([]byte, len(first)), first)
}

func TestLoadPasswordPeppers(t *testing.T) {
	t.Parallel()

	firstKey := bytes.Repeat([]byte{1}, 32)
	secondKey := bytes.Repeat([]byte{2}, 32)

	controller := gomock.NewController(t)
	reader := secretmocks.NewMockReader(controller)
	reader.EXPECT().
		Read(gomock.Any(), testPasswordPepperSecretID).
		Return(
			"1:"+base64.StdEncoding.EncodeToString(firstKey)+", "+
				"2:"+base64.StdEncoding.EncodeToString(secondKey),
			nil,
		)

	loader := newMockLoader(controller, map[string]string{
		"PASSWORD_PEPPER_CURRENT":   "2",
		"PASSWORD_PEPPER_SECRET_ID": testPasswordPepperSecretID,
	})
	keysByVersion, currentVersion, err := loadPasswordPeppers(t.Context(), loader, reader)
	require.NoError(t, err)
	require.Equal(t, uint8(2), currentVersion)
	require.Len(t, keysByVersion, 2)
	require.Equal(t, firstKey, keysByVersion[1])
	require.Equal(t, secondKey, keysByVersion[2])
}

func TestLoadPasswordPeppersFails(t *testing.T) {
	t.Parallel()

	firstKey := bytes.Repeat([]byte{1}, 32)
	firstValue := base64.StdEncoding.EncodeToString(firstKey)
	secondValue := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	readErr := errors.New("access denied")

	baseValues := map[string]string{
		"PASSWORD_PEPPER_CURRENT":   "1",
		"PASSWORD_PEPPER_SECRET_ID": testPasswordPepperSecretID,
	}

	for _, test := range []struct {
		name string
		// values replace the keys of baseValues. An empty value removes the key.
		values      map[string]string
		expectRead  bool
		secretValue string
		readErr     error
		wantErr     string
	}{
		{
			name:       "missing current version",
			values:     map[string]string{"PASSWORD_PEPPER_CURRENT": ""},
			expectRead: false,
			wantErr:    "PASSWORD_PEPPER_CURRENT is required",
		},
		{
			name:       "current version zero",
			values:     map[string]string{"PASSWORD_PEPPER_CURRENT": "0"},
			expectRead: false,
			wantErr:    "PASSWORD_PEPPER_CURRENT must be in 1..255",
		},
		{
			name:       "current version has a hexadecimal prefix",
			values:     map[string]string{"PASSWORD_PEPPER_CURRENT": "0x02"},
			expectRead: false,
			wantErr:    "PASSWORD_PEPPER_CURRENT: must be a decimal integer in 0..255",
		},
		{
			name:       "current version is out of range",
			values:     map[string]string{"PASSWORD_PEPPER_CURRENT": "257"},
			expectRead: false,
			wantErr:    "PASSWORD_PEPPER_CURRENT: must be a decimal integer in 0..255",
		},
		{
			// The base is 10, so the value is version 10 and not octal 8.
			name:        "current version with a leading zero is decimal",
			values:      map[string]string{"PASSWORD_PEPPER_CURRENT": "010"},
			expectRead:  true,
			secretValue: "1:" + firstValue,
			wantErr:     "PASSWORD_PEPPER_CURRENT version 10",
		},
		{
			name:       "missing secret ID",
			values:     map[string]string{"PASSWORD_PEPPER_SECRET_ID": ""},
			expectRead: false,
			wantErr:    "PASSWORD_PEPPER_SECRET_ID is required",
		},
		{
			name:       "read fails",
			expectRead: true,
			readErr:    readErr,
			wantErr:    "failed to read the secret in PASSWORD_PEPPER_SECRET_ID",
		},
		{
			name:        "empty key ring",
			expectRead:  true,
			secretValue: " ",
			wantErr:     "password pepper key ring is empty",
		},
		{
			name:        "entry without separator",
			expectRead:  true,
			secretValue: "1" + firstValue,
			wantErr:     "version:base64",
		},
		{
			name:        "invalid version",
			expectRead:  true,
			secretValue: "x:" + firstValue,
			wantErr:     "invalid version",
		},
		{
			name:        "version zero in the ring",
			expectRead:  true,
			secretValue: "0:" + firstValue,
			wantErr:     "invalid version",
		},
		{
			name:        "value is not base64",
			expectRead:  true,
			secretValue: "1:not base64!",
			wantErr:     "not valid base64",
		},
		{
			name:        "short key",
			expectRead:  true,
			secretValue: "1:" + base64.StdEncoding.EncodeToString(firstKey[:31]),
			wantErr:     "has fewer than 32 bytes",
		},
		{
			name:        "duplicate version",
			expectRead:  true,
			secretValue: "1:" + firstValue + ",1:" + secondValue,
			wantErr:     "duplicate version 1",
		},
		{
			name:        "current version is absent",
			values:      map[string]string{"PASSWORD_PEPPER_CURRENT": "2"},
			expectRead:  true,
			secretValue: "1:" + firstValue,
			wantErr:     "PASSWORD_PEPPER_CURRENT version 2",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			values := maps.Clone(baseValues)
			for key, value := range test.values {
				if len(value) == 0 {
					delete(values, key)
					continue
				}
				values[key] = value
			}

			// A call that the test does not expect fails the test. Thus, the
			// cases with a config error also check that no read happens.
			controller := gomock.NewController(t)
			reader := secretmocks.NewMockReader(controller)
			if test.expectRead {
				reader.EXPECT().
					Read(gomock.Any(), testPasswordPepperSecretID).
					Return(test.secretValue, test.readErr)
			}

			keysByVersion, currentVersion, err := loadPasswordPeppers(
				t.Context(),
				newMockLoader(controller, values),
				reader,
			)
			require.ErrorContains(t, err, test.wantErr)
			require.Nil(t, keysByVersion)
			require.Zero(t, currentVersion)
			require.NotContains(t, err.Error(), firstValue, "an error must not contain a key")
			require.NotContains(t, err.Error(), secondValue, "an error must not contain a key")
			if test.readErr != nil {
				require.ErrorIs(t, err, test.readErr)
			}
		})
	}
}
