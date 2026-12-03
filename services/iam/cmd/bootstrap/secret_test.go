/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package bootstrap

import (
	"context"
	"errors"
	"testing"
	"time"

	"xchat/services/iam/cmd/bootstrap/mocks"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const (
	testIDKey    = "TEST_SECRET_ID"
	testSecretID = "xchat/iam/test/secret"
)

func newTestLoader(values map[string]string) *viper.Viper {
	loader := viper.New()
	for key, value := range values {
		loader.Set(key, value)
	}
	return loader
}

func TestReadSecret(t *testing.T) {
	t.Parallel()

	controller := gomock.NewController(t)
	reader := mocks.NewMockSecretReader(controller)
	reader.EXPECT().
		Read(gomock.Any(), testSecretID).
		DoAndReturn(func(ctx context.Context, _ string) (string, error) {
			deadline, exists := ctx.Deadline()
			require.True(t, exists, "the read must have a deadline")
			require.WithinDuration(t, time.Now().Add(secretReadTimeout), deadline, time.Second)
			return "1:value", nil
		})

	loader := newTestLoader(map[string]string{testIDKey: " " + testSecretID + " "})
	value, err := readSecret(t.Context(), loader, reader, testIDKey)
	require.NoError(t, err)
	require.Equal(t, "1:value", value)
}

func TestReadSecretFails(t *testing.T) {
	t.Parallel()

	readErr := errors.New("access denied")

	for _, test := range []struct {
		name       string
		values     map[string]string
		expectRead bool
		wantErr    string
	}{
		{
			name:       "secret ID absent",
			values:     map[string]string{},
			expectRead: false,
			wantErr:    "TEST_SECRET_ID is required",
		},
		{
			name:       "secret ID blank",
			values:     map[string]string{testIDKey: " "},
			expectRead: false,
			wantErr:    "TEST_SECRET_ID is required",
		},
		{
			name:       "read fails",
			values:     map[string]string{testIDKey: testSecretID},
			expectRead: true,
			wantErr:    "failed to read the secret in TEST_SECRET_ID",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// A call that the test does not expect fails the test. Thus, the
			// cases with a config error also check that no read happens.
			controller := gomock.NewController(t)
			reader := mocks.NewMockSecretReader(controller)
			if test.expectRead {
				reader.EXPECT().Read(gomock.Any(), testSecretID).Return("", readErr)
			}

			value, err := readSecret(t.Context(), newTestLoader(test.values), reader, testIDKey)
			require.ErrorContains(t, err, test.wantErr)
			require.Empty(t, value)
			if test.expectRead {
				require.ErrorIs(t, err, readErr)
			}
		})
	}
}

func TestReadSecretWithoutReader(t *testing.T) {
	t.Parallel()

	loader := newTestLoader(map[string]string{testIDKey: testSecretID})
	value, err := readSecret(t.Context(), loader, nil, testIDKey)
	require.Error(t, err)
	require.Empty(t, value)
}
