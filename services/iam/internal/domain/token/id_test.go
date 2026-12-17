/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package token

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const testIDText = "f47ac10b-58cc-4372-a567-0e02b2c3d479"

var testIDBytes = []byte{
	0xf4, 0x7a, 0xc1, 0x0b, 0x58, 0xcc, 0x43, 0x72,
	0xa5, 0x67, 0x0e, 0x02, 0xb2, 0xc3, 0xd4, 0x79,
}

// The cases of the text forms are in the tests of xchat/pkg/uuidx. These cases
// check that ParseID asks for version 4 and gives ErrInvalidID.
func TestParseID(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		text    string
		wantErr bool
	}{
		{
			name: "lower case",
			text: testIDText,
		},
		{
			name: "upper case",
			text: "F47AC10B-58CC-4372-A567-0E02B2C3D479",
		},
		{
			name:    "UUIDv7",
			text:    "0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d",
			wantErr: true,
		},
		{
			name:    "nil UUID",
			text:    "00000000-0000-0000-0000-000000000000",
			wantErr: true,
		},
		{
			name:    "no hyphens",
			text:    "f47ac10b58cc4372a5670e02b2c3d479",
			wantErr: true,
		},
		{
			name:    "empty",
			text:    "",
			wantErr: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			id, err := ParseID(test.text)
			if test.wantErr {
				require.ErrorIs(t, err, ErrInvalidID)
				require.True(t, id.IsZero())
				return
			}
			require.NoError(t, err)
			require.Equal(t, testIDBytes, id[:])
			require.Equal(t, testIDText, id.String())
		})
	}
}

func TestParseIDAcceptsGeneratedUUIDv4(t *testing.T) {
	t.Parallel()

	generated, err := uuid.NewRandom()
	require.NoError(t, err)

	id, err := ParseID(generated.String())
	require.NoError(t, err)
	require.Equal(t, ID(generated), id)
}

func TestIDValue(t *testing.T) {
	t.Parallel()

	id, err := ParseID(testIDText)
	require.NoError(t, err)

	value, err := id.Value()
	require.NoError(t, err)
	require.Equal(t, testIDBytes, value)
}

func TestIDScan(t *testing.T) {
	t.Parallel()

	var id ID
	require.NoError(t, id.Scan(testIDBytes))
	require.Equal(t, ID(testIDBytes), id)

	require.Error(t, id.Scan(testIDBytes[:15]))
	require.Error(t, id.Scan(testIDText))

	var nilID *ID
	require.Error(t, nilID.Scan(testIDBytes))
}
