/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package user

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const testIDText = "0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d"

var testIDBytes = []byte{
	0x01, 0x93, 0xc8, 0xa0, 0x6f, 0x2e, 0x7a, 0x3b,
	0x9c, 0x4d, 0x5e, 0x6f, 0x7a, 0x8b, 0x9c, 0x0d,
}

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
			text: "0193C8A0-6F2E-7A3B-9C4D-5E6F7A8B9C0D",
		},
		{
			name:    "empty",
			text:    "",
			wantErr: true,
		},
		{
			name:    "Snowflake ID",
			text:    "123456789012345678",
			wantErr: true,
		},
		{
			name:    "no hyphens",
			text:    "0193c8a06f2e7a3b9c4d5e6f7a8b9c0d",
			wantErr: true,
		},
		{
			name:    "URN",
			text:    "urn:uuid:" + testIDText,
			wantErr: true,
		},
		{
			name:    "braces",
			text:    "{" + testIDText + "}",
			wantErr: true,
		},
		{
			name:    "not hex",
			text:    "0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0z",
			wantErr: true,
		},
		{
			name:    "hyphen at wrong position",
			text:    "0193c8a06-f2e-7a3b-9c4d-5e6f7a8b9c0d",
			wantErr: true,
		},
		{
			name:    "version 4",
			text:    "0193c8a0-6f2e-4a3b-9c4d-5e6f7a8b9c0d",
			wantErr: true,
		},
		{
			name:    "NCS variant",
			text:    "0193c8a0-6f2e-7a3b-1c4d-5e6f7a8b9c0d",
			wantErr: true,
		},
		{
			name:    "nil UUID",
			text:    "00000000-0000-0000-0000-000000000000",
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

func TestParseIDAcceptsGeneratedUUIDv7(t *testing.T) {
	t.Parallel()

	generated, err := uuid.NewV7()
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

	for _, test := range []struct {
		name    string
		src     any
		want    ID
		wantErr bool
	}{
		{
			name: "16 bytes",
			src:  testIDBytes,
			want: ID(testIDBytes),
		},
		{
			name:    "15 bytes",
			src:     testIDBytes[:15],
			wantErr: true,
		},
		{
			name:    "text form",
			src:     testIDText,
			wantErr: true,
		},
		{
			name:    "integer",
			src:     int64(42),
			wantErr: true,
		},
		{
			name:    "NULL",
			src:     nil,
			wantErr: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var id ID
			err := id.Scan(test.src)
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.want, id)
		})
	}
}

func TestIDScanCopiesTheSource(t *testing.T) {
	t.Parallel()

	src := append([]byte(nil), testIDBytes...)
	var id ID
	require.NoError(t, id.Scan(src))

	// The driver can reuse its buffer after Scan returns.
	src[0] = 0xff
	require.Equal(t, testIDBytes, id[:])
}

func TestIDScanNilDestination(t *testing.T) {
	t.Parallel()

	var id *ID
	require.Error(t, id.Scan(testIDBytes))
}
