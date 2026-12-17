/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package uuidx

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const (
	testV7Text = "0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d"
	testV4Text = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
)

var testV7Bytes = []byte{
	0x01, 0x93, 0xc8, 0xa0, 0x6f, 0x2e, 0x7a, 0x3b,
	0x9c, 0x4d, 0x5e, 0x6f, 0x7a, 0x8b, 0x9c, 0x0d,
}

func TestParseCanonical(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		text    string
		version uuid.Version
		wantErr error
	}{
		{
			name:    "version 7 in lower case",
			text:    testV7Text,
			version: 7,
		},
		{
			name:    "version 7 in upper case",
			text:    "0193C8A0-6F2E-7A3B-9C4D-5E6F7A8B9C0D",
			version: 7,
		},
		{
			name:    "version 4",
			text:    testV4Text,
			version: 4,
		},
		{
			name:    "version 4 when version 7 is expected",
			text:    testV4Text,
			version: 7,
			wantErr: ErrWrongVersion,
		},
		{
			name:    "version 7 when version 4 is expected",
			text:    testV7Text,
			version: 4,
			wantErr: ErrWrongVersion,
		},
		{
			name:    "NCS variant",
			text:    "0193c8a0-6f2e-7a3b-1c4d-5e6f7a8b9c0d",
			version: 7,
			wantErr: ErrWrongVersion,
		},
		{
			name:    "nil UUID",
			text:    "00000000-0000-0000-0000-000000000000",
			version: 4,
			wantErr: ErrWrongVersion,
		},
		{
			name:    "empty",
			text:    "",
			version: 7,
			wantErr: ErrNotCanonical,
		},
		{
			name:    "decimal number",
			text:    "123456789012345678",
			version: 7,
			wantErr: ErrNotCanonical,
		},
		{
			name:    "no hyphens",
			text:    "0193c8a06f2e7a3b9c4d5e6f7a8b9c0d",
			version: 7,
			wantErr: ErrNotCanonical,
		},
		{
			name:    "URN",
			text:    "urn:uuid:" + testV7Text,
			version: 7,
			wantErr: ErrNotCanonical,
		},
		{
			name:    "braces",
			text:    "{" + testV7Text + "}",
			version: 7,
			wantErr: ErrNotCanonical,
		},
		{
			name:    "not hex",
			text:    "0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0z",
			version: 7,
			wantErr: ErrNotCanonical,
		},
		{
			name:    "hyphen at wrong position",
			text:    "0193c8a06-f2e-7a3b-9c4d-5e6f7a8b9c0d",
			version: 7,
			wantErr: ErrNotCanonical,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := ParseCanonical(test.text, test.version)
			if test.wantErr != nil {
				require.ErrorIs(t, err, test.wantErr)
				require.Equal(t, uuid.Nil, parsed)
				return
			}
			require.NoError(t, err)
			require.Equal(t, uuid.MustParse(test.text), parsed)
		})
	}
}

func TestParseCanonicalAcceptsGeneratedUUIDs(t *testing.T) {
	t.Parallel()

	generatedV7, err := uuid.NewV7()
	require.NoError(t, err)
	parsed, err := ParseCanonical(generatedV7.String(), 7)
	require.NoError(t, err)
	require.Equal(t, generatedV7, parsed)

	generatedV4, err := uuid.NewRandom()
	require.NoError(t, err)
	parsed, err = ParseCanonical(generatedV4.String(), 4)
	require.NoError(t, err)
	require.Equal(t, generatedV4, parsed)
}

func TestValue(t *testing.T) {
	t.Parallel()

	require.Equal(t, testV7Bytes, Value(uuid.MustParse(testV7Text)))
}

func TestScan(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		src     any
		want    uuid.UUID
		wantErr bool
	}{
		{
			name: "16 bytes",
			src:  testV7Bytes,
			want: uuid.MustParse(testV7Text),
		},
		{
			name:    "15 bytes",
			src:     testV7Bytes[:15],
			wantErr: true,
		},
		{
			name:    "text form",
			src:     testV7Text,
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

			var scanned uuid.UUID
			err := Scan(&scanned, test.src)
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.want, scanned)
		})
	}
}

func TestScanCopiesTheSource(t *testing.T) {
	t.Parallel()

	src := append([]byte(nil), testV7Bytes...)
	var scanned uuid.UUID
	require.NoError(t, Scan(&scanned, src))

	// The driver can use its buffer again after Scan returns.
	src[0] = 0xff
	require.Equal(t, testV7Bytes, scanned[:])
}

func TestScanNilDestination(t *testing.T) {
	t.Parallel()

	require.Error(t, Scan(nil, testV7Bytes))
}
