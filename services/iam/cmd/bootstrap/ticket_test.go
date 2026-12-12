/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package bootstrap

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	"xchat/services/iam/internal/infrastructure/crypto"
	"xchat/services/internal/shared/ticket"
	"xchat/services/internal/shared/ticket/tickettest"

	"xchat/pkg/config"
	slicepool "xchat/pkg/pool/slice"
	secretmocks "xchat/pkg/secret/mocks"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestParseTicketSigningKeys(t *testing.T) {
	t.Parallel()

	firstSeed := bytes.Repeat([]byte{0xB2}, ed25519.SeedSize)
	secondSeed := bytes.Repeat([]byte{0xB3}, ed25519.SeedSize)
	firstValue := base64.StdEncoding.EncodeToString(firstSeed)
	secondValue := base64.StdEncoding.EncodeToString(secondSeed)

	got, err := parseTicketSigningKeys(" \n1:" + firstValue + " , 2:" + secondValue + " \t")
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, firstSeed, got[1])
	require.Equal(t, secondSeed, got[2])

	// The caller clears the key ring after it makes the signer.
	clearTicketSigningKeys(got)
	require.Equal(t, make([]byte, ed25519.SeedSize), got[1])
	require.Equal(t, make([]byte, ed25519.SeedSize), got[2])

	for _, value := range []string{
		"",
		"1",
		"x:" + firstValue,
		"0:" + firstValue,
		"1:not-base64",
		"1:" + base64.StdEncoding.EncodeToString(make([]byte, ed25519.SeedSize-1)),
		"1:" + base64.StdEncoding.EncodeToString(make([]byte, ed25519.SeedSize+1)),
		"1:" + base64.StdEncoding.EncodeToString(make([]byte, ed25519.PrivateKeySize)),
		"1:" + firstValue + ",1:" + secondValue,
	} {
		got, err = parseTicketSigningKeys(value)
		require.Error(t, err)
		require.Nil(t, got)
		require.NotContains(t, err.Error(), firstValue, "an error must not contain a seed")
		require.NotContains(t, err.Error(), secondValue, "an error must not contain a seed")
	}
}

// requireSignsWith checks that signer signs a ticket with the key ID 7 and the
// key of seed.
func requireSignsWith(t *testing.T, signer *crypto.TicketSigner, seed []byte) {
	t.Helper()

	wire, err := signer.Sign(tickettest.New())
	require.NoError(t, err)
	t.Cleanup(func() { slicepool.PutZeroed(wire) })

	key := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	require.GreaterOrEqual(t, len(wire), ticket.MinSignedSize)
	require.Equal(t, byte(7), wire[1])

	unsigned := wire[:len(wire)-ed25519.SignatureSize]
	message := ticket.SigningMessage(unsigned)
	t.Cleanup(func() { slicepool.PutZeroed(message) })
	require.True(t, ed25519.Verify(key, message, wire[len(unsigned):]))
}

const testTicketSigningSecretID = "xchat/iam/test/ticket-signing-keys"

// newTicketSigningLoader gives a config with the key ID 7 and the secret ID of
// the key ring.
func newTicketSigningLoader() *viper.Viper {
	loader := viper.New()
	loader.Set("TICKET_SIGNING_KEY_ID", 7)
	loader.Set("TICKET_SIGNING_SECRET_ID", testTicketSigningSecretID)
	return loader
}

func TestLoadTicketSignerSignsWithCurrentKey(t *testing.T) {
	t.Parallel()

	seed := tickettest.SigningSeed()
	oldSeed := bytes.Repeat([]byte{0xB4}, ed25519.SeedSize)

	controller := gomock.NewController(t)
	reader := secretmocks.NewMockReader(controller)
	reader.EXPECT().
		Read(gomock.Any(), testTicketSigningSecretID).
		Return(
			"1:"+base64.StdEncoding.EncodeToString(oldSeed)+","+
				"7:"+base64.StdEncoding.EncodeToString(seed),
			nil,
		)

	signer, err := loadTicketSigner(
		t.Context(),
		config.NewViperLoader(newTicketSigningLoader()),
		reader,
	)
	require.NoError(t, err)
	requireSignsWith(t, signer, seed)
}

func TestLoadTicketSignerFails(t *testing.T) {
	t.Parallel()

	oldValue := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xB4}, ed25519.SeedSize))

	for _, test := range []struct {
		name        string
		key         string
		value       any
		expectRead  bool
		secretValue string
		wantErr     string
	}{
		{
			name:       "key ID is zero",
			key:        "TICKET_SIGNING_KEY_ID",
			value:      0,
			expectRead: false,
			wantErr:    "invalid TICKET_SIGNING_KEY_ID",
		},
		{
			name:       "key ID has a hexadecimal prefix",
			key:        "TICKET_SIGNING_KEY_ID",
			value:      "0x02",
			expectRead: false,
			wantErr:    "TICKET_SIGNING_KEY_ID: must be a decimal integer in 0..255",
		},
		{
			name:       "key ID is out of range",
			key:        "TICKET_SIGNING_KEY_ID",
			value:      "257",
			expectRead: false,
			wantErr:    "TICKET_SIGNING_KEY_ID: must be a decimal integer in 0..255",
		},
		{
			name:       "key ID is empty",
			key:        "TICKET_SIGNING_KEY_ID",
			value:      "",
			expectRead: false,
			wantErr:    "TICKET_SIGNING_KEY_ID: value must not be empty",
		},
		{
			// The base is 10, so the value is version 10 and not octal 8.
			name:        "key ID with a leading zero is decimal",
			key:         "TICKET_SIGNING_KEY_ID",
			value:       "010",
			expectRead:  true,
			secretValue: "1:" + oldValue,
			wantErr:     "TICKET_SIGNING_KEY_ID 10 is not in the ticket signing key ring",
		},
		{
			name:       "secret ID is absent",
			key:        "TICKET_SIGNING_SECRET_ID",
			value:      "",
			expectRead: false,
			wantErr:    "TICKET_SIGNING_SECRET_ID is required",
		},
		{
			name:        "seed is not base64",
			expectRead:  true,
			secretValue: "7:not-base64",
			wantErr:     "decode ticket signing seed of version 7",
		},
		{
			name:        "key ID is not in the key ring",
			expectRead:  true,
			secretValue: "1:" + oldValue,
			wantErr:     "TICKET_SIGNING_KEY_ID 7 is not in the ticket signing key ring",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			loader := newTicketSigningLoader()
			if len(test.key) != 0 {
				loader.Set(test.key, test.value)
			}

			// A call that the test does not expect fails the test. Thus, the
			// cases with a config error also check that no read happens.
			controller := gomock.NewController(t)
			reader := secretmocks.NewMockReader(controller)
			if test.expectRead {
				reader.EXPECT().
					Read(gomock.Any(), testTicketSigningSecretID).
					Return(test.secretValue, nil)
			}

			signer, err := loadTicketSigner(t.Context(), config.NewViperLoader(loader), reader)
			require.ErrorContains(t, err, test.wantErr)
			require.Nil(t, signer)
			require.NotContains(t, err.Error(), oldValue, "an error must not contain a seed")
		})
	}
}
