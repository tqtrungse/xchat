/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package crypto

import (
	"bytes"
	"testing"

	"xchat/services/iam/internal/application/device/register"

	"github.com/stretchr/testify/require"
)

func TestNewKeyedHasherRejectsInvalidKeyRing(t *testing.T) {
	t.Parallel()

	validKey := bytes.Repeat([]byte{1}, MinPasswordPepperBytes)
	shortKey := bytes.Repeat([]byte{1}, MinPasswordPepperBytes-1)

	for _, test := range []struct {
		name           string
		keysByVersion  map[uint8][]byte
		currentVersion uint8
	}{
		{
			name:           "empty key ring",
			keysByVersion:  map[uint8][]byte{},
			currentVersion: 1,
		},
		{
			name:           "version zero",
			keysByVersion:  map[uint8][]byte{0: validKey},
			currentVersion: 0,
		},
		{
			name:           "short key",
			keysByVersion:  map[uint8][]byte{1: shortKey},
			currentVersion: 1,
		},
		{
			name:           "current version is absent",
			keysByVersion:  map[uint8][]byte{1: validKey},
			currentVersion: 2,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			hasher, err := NewKeyedHasher(test.keysByVersion, test.currentVersion)
			require.Error(t, err)
			require.Nil(t, hasher)
		})
	}
}

func TestKeyedHasherHashUsesCurrentVersion(t *testing.T) {
	t.Parallel()

	firstKey := bytes.Repeat([]byte{1}, MinPasswordPepperBytes)
	secondKey := bytes.Repeat([]byte{2}, MinPasswordPepperBytes)
	hasher, err := NewKeyedHasher(
		map[uint8][]byte{
			1: firstKey,
			2: secondKey,
		},
		2,
	)
	require.NoError(t, err)

	credential := bytes.Repeat([]byte{3}, 32)
	hash, version, err := hasher.Hash(credential)
	require.NoError(t, err)
	require.Equal(t, uint8(2), version)
	require.Len(t, hash, 32)

	// The second hash of the same value is equal.
	again, againVersion, err := hasher.Hash(credential)
	require.NoError(t, err)
	require.Equal(t, version, againVersion)
	require.Equal(t, hash, again)

	require.NoError(t, hasher.Verify(credential, hash, version))
}

func TestKeyedHasherVerifyOldVersion(t *testing.T) {
	t.Parallel()

	firstKey := bytes.Repeat([]byte{1}, MinPasswordPepperBytes)
	secondKey := bytes.Repeat([]byte{2}, MinPasswordPepperBytes)
	oldHasher, err := NewKeyedHasher(map[uint8][]byte{1: firstKey}, 1)
	require.NoError(t, err)

	credential := bytes.Repeat([]byte{3}, 32)
	oldHash, oldVersion, err := oldHasher.Hash(credential)
	require.NoError(t, err)
	require.Equal(t, uint8(1), oldVersion)

	// The new key ring keeps the old pepper. A hash of the old version stays
	// valid during a rotation.
	newHasher, err := NewKeyedHasher(
		map[uint8][]byte{
			1: firstKey,
			2: secondKey,
		},
		2,
	)
	require.NoError(t, err)
	require.NoError(t, newHasher.Verify(credential, oldHash, oldVersion))
}

func TestKeyedHasherVerifyRejectsValue(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{1}, MinPasswordPepperBytes)
	hasher, err := NewKeyedHasher(map[uint8][]byte{1: key}, 1)
	require.NoError(t, err)

	credential := bytes.Repeat([]byte{3}, 32)
	hash, version, err := hasher.Hash(credential)
	require.NoError(t, err)

	wrongCredential := bytes.Repeat([]byte{4}, 32)
	require.ErrorIs(t, hasher.Verify(wrongCredential, hash, version), register.ErrPasswordMismatch)

	otherHash := bytes.Repeat([]byte{5}, len(hash))
	require.ErrorIs(t, hasher.Verify(credential, otherHash, version), register.ErrPasswordMismatch)
}

func TestKeyedHasherVerifyUnknownVersion(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{1}, MinPasswordPepperBytes)
	hasher, err := NewKeyedHasher(map[uint8][]byte{1: key}, 1)
	require.NoError(t, err)

	credential := bytes.Repeat([]byte{3}, 32)
	err = hasher.Verify(credential, bytes.Repeat([]byte{5}, 32), 7)
	require.ErrorIs(t, err, register.ErrPasswordKeyUnknown)
	require.Contains(t, err.Error(), "version 7")
	require.NotContains(t, err.Error(), string(key))
}

func TestKeyedHasherCopiesKeys(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{1}, MinPasswordPepperBytes)
	hasher, err := NewKeyedHasher(map[uint8][]byte{1: key}, 1)
	require.NoError(t, err)

	credential := bytes.Repeat([]byte{3}, 32)
	before, _, err := hasher.Hash(credential)
	require.NoError(t, err)

	// A change of the caller's slice must not change the key of the hasher.
	key[0] = 9
	after, _, err := hasher.Hash(credential)
	require.NoError(t, err)
	require.Equal(t, before, after)
}
