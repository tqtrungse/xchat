/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"

	"xchat/services/iam/internal/application/device/register"
)

// MinPasswordPepperBytes is the smallest length of a password pepper. A shorter
// key gives too little security.
const MinPasswordPepperBytes = 32

// KeyedHasher hashes a password credential with HMAC-SHA256 and a pepper. The
// pepper stays outside the database. Each pepper has a version, so a key
// rotation keeps the old hashes valid.
type KeyedHasher struct {
	keysByVersion  map[uint8][]byte
	currentVersion uint8
}

// NewKeyedHasher creates a KeyedHasher. keysByVersion holds each pepper by its
// version. currentVersion is the version for each new hash. The function copies
// each key. It rejects an empty key ring, a version of 0, a key shorter than
// MinPasswordPepperBytes, and a current version that the key ring does not have.
// An error does not contain a key value.
func NewKeyedHasher(keysByVersion map[uint8][]byte, currentVersion uint8) (*KeyedHasher, error) {
	if len(keysByVersion) == 0 {
		return nil, fmt.Errorf("password pepper key ring is empty")
	}

	keys := make(map[uint8][]byte, len(keysByVersion))
	for version, key := range keysByVersion {
		if version == 0 {
			return nil, fmt.Errorf("password pepper version must be in 1..255")
		}
		if len(key) < MinPasswordPepperBytes {
			return nil, fmt.Errorf(
				"password pepper version %d has fewer than %d bytes",
				version,
				MinPasswordPepperBytes,
			)
		}
		keys[version] = bytes.Clone(key)
	}

	if _, exists := keys[currentVersion]; !exists {
		return nil, fmt.Errorf(
			"password pepper current version %d is not in the key ring",
			currentVersion,
		)
	}

	return &KeyedHasher{
		keysByVersion:  keys,
		currentVersion: currentVersion,
	}, nil
}

// Hash returns HMAC-SHA256(pepper, credential) and the version of the pepper.
// The pepper is the current one. Hash cannot fail.
func (h *KeyedHasher) Hash(credential []byte) ([]byte, uint8, error) {
	return h.sum(h.currentVersion, credential), h.currentVersion, nil
}

// Verify checks credential against hash with the key of version. It uses a
// constant-time comparison. It returns ErrPasswordMismatch if the value does not
// match. It returns ErrPasswordKeyUnknown if the key ring does not have version.
// The error contains the version only, and not the hash or the key.
func (h *KeyedHasher) Verify(credential, hash []byte, version uint8) error {
	key, exists := h.keysByVersion[version]
	if !exists {
		return fmt.Errorf("%w: version %d", register.ErrPasswordKeyUnknown, version)
	}
	if !hmac.Equal(sumWithKey(key, credential), hash) {
		return register.ErrPasswordMismatch
	}
	return nil
}

// sum gives HMAC-SHA256(keysByVersion[version], credential). The caller must
// pass a version that the key ring has.
func (h *KeyedHasher) sum(version uint8, credential []byte) []byte {
	return sumWithKey(h.keysByVersion[version], credential)
}

// sumWithKey gives HMAC-SHA256(key, credential).
func sumWithKey(key, credential []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(credential)
	return mac.Sum(nil)
}
