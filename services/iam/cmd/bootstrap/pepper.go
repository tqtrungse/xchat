/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package bootstrap

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"xchat/services/iam/internal/infrastructure/crypto"

	"xchat/pkg/config"
	"xchat/pkg/secret"
)

const (
	passwordPepperSecretIDKey = "PASSWORD_PEPPER_SECRET_ID"
	passwordPepperCurrentKey  = "PASSWORD_PEPPER_CURRENT"
)

// loadPasswordPeppers reads the key ring of the password peppers and the
// current version. reader reads the key ring from the secret that
// PASSWORD_PEPPER_SECRET_ID names. PASSWORD_PEPPER_CURRENT names the version for
// each new hash. The function checks the current version before it reads the
// secret, so that a config error sends no request. PASSWORD_PEPPER_CURRENT must
// be a decimal integer in 1..255. The function rejects a current version that
// the key ring does not have. An error contains a version only, and not a key
// value.
func loadPasswordPeppers(
	ctx context.Context,
	loader config.Loader,
	reader secret.Reader,
) (map[uint8][]byte, uint8, error) {
	if !loader.IsSet(passwordPepperCurrentKey) {
		return nil, 0, fmt.Errorf("%s is required", passwordPepperCurrentKey)
	}

	currentVersion, err := config.ParseUint8(loader.GetString(passwordPepperCurrentKey))
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", passwordPepperCurrentKey, err)
	}
	if currentVersion == 0 {
		return nil, 0, fmt.Errorf("%s must be in 1..255", passwordPepperCurrentKey)
	}

	keysValue, err := readSecretSetting(ctx, loader, reader, passwordPepperSecretIDKey)
	if err != nil {
		return nil, 0, err
	}

	keysByVersion, err := parsePasswordPeppers(keysValue)
	if err != nil {
		return nil, 0, err
	}

	if _, exists := keysByVersion[currentVersion]; !exists {
		return nil, 0, fmt.Errorf(
			"%s version %d is not in the password pepper key ring",
			passwordPepperCurrentKey,
			currentVersion,
		)
	}
	return keysByVersion, currentVersion, nil
}

// parsePasswordPeppers decodes the key ring. The key ring holds the pairs
// version:base64 in a comma-separated list. The function rejects an empty list,
// an invalid version, a value that is not base64, a key shorter than
// crypto.MinPasswordPepperBytes, and a duplicate version. An error contains a
// version only, and not a key value.
func parsePasswordPeppers(value string) (map[uint8][]byte, error) {
	value = strings.TrimSpace(value)
	if len(value) == 0 {
		return nil, errors.New("password pepper key ring is empty")
	}

	keysByVersion := make(map[uint8][]byte)
	for entry := range strings.SplitSeq(value, ",") {
		entry = strings.TrimSpace(entry)
		if len(entry) == 0 {
			continue
		}

		versionValue, keyValue, found := strings.Cut(entry, ":")
		if !found {
			return nil, errors.New("password pepper key ring entry must have the form version:base64")
		}

		version, err := strconv.ParseUint(strings.TrimSpace(versionValue), 10, 8)
		if err != nil || version == 0 {
			return nil, errors.New("password pepper key ring has an invalid version")
		}

		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyValue))
		if err != nil {
			return nil, fmt.Errorf("password pepper version %d is not valid base64", version)
		}
		if len(key) < crypto.MinPasswordPepperBytes {
			return nil, fmt.Errorf(
				"password pepper version %d has fewer than %d bytes",
				version,
				crypto.MinPasswordPepperBytes,
			)
		}
		if _, exists := keysByVersion[uint8(version)]; exists {
			return nil, fmt.Errorf("password pepper key ring has a duplicate version %d", version)
		}
		keysByVersion[uint8(version)] = key
	}
	return keysByVersion, nil
}
