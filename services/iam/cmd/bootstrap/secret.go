/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package bootstrap

import (
	"context"
	"fmt"
	"time"

	"xchat/pkg/config"
	"xchat/pkg/secret"
)

// secretReadTimeout limits the read of one secret at start.
const secretReadTimeout = 10 * time.Second

// readSecretSetting reads the secret that the setting idKey names. The config
// holds only the ID of the secret, and never its value. An error names idKey,
// and does not contain the value.
func readSecretSetting(
	ctx context.Context,
	loader config.Loader,
	reader secret.Reader,
	idKey string,
) (string, error) {
	secretID, err := loader.GetStringTrimmed(idKey)
	if err != nil {
		return "", err
	}
	if len(secretID) == 0 {
		return "", fmt.Errorf("%s is required", idKey)
	}

	value, err := secret.Read(ctx, reader, secretID, secretReadTimeout)
	if err != nil {
		return "", fmt.Errorf("failed to read the secret in %s: %w", idKey, err)
	}
	return value, nil
}
