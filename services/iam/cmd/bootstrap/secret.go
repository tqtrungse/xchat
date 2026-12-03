/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"xchat/pkg/config"
)

// secretReadTimeout limits the read of one secret at start. The AWS SDK retries
// a failed request in this time.
const secretReadTimeout = 10 * time.Second

// SecretReader reads the value of a secret from a secret store. An error must
// not contain the value.
type SecretReader interface {
	Read(ctx context.Context, secretID string) (string, error)
}

// readSecret reads the secret that the setting idKey names. The config holds
// only the ID of the secret, and never its value.
func readSecret(
	ctx context.Context,
	loader config.Loader,
	reader SecretReader,
	idKey string,
) (string, error) {
	if reader == nil {
		return "", errors.New("secret reader is nil")
	}

	secretID := strings.TrimSpace(loader.GetString(idKey))
	if len(secretID) == 0 {
		return "", fmt.Errorf("%s is required", idKey)
	}

	readCtx, cancel := context.WithTimeout(ctx, secretReadTimeout)
	defer cancel()

	value, err := reader.Read(readCtx, secretID)
	if err != nil {
		return "", fmt.Errorf("failed to read the secret in %s: %w", idKey, err)
	}
	return value, nil
}
