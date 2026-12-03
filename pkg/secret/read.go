/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package secret

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Read reads the value of the secret that secretID names. An empty ID is an
// error. An error contains the ID, and not the value. timeout limits the read.
// A timeout of zero or less applies no limit.
func Read(
	ctx context.Context,
	reader Reader,
	secretID string,
	timeout time.Duration,
) (string, error) {
	if reader == nil {
		return "", errors.New("secret reader is nil")
	}

	secretID = strings.TrimSpace(secretID)
	if len(secretID) == 0 {
		return "", errors.New("secret ID is required")
	}

	readCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		readCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	value, err := reader.Read(readCtx, secretID)
	if err != nil {
		return "", fmt.Errorf("failed to read the secret %q: %w", secretID, err)
	}
	return value, nil
}
