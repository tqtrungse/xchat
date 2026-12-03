/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package secret

import "context"

// Reader reads the value of a secret from a secret store. An error must
// not contain the value.
type Reader interface {
	Read(ctx context.Context, secretID string) (string, error)
}
