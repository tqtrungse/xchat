/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package logout

import (
	"context"
	"time"

	"xchat/services/iam/internal/domain/token"
)

// TokenRevoker records a revoked access token in the revoked_tokens table.
type TokenRevoker interface {
	// Upsert records that tokenID is revoked until expiresAt. If tokenID is
	// already revoked, Upsert keeps the existing row and returns no error.
	Upsert(dbCtx context.Context, tokenID token.ID, expiresAt time.Time) error
}
