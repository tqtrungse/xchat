/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package register

import "xchat/services/iam/internal/domain/user"

// Identity is the user that the identity provider verified. The HTTP adapter
// reads it from the claims of the access token, so the client cannot choose
// these values. The request body has the values that the client chooses.
type Identity struct {
	// UserID is the ID of the user in IAM. It comes from the ext.user_id claim.
	UserID user.ID

	// ExternalID is the "sub" claim of the token. Register stores it for a new
	// user and compares it with the stored value for an existing user.
	ExternalID string

	// PhoneHash is the HMAC-SHA256 of the phone number, truncated to 128 bits.
	// It comes from the ext.phone_hash claim.
	PhoneHash []byte
}
