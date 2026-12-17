/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package claims

import (
	"xchat/services/iam/internal/domain/token"
	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/httpx"
	"xchat/pkg/jwt"

	"github.com/gin-gonic/gin"
)

// Info holds the private claims of IAM. The identity provider puts them in
// the "ext" claim of the access token.
type Info struct {
	// TokenID is the ID of access token, in the canonical text form of a
	// UUIDv4. The identity provider adds it.
	TokenID string `json:"token_id"`

	// UserID is the ID of the user in IAM, in the canonical text form of a
	// UUIDv7. The identity provider adds it.
	UserID string `json:"user_id"`

	// PhoneHash is the HMAC-SHA256 of the phone number, truncated to 128 bits.
	// In the token, it is a string in standard base64. The identity provider
	// makes it after the user proves the phone number with a one-time code.
	PhoneHash []byte `json:"phone_hash"`
}

// AuthenticatedPhoneHash gives the phone hash in the claims that the
// authentication middleware attached to the request. It returns nil if the
// claims are missing or have no phone hash. The caller must not change the
// result, because the claims keep it.
func AuthenticatedPhoneHash(c *gin.Context) []byte {
	claims, exists := httpx.ClaimsFromContext[*jwt.ExtClaims[Info]](c)
	if !exists || claims == nil {
		return nil
	}
	return claims.Extension.PhoneHash
}

// Authenticated gives the claims that the authentication middleware attached
// to the request. The claims must have a token ID that is a canonical UUIDv4, a
// user ID that is a canonical UUIDv7, a nonempty subject, and the exp claim. ok
// is false if a claim is missing or not valid. The handler answers that case
// with RespondInvalidToken of xchat/pkg/httpx.
//
// The function checks each ID in its parsed form, so upper case and lower case
// hex digits are the same ID. Thus, the token ID matches the token revocation
// row, and the user ID cannot create separate quotas.
func Authenticated(c *gin.Context) (*jwt.ExtClaims[Info], bool) {
	claims, ok := httpx.ClaimsFromContext[*jwt.ExtClaims[Info]](c)
	if !ok ||
		claims == nil ||
		claims.Extension.TokenID == "" ||
		claims.Extension.UserID == "" ||
		claims.Subject == "" ||
		claims.ExpiresAt == nil {
		return nil, false
	}

	if _, err := user.ParseID(claims.Extension.UserID); err != nil {
		return nil, false
	}
	if _, err := token.ParseID(claims.Extension.TokenID); err != nil {
		return nil, false
	}

	return claims, true
}
