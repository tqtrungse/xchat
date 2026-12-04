/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package claims

import (
	"strconv"

	"xchat/pkg/httpx"
	"xchat/pkg/jwt"

	"github.com/gin-gonic/gin"
)

// Info holds the private claims of IAM. The identity provider puts them in
// the "ext" claim of the access token.
type Info struct {
	// UserID is the ID of the user in IAM. The identity provider adds it.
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

// AuthenticatedUserID gives the numeric ID of the user and the "sub" claim of
// the token. ok is false if the claims are missing, if the subject is empty,
// or if the ID is empty, is not a number, or is zero. A handler answers that
// case with RespondInvalidToken of xchat/pkg/httpx.
//
// The ID is parsed as a number so that alternate spellings such as "42" and
// "042" are the same user. Otherwise, they could create separate quotas.
func AuthenticatedUserID(c *gin.Context) (userID uint64, userExternalID string, ok bool) {
	claims, ok := httpx.ClaimsFromContext[*jwt.ExtClaims[Info]](c)
	if !ok || claims == nil || claims.Extension.UserID == "" || claims.Subject == "" {
		return 0, "", false
	}

	userID, err := strconv.ParseUint(claims.Extension.UserID, 10, 64)
	if err != nil || userID == 0 {
		return 0, "", false
	}
	return userID, claims.Subject, true
}
