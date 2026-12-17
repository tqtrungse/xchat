/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package claims

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"xchat/pkg/httpx"
	"xchat/pkg/jwt"

	"github.com/gin-gonic/gin"
	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

const (
	// testUserIDText is a canonical UUIDv7.
	testUserIDText = "0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d"

	// testTokenIDText is a canonical UUIDv4.
	testTokenIDText = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
)

// testExpiresAt is the exp claim of the tokens in the tests.
var testExpiresAt = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

func TestClaimsDecodePhoneHash(t *testing.T) {
	t.Parallel()

	// The identity provider writes the phone hash as a string in standard
	// base64. The value is 16 bytes: 0x01 to 0x10.
	const payload = `{"token_id": "` + testTokenIDText + `", "user_id": "` + testUserIDText + `", "phone_hash": "AQIDBAUGBwgJCgsMDQ4PEA=="}`

	var claims Info
	require.NoError(t, json.Unmarshal([]byte(payload), &claims))

	require.Equal(t, testTokenIDText, claims.TokenID)
	require.Equal(t, testUserIDText, claims.UserID)
	require.Equal(t, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, claims.PhoneHash)
}

func TestAuthenticatedPhoneHash(t *testing.T) {
	t.Parallel()

	phoneHash := []byte("phone-hash-16-by")

	for _, test := range []struct {
		name   string
		claims *jwt.ExtClaims[Info]
		want   []byte
	}{
		{
			name: "claims without a phone hash",
			claims: &jwt.ExtClaims[Info]{
				Extension: Info{
					UserID: testUserIDText,
				},
			},
		},
		{
			name: "claims with a phone hash",
			claims: &jwt.ExtClaims[Info]{
				Extension: Info{
					UserID:    testUserIDText,
					PhoneHash: phoneHash,
				},
			},
			want: phoneHash,
		},
		{
			name: "no claims",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			if test.claims != nil {
				httpx.SetClaims(c, test.claims)
			}

			require.Equal(t, test.want, AuthenticatedPhoneHash(c))
		})
	}
}

func TestAuthenticated(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name          string
		claims        *jwt.ExtClaims[Info]
		wantTokenID   string
		wantExpiresAt time.Time
		wantOK        bool
	}{
		{
			name: "valid lower case token ID",
			claims: newClaims(
				testTokenIDText,
				testUserIDText,
				"auth0|alice",
			),
			wantTokenID:   testTokenIDText,
			wantExpiresAt: testExpiresAt,
			wantOK:        true,
		},
		{
			name: "upper case token ID gives the same token",
			claims: newClaims(
				"F47AC10B-58CC-4372-A567-0E02B2C3D479",
				testUserIDText,
				"auth0|alice",
			),
			wantTokenID:   "F47AC10B-58CC-4372-A567-0E02B2C3D479",
			wantExpiresAt: testExpiresAt,
			wantOK:        true,
		},
		{
			name: "upper case user ID gives the same user",
			claims: newClaims(
				testTokenIDText,
				"0193C8A0-6F2E-7A3B-9C4D-5E6F7A8B9C0D",
				"auth0|alice",
			),
			wantTokenID:   testTokenIDText,
			wantExpiresAt: testExpiresAt,
			wantOK:        true,
		},
		{
			name: "no claims",
		},
		{
			name: "empty token ID",
			claims: newClaims(
				"",
				testUserIDText,
				"auth0|alice",
			),
		},
		{
			name: "token ID is a UUIDv7",
			claims: newClaims(
				testUserIDText,
				testUserIDText,
				"auth0|alice",
			),
		},
		{
			name: "token ID is not canonical",
			claims: newClaims(
				"f47ac10b58cc4372a5670e02b2c3d479",
				testUserIDText,
				"auth0|alice",
			),
		},
		{
			name: "empty user ID",
			claims: newClaims(
				testTokenIDText,
				"",
				"auth0|alice",
			),
		},
		{
			name: "user ID is a UUIDv4",
			claims: newClaims(
				testTokenIDText,
				"0193c8a0-6f2e-4a3b-9c4d-5e6f7a8b9c0d",
				"auth0|alice",
			),
		},
		{
			name: "empty subject",
			claims: newClaims(
				testTokenIDText,
				testUserIDText,
				"",
			),
		},
		{
			name: "missing expiry",
			claims: newClaimsWithoutExpiry(
				testTokenIDText,
				testUserIDText,
				"auth0|alice",
			),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			if test.claims != nil {
				httpx.SetClaims(c, test.claims)
			}

			got, ok := Authenticated(c)
			require.Equal(t, test.wantOK, ok)
			if !test.wantOK {
				require.Nil(t, got)
				return
			}
			require.Same(t, test.claims, got)
			require.Equal(t, test.wantTokenID, got.Extension.TokenID)
			require.Equal(t, test.wantExpiresAt, got.ExpiresAt.Time)
		})
	}
}

func newClaims(tokenID string, userID string, subject string) *jwt.ExtClaims[Info] {
	claims := &jwt.ExtClaims[Info]{
		Extension: Info{
			TokenID: tokenID,
			UserID:  userID,
		},
	}
	claims.Subject = subject
	claims.ExpiresAt = jwtlib.NewNumericDate(testExpiresAt)
	return claims
}

func newClaimsWithoutExpiry(tokenID string, userID string, subject string) *jwt.ExtClaims[Info] {
	claims := newClaims(tokenID, userID, subject)
	claims.ExpiresAt = nil
	return claims
}
