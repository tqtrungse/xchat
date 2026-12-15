/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package claims

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/httpx"
	"xchat/pkg/jwt"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

// testUserIDText is a canonical UUIDv7.
const testUserIDText = "0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d"

func TestClaimsDecodePhoneHash(t *testing.T) {
	t.Parallel()

	// The identity provider writes the phone hash as a string in standard
	// base64. The value is 16 bytes: 0x01 to 0x10.
	const payload = `{"user_id": "` + testUserIDText + `", "phone_hash": "AQIDBAUGBwgJCgsMDQ4PEA=="}`

	var claims Info
	require.NoError(t, json.Unmarshal([]byte(payload), &claims))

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

func TestAuthenticatedUserID(t *testing.T) {
	t.Parallel()

	wantUserID, err := user.ParseID(testUserIDText)
	require.NoError(t, err)

	for _, test := range []struct {
		name           string
		claims         *jwt.ExtClaims[Info]
		wantUserID     user.ID
		wantExternalID string
		wantOK         bool
	}{
		{
			name: "valid lower case ID",
			claims: newUserClaims(
				testUserIDText,
				"auth0|alice",
			),
			wantUserID:     wantUserID,
			wantExternalID: "auth0|alice",
			wantOK:         true,
		},
		{
			name: "upper case ID gives the same user",
			claims: newUserClaims(
				"0193C8A0-6F2E-7A3B-9C4D-5E6F7A8B9C0D",
				"auth0|alice",
			),
			wantUserID:     wantUserID,
			wantExternalID: "auth0|alice",
			wantOK:         true,
		},
		{
			name: "no claims",
		},
		{
			name: "empty ID",
			claims: newUserClaims(
				"",
				"auth0|alice",
			),
		},
		{
			name: "empty subject",
			claims: newUserClaims(
				testUserIDText,
				"",
			),
		},
		{
			name: "Snowflake ID",
			claims: newUserClaims(
				"123456789012345678",
				"auth0|alice",
			),
		},
		{
			name: "UUID without hyphens",
			claims: newUserClaims(
				"0193c8a06f2e7a3b9c4d5e6f7a8b9c0d",
				"auth0|alice",
			),
		},
		{
			name: "UUIDv4",
			claims: newUserClaims(
				"0193c8a0-6f2e-4a3b-9c4d-5e6f7a8b9c0d",
				"auth0|alice",
			),
		},
		{
			name: "nil UUID",
			claims: newUserClaims(
				"00000000-0000-0000-0000-000000000000",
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

			userID, externalID, ok := AuthenticatedUserID(c)
			require.Equal(t, test.wantOK, ok)
			require.Equal(t, test.wantUserID, userID)
			require.Equal(t, test.wantExternalID, externalID)
		})
	}
}

func newUserClaims(userID string, subject string) *jwt.ExtClaims[Info] {
	claims := &jwt.ExtClaims[Info]{
		Extension: Info{
			UserID: userID,
		},
	}
	claims.Subject = subject
	return claims
}
