/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package claims

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"xchat/pkg/httpx"
	"xchat/pkg/jwt"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestClaimsDecodePhoneHash(t *testing.T) {
	t.Parallel()

	// The identity provider writes the phone hash as a string in standard
	// base64. The value is 16 bytes: 0x01 to 0x10.
	const payload = `{"user_id": "42", "phone_hash": "AQIDBAUGBwgJCgsMDQ4PEA=="}`

	var claims Info
	require.NoError(t, json.Unmarshal([]byte(payload), &claims))

	require.Equal(t, "42", claims.UserID)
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
					UserID: "42",
				},
			},
		},
		{
			name: "claims with a phone hash",
			claims: &jwt.ExtClaims[Info]{
				Extension: Info{
					UserID:    "42",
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
