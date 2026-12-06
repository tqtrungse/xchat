/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package jwt

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"xchat/pkg/log"
	"xchat/pkg/log/logtest"

	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// benchExtension has the shape of the IAM private claims. This package cannot
// import the IAM type, so the benchmark copies its JSON form.
type benchExtension struct {
	UserID    string `json:"user_id"`
	PhoneHash string `json:"phone_hash"`
}

// benchToken has the claims of an IAM access token.
type benchToken struct {
	jwtlib.RegisteredClaims
	Scope     string         `json:"scope"`
	Extension benchExtension `json:"ext"`
}

// benchFixture holds an Auth that has its JWKS, and tokens for each case. The
// JWKS server answers only the first fetch, because the next refresh is 15
// minutes later. Thus the network is not in the measured loop.
type benchFixture struct {
	auth         Auth[benchExtension]
	valid        string
	badSignature string
}

func newBenchFixture(b *testing.B) benchFixture {
	b.Helper()

	privateKey := newTestKey(b)
	server := newJWKSServer(b, jwksBody(b, privateKey, testKeyID))

	logger, closeLogger, _ := logtest.New(b, log.Config{})
	b.Cleanup(func() { require.NoError(b, closeLogger()) })

	auth, err := newAuth[benchExtension](b.Context(), testAuthConfig(server.URL), logger, testOptions)
	require.NoError(b, err)
	require.True(b, auth.Ready())

	claims := benchToken{
		RegisteredClaims: testClaims(time.Now()),
		Scope:            "openid profile",
		Extension: benchExtension{
			UserID:    "7212345678901234567",
			PhoneHash: "q83vEjRWeJCrze8SNFZ4kA==",
		},
	}
	// The same key ID with another key passes the key lookup, and fails only
	// at the RSA check. This is the most expensive rejection.
	otherKey := newTestKey(b)

	f := benchFixture{
		auth:         auth,
		valid:        signTestClaims(b, privateKey, testKeyID, claims),
		badSignature: signTestClaims(b, otherKey, testKeyID, claims),
	}

	got, err := auth.Verify(f.valid)
	require.NoError(b, err)
	require.Equal(b, claims.Extension, got.Extension)
	return f
}

// BenchmarkVerify measures one Verify of a valid RS256 token with an IAM
// "ext" claim: parse, key lookup, RSA check, and claim checks.
func BenchmarkVerify(b *testing.B) {
	f := newBenchFixture(b)
	b.ReportAllocs()

	for b.Loop() {
		if _, err := f.auth.Verify(f.valid); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkVerifyParallel shows if Verify scales with the cores. A lock in the
// key lookup makes ns/op stay high when -cpu increases.
func BenchmarkVerifyParallel(b *testing.B) {
	f := newBenchFixture(b)
	b.ReportAllocs()
	// RunParallel does not reset the timer as b.Loop does. Without this reset,
	// the RSA key generation of the fixture is in the result.
	b.ResetTimer()

	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := f.auth.Verify(f.valid); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

// BenchmarkVerifyRejected measures the cost of a token that Verify rejects.
// A client can send such tokens without a limit, so this cost sets the load
// that an attacker can make before the rate limiter.
func BenchmarkVerifyRejected(b *testing.B) {
	f := newBenchFixture(b)

	cases := []struct {
		name  string
		token string
	}{
		{name: "bad_signature", token: f.badSignature},
		{name: "malformed", token: "not.a.jwt"},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := f.auth.Verify(c.token); err == nil {
					b.Fatal("want an error")
				}
			}
		})
	}
}

// BenchmarkRS256Signature measures only the RSA check of the valid token. The
// difference to BenchmarkVerify is the cost of the parse and the claim checks.
func BenchmarkRS256Signature(b *testing.B) {
	privateKey := newTestKey(b)
	token := signTestToken(b, privateKey, testKeyID)

	dot := strings.LastIndexByte(token, '.')
	signingString := token[:dot]
	signature, err := base64.RawURLEncoding.DecodeString(token[dot+1:])
	require.NoError(b, err)
	require.NoError(b, jwtlib.SigningMethodRS256.Verify(signingString, signature, &privateKey.PublicKey))

	b.ReportAllocs()
	for b.Loop() {
		if err := jwtlib.SigningMethodRS256.Verify(signingString, signature, &privateKey.PublicKey); err != nil {
			b.Fatal(err)
		}
	}
}
