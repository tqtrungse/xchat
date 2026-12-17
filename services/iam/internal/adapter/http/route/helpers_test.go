/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"testing"
	"time"

	"xchat/services/iam/internal/adapter/http/claims"
	"xchat/services/iam/internal/adapter/http/rejection"
	"xchat/services/iam/internal/domain/token"
	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/jwt"
	"xchat/pkg/log"
	"xchat/pkg/log/logtest"
	"xchat/pkg/ratelimit"
	"xchat/pkg/reject"

	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// testUsecaseTimeout is the deadline of the use case in the handler tests. It
// is long, so that a slow test machine does not reach it.
const testUsecaseTimeout = time.Minute

// newTestDepsWithLog also gives the path of the file that receives the log.
func newTestDepsWithLog(t *testing.T) (*log.Logger, *reject.Stats[rejection.Reason], string) {
	t.Helper()

	logger, closeLogger, path := logtest.New(t, log.Config{})
	t.Cleanup(func() { require.NoError(t, closeLogger()) })

	return logger, reject.New[rejection.Reason](logger, time.Hour, rejection.Names()), path
}

// newPermissiveRateLimiter gives a rate limiter with a burst large enough
// that a test does not hit its quota, unless the test means to.
func newPermissiveRateLimiter() *ratelimit.Limiter[user.ID] {
	return ratelimit.New[user.ID](ratelimit.Config{
		Interval:   time.Millisecond,
		Burst:      1 << 20,
		MaxEntries: 1 << 10,
	})
}

// testUserIDText is the ext.user_id claim of the tokens in the tests. It is a
// canonical UUIDv7.
const testUserIDText = "0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d"

// testUserID is the user ID that the handlers parse from testUserIDText.
var testUserID = mustParseUserID(testUserIDText)

// mustParseUserID parses the canonical text form of a UUIDv7. It panics if the
// text is not valid, because the text is a constant of the test.
func mustParseUserID(text string) user.ID {
	userID, err := user.ParseID(text)
	if err != nil {
		panic(err)
	}
	return userID
}

// testTokenIDText is the ext.token_id claim of the tokens in the tests. It is
// a canonical UUIDv4.
const testTokenIDText = "f47ac10b-58cc-4372-a567-0e02b2c3d479"

// testTokenID is the token ID that the handlers parse from testTokenIDText.
var testTokenID = mustParseTokenID(testTokenIDText)

// mustParseTokenID parses the canonical text form of a UUIDv4. It panics if
// the text is not valid, because the text is a constant of the test.
func mustParseTokenID(text string) token.ID {
	tokenID, err := token.ParseID(text)
	if err != nil {
		panic(err)
	}
	return tokenID
}

// testTokenExpiresAt is the exp claim of the tokens in the tests.
var testTokenExpiresAt = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// testSubject is the "sub" claim of testToken. The register handler gives it
// to the use case as the external ID of the user.
const testSubject = "auth0|external-42"

// testPhoneHash is the phone hash in the ext claim of testToken. The register
// handler gives it to the use case. It has the length of a real phone hash,
// but the handler does not check the length.
var testPhoneHash = []byte("phone-hash-16-by")

// testToken gives a verified token with testSubject in the "sub" claim, and
// testTokenIDText, userID, and testPhoneHash in the ext claim.
func testToken(userID string) *jwt.ExtClaims[claims.Info] {
	return testTokenWithSubject(userID, testSubject)
}

// testTokenWithPhoneHash gives a token like testToken, but with phoneHash in the
// ext claim. A nil or empty phoneHash gives a token without a phone hash.
func testTokenWithPhoneHash(userID string, phoneHash []byte) *jwt.ExtClaims[claims.Info] {
	claims := testToken(userID)
	claims.Extension.PhoneHash = phoneHash
	return claims
}

// testTokenWithSubject gives a verified token with subject in the "sub" claim,
// and testTokenIDText, userID, and testPhoneHash in the ext claim.
func testTokenWithSubject(userID string, subject string) *jwt.ExtClaims[claims.Info] {
	claims := &jwt.ExtClaims[claims.Info]{
		Extension: claims.Info{
			TokenID:   testTokenIDText,
			UserID:    userID,
			PhoneHash: testPhoneHash,
		},
	}
	claims.Subject = subject
	claims.ExpiresAt = jwtlib.NewNumericDate(testTokenExpiresAt)
	return claims
}

// testTokenWithoutExpiry gives a token like testToken, but without the exp
// claim.
func testTokenWithoutExpiry() *jwt.ExtClaims[claims.Info] {
	claims := testToken(testUserIDText)
	claims.ExpiresAt = nil
	return claims
}

// testTokenWithTokenID gives a token like testToken, but with tokenID in the
// ext claim. An empty tokenID gives a token without a token ID.
func testTokenWithTokenID(tokenID string) *jwt.ExtClaims[claims.Info] {
	claims := testToken(testUserIDText)
	claims.Extension.TokenID = tokenID
	return claims
}
