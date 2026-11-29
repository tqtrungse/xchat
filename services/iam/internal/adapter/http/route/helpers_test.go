/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"testing"
	"time"

	"xchat/services/iam/internal/adapter/http/httpx"
	"xchat/services/iam/internal/adapter/http/rejection"

	"xchat/pkg/jwt"
	"xchat/pkg/log"
	"xchat/pkg/log/logtest"
	"xchat/pkg/reject"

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

// testSubject is the "sub" claim of testToken. The register handler gives it
// to the use case as the external ID of the user.
const testSubject = "auth0|external-42"

// testPhoneHash is the phone hash in the ext claim of testToken. The register
// handler gives it to the use case. It has the length of a real phone hash,
// but the handler does not check the length.
var testPhoneHash = []byte("phone-hash-16-by")

// testToken gives a verified token with testSubject in the "sub" claim, and
// userID and testPhoneHash in the ext claim.
func testToken(userID string) *jwt.ExtClaims[httpx.Claims] {
	return testTokenWithSubject(userID, testSubject)
}

// testTokenWithPhoneHash gives a token like testToken, but with phoneHash in the
// ext claim. A nil or empty phoneHash gives a token without a phone hash.
func testTokenWithPhoneHash(userID string, phoneHash []byte) *jwt.ExtClaims[httpx.Claims] {
	claims := testToken(userID)
	claims.Extension.PhoneHash = phoneHash
	return claims
}

// testTokenWithSubject gives a verified token with subject in the "sub" claim,
// and userID and testPhoneHash in the ext claim.
func testTokenWithSubject(userID string, subject string) *jwt.ExtClaims[httpx.Claims] {
	claims := &jwt.ExtClaims[httpx.Claims]{
		Extension: httpx.Claims{
			UserID:    userID,
			PhoneHash: testPhoneHash,
		},
	}
	claims.Subject = subject
	return claims
}
