/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"xchat/services/iam/internal/adapter/http/claims"
	"xchat/services/iam/internal/adapter/http/rejection"
	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/httpx"
	"xchat/pkg/log"
	slicepool "xchat/pkg/pool/slice"
	"xchat/pkg/reject"

	"github.com/gin-gonic/gin"
	"github.com/mailru/easyjson"
	"github.com/mailru/easyjson/jlexer"
	"go.uber.org/zap"
)

// requireAuthenticatedUser gives the ID of the user in the claims that the
// authentication middleware attached to the request.
//
// If the claims are missing or the user ID is not valid, requireAuthenticatedUser
// records the rejection, writes the 401 response, and returns false. The caller
// must stop.
func requireAuthenticatedUser(
	c *gin.Context,
	rejections *reject.Stats[rejection.Reason],
) (user.ID, string, bool) {
	userID, userExternalID, authenticated := claims.AuthenticatedUserID(c)
	if !authenticated {
		rejections.Record(rejection.AuthToken, httpx.ErrAuthVerify)
		httpx.RespondInvalidToken(c)
		return user.ID{}, "", false
	}
	return userID, userExternalID, true
}

// requirePhoneHash gives the phone hash in the claims that the authentication
// middleware attached to the request. The identity provider adds the hash to
// the token after the user proves the phone number.
//
// If the claims have no phone hash, the token or the setup of the identity
// provider is not valid. The client cannot fix that with another request body.
// Therefore, requirePhoneHash records the rejection as a token rejection, writes
// the 401 response, and returns false. The caller must stop.
//
// requirePhoneHash does not check the length of the hash. The use case does.
func requirePhoneHash(
	c *gin.Context,
	rejections *reject.Stats[rejection.Reason],
) ([]byte, bool) {
	phoneHash := claims.AuthenticatedPhoneHash(c)
	if len(phoneHash) == 0 {
		rejections.Record(rejection.AuthToken, httpx.ErrAuthVerify)
		httpx.RespondInvalidToken(c)
		return nil, false
	}
	return phoneHash, true
}

// withTimeout gives a copy of ctx with a deadline after timeout. If timeout is
// zero or negative, withTimeout gives ctx without a new deadline. The caller
// must call the cancel function after the use case returns.
//
// The request context ends only when the client leaves. The HTTP write timeout
// does not end it. Without a deadline, a use case can wait without limit for a
// free database connection or a free password hasher.
func withTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

// decodeRequestBody reads the JSON body of the request into out. A body larger
// than maxBodyBytes gives 413. The pooled buffer limits the read, so
// http.MaxBytesReader is not necessary.
//
// The decoder copies each value out of the buffer, and decodeRequestBody clears
// the buffer before it returns it to the pool. Other copies stay: the heap
// buffer of each string with an escape, and the buffers of net/http and TLS.
//
// If the decoding fails, decodeRequestBody records the rejection, writes the
// error response, and returns false. The caller must stop, and must still clear
// the buffers of out, because the decoder can fill them before it fails.
func decodeRequestBody(
	c *gin.Context,
	rejections *reject.Stats[rejection.Reason],
	out easyjson.Unmarshaler,
	maxBodyBytes int,
) bool {
	body := slicepool.Get(maxBodyBytes + 1)
	defer slicepool.PutZeroed(body)

	bodyLength, err := io.ReadFull(c.Request.Body, body)
	switch {
	case err == nil:
		// The body filled the buffer, so it has more than maxBodyBytes bytes.
		rejections.Record(rejection.RequestBody, errBodyTooLarge)
		httpx.RespondError(c, http.StatusRequestEntityTooLarge, "request_too_large", errBodyTooLarge.Error())
		return false

	case errors.Is(err, io.EOF),
		errors.Is(err, io.ErrUnexpectedEOF):
		// The body ended before the buffer was full. io.ReadFull gives io.EOF
		// for an empty body.
		lexer := jlexer.Lexer{Data: body[:bodyLength]}
		out.UnmarshalEasyJSON(&lexer)
		err = lexer.Error()
	}
	if err == nil {
		return true
	}

	// The read or the decoding failed. Decoder errors can contain request
	// values; record only the rejection category.
	rejections.Record(rejection.RequestBody, errBodyInvalid)
	httpx.RespondError(c, http.StatusBadRequest, "invalid_request_body", errBodyInvalid.Error())
	return false
}

// usecaseFailure is the HTTP form of an error of a use case. Each handler has a
// function that converts the errors of its use case to a usecaseFailure.
type usecaseFailure struct {
	status      int
	code        string
	description string

	// reason is not nil if the client sent a request that is not valid. The
	// handler records it in the rejection stats.
	reason error

	// retryAfter is the value of the Retry-After header. Optional.
	retryAfter string

	// unexpected is true if the use case does not define the error.
	unexpected bool
}

// respondUsecaseFailure writes the response for failure. err is the error that
// the use case returned. message is the log message for an unexpected error.
//
// The response never contains the text of err. The use case already logs the
// causes of its internal error, so only an error that the use case does not
// define is logged here.
func respondUsecaseFailure(
	c *gin.Context,
	logger *log.Logger,
	rejections *reject.Stats[rejection.Reason],
	message string,
	userID user.ID,
	err error,
	failure usecaseFailure,
) {
	switch {
	case failure.reason != nil:
		rejections.Record(rejection.RequestBody, failure.reason)

	case failure.unexpected:
		logger.Error(
			message,
			zap.String("user_id", userID.String()),
			zap.Error(err),
		)
	}

	if failure.retryAfter != "" {
		c.Header("Retry-After", failure.retryAfter)
	}
	httpx.RespondError(c, failure.status, failure.code, failure.description)
}
