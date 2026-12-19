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
	"strconv"
	"time"

	"xchat/services/iam/internal/adapter/http/claims"
	"xchat/services/iam/internal/adapter/http/rejection"
	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/httpx"
	"xchat/pkg/log"
	slicepool "xchat/pkg/pool/slice"
	"xchat/pkg/ratelimit"
	"xchat/pkg/reject"

	"github.com/gin-gonic/gin"
	"github.com/mailru/easyjson"
	"github.com/mailru/easyjson/jlexer"
	"go.uber.org/zap"
)

// rejectInvalidToken records a token rejection and writes the 401 response. The
// caller must stop.
func rejectInvalidToken(
	c *gin.Context,
	rejections *reject.Stats[rejection.Reason],
) {
	rejections.Record(rejection.AuthToken, httpx.ErrAuthVerify)
	httpx.RespondInvalidToken(c)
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

// rateLimitReasons are the rejection reasons of the limiter of one route. Each
// route has its own reasons, so that an alert can tell which route rejects.
type rateLimitReasons struct {
	// quota counts the requests that the quota of the user rejects.
	quota rejection.Reason

	// capacity counts the requests that a full limiter table rejects.
	capacity rejection.Reason
}

var (
	issueDeviceTicketRateLimitReasons = rateLimitReasons{
		quota:    rejection.IssueTicketRateLimit,
		capacity: rejection.IssueTicketRateLimitCapacity,
	}
	registerDeviceRateLimitReasons = rateLimitReasons{
		quota:    rejection.RegisterRateLimit,
		capacity: rejection.RegisterRateLimitCapacity,
	}
)

// allowRateLimit checks the rate limit of userID. If limiter rejects the
// request, allowRateLimit records the rejection with a reason of reasons,
// writes the error response, and returns false. The caller must stop.
//
// A full limiter table is a server problem, not a user quota, so it answers
// 503 and has its own rejection reason. Any other rejection answers 429.
func allowRateLimit(
	c *gin.Context,
	limiter *ratelimit.Limiter[user.ID],
	rejections *reject.Stats[rejection.Reason],
	reasons rateLimitReasons,
	userID user.ID,
) bool {
	decision := limiter.Allow(userID)
	if decision.Reason == ratelimit.Allowed {
		return true
	}

	c.Header("Retry-After", strconv.Itoa(decision.RetryAfter))
	if decision.Overloaded() {
		rejections.Record(reasons.capacity, nil)
		httpx.RespondError(c, http.StatusServiceUnavailable, "busy", errServerBusy.Error())
	} else {
		rejections.Record(reasons.quota, nil)
		httpx.RespondError(c, http.StatusTooManyRequests, "too_many_requests", errRateLimited.Error())
	}
	return false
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

	// reason is not nil if the handler records the request in the rejection
	// stats, for example a request that is not valid.
	reason error

	// rejectionReason is the counter of the rejection stats for reason. It must
	// be set when reason is not nil. The zero value is AuthHeader, so do not
	// omit it.
	rejectionReason rejection.Reason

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
		rejections.Record(failure.rejectionReason, failure.reason)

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
