/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"xchat/services/iam/internal/adapter/http/claims"
	"xchat/services/iam/internal/adapter/http/rejection"
	"xchat/services/iam/internal/application/device/register"
	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/httpx"
	"xchat/pkg/log"
	slicepool "xchat/pkg/pool/slice"
	"xchat/pkg/ratelimit"
	"xchat/pkg/reject"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

const (
	// maxRegisterDeviceBodyBytes limits the request body to 2.5 KiB. The largest
	// valid request takes 1056 bytes. A client gets this size when its JSON
	// encoder escapes each byte of device_name as \u00XX. The encoding/json
	// package of Go escapes <, >, and & so. The limit leaves room for white
	// space and for other encoders.
	maxRegisterDeviceBodyBytes = 2560

	// retryAfterBusySeconds is the value of the Retry-After header for a request
	// that the use case rejects as busy.
	retryAfterBusySeconds = "1"
)

// RegisterDeviceHandler handles POST /api/device/register. It registers a
// device for the user in the token. The use case creates the user if it does
// not exist.
type RegisterDeviceHandler struct {
	usecase     DeviceRegisterer
	timeout     time.Duration
	logger      *log.Logger
	rejections  *reject.Stats[rejection.Reason]
	rateLimiter *ratelimit.Limiter[user.ID]

	// clearBuffer clears a buffer of the request and gives it back to the pool.
	// The buffers hold the password digest and the keys. The default is
	// slicepool.PutZeroed. A test replaces it to see each buffer that the
	// handler clears.
	clearBuffer func(buf []byte)
}

// NewRegisterDeviceHandler makes a RegisterDeviceHandler. The caller must give all
// arguments. timeout is the deadline of the use case. A timeout of zero or less
// disables the deadline. rateLimiter limits the number of register requests of
// one user. The handler checks it before it reads the body.
func NewRegisterDeviceHandler(
	usecase DeviceRegisterer,
	timeout time.Duration,
	logger *log.Logger,
	rejections *reject.Stats[rejection.Reason],
	rateLimiter *ratelimit.Limiter[user.ID],
) *RegisterDeviceHandler {
	return &RegisterDeviceHandler{
		usecase:     usecase,
		timeout:     timeout,
		logger:      logger,
		rejections:  rejections,
		rateLimiter: rateLimiter,
		clearBuffer: slicepool.PutZeroed,
	}
}

// Mount registers the route on group. group must run the authentication
// middleware, because the handler reads the claims that it attaches.
func (h *RegisterDeviceHandler) Mount(group *gin.RouterGroup) {
	group.POST("/device/register", h.handle)
}

func (h *RegisterDeviceHandler) handle(c *gin.Context) {
	authClaims, authenticated := claims.Authenticated(c)
	if !authenticated {
		rejectInvalidToken(c, h.rejections)
		return
	}
	userID, err := user.ParseID(authClaims.Extension.UserID)
	if err != nil {
		rejectInvalidToken(c, h.rejections)
		return
	}
	userExternalID := authClaims.Subject

	phoneHash, hasPhoneHash := requirePhoneHash(c, h.rejections)
	if !hasPhoneHash {
		return
	}

	// The check comes after the token checks, so a token that is not valid does
	// not use the quota of the user. It comes before the body, so a rejected
	// request does not read the body or start the use case.
	if !allowRateLimit(c, h.rateLimiter, h.rejections, registerDeviceRateLimitReasons, userID) {
		return
	}

	// The clear runs before the decoding can fail. The decoder can fill a buffer
	// before it reports an error, so a failed decoding also clears the buffers.
	var req register.Request
	defer func() {
		h.clearBuffer(req.Password)
		h.clearBuffer(req.DevicePeerPub)
		h.clearBuffer(req.DeviceIdentityPub)
	}()
	if !decodeRequestBody(c, h.rejections, &req, maxRegisterDeviceBodyBytes) {
		return
	}

	ctx, cancel := withTimeout(c.Request.Context(), h.timeout)
	defer cancel()

	identity := register.Identity{
		UserID:     userID,
		ExternalID: userExternalID,
		PhoneHash:  phoneHash,
	}
	resp, err := h.usecase.Register(ctx, &identity, &req)
	if err != nil {
		respondUsecaseFailure(
			c,
			h.logger,
			h.rejections,
			"failed to register device",
			userID,
			err,
			mapRegisterDeviceError(err),
		)
		return
	}
	if resp == nil {
		// The use case must return a response when it returns no error.
		h.logger.Error(
			"register device returned no response",
			zap.String("user_id", userID.String()),
		)
		httpx.RespondError(c, http.StatusInternalServerError, "internal_error", httpx.ErrInternal.Error())
		return
	}

	err = httpx.RespondSuccess(c, http.StatusCreated, resp)
	switch {
	case err == nil:

	case httpx.IsClientGone(c, err):
		h.rejections.Record(rejection.ResponseWrite, err)
		// The device exists, but the client may not have the ID. The client
		// can send the same request again to get the ID. The log helps to find
		// the device afterward.
		h.logger.Warn(
			"client left before the response of register device",
			zap.String("user_id", userID.String()),
			zap.String("device_id", resp.DeviceID),
		)

	default:
		// The encoding failed, or write failed for a reason that is not the
		// client.
		h.logger.Error(
			"failed to respond to register device",
			zap.String("user_id", userID.String()),
			zap.Error(err),
		)
	}
}

// mapRegisterDeviceError converts an error of the use case to a response.
//
// A wrong credential and an invalid field give the same response. A client
// cannot learn from the response whether the user exists. Only the rejection
// stats count a wrong credential apart, so that an alert can find a password
// guess.
//
// The phone_exists response does not tell a client about the phone number of
// another person. The phone hash comes from the token, so the token proves that
// the client has the phone number. The client cannot fix this error with another
// request body. The user must recover the account.
func mapRegisterDeviceError(err error) usecaseFailure {
	switch {
	case errors.Is(err, register.ErrCredentialsRejected):
		return usecaseFailure{
			status:          http.StatusBadRequest,
			code:            "invalid_request",
			description:     register.ErrRequestInvalid.Error(),
			reason:          register.ErrCredentialsRejected,
			rejectionReason: rejection.RegisterCredential,
		}

	case errors.Is(err, register.ErrRequestInvalid):
		return usecaseFailure{
			status:          http.StatusBadRequest,
			code:            "invalid_request",
			description:     register.ErrRequestInvalid.Error(),
			reason:          register.ErrRequestInvalid,
			rejectionReason: rejection.RequestBody,
		}

	case errors.Is(err, register.ErrUserLocked):
		return usecaseFailure{
			status:      http.StatusForbidden,
			code:        "user_locked",
			description: register.ErrUserLocked.Error(),
		}

	case errors.Is(err, register.ErrUserReachMaxDevices):
		return usecaseFailure{
			status:      http.StatusForbidden,
			code:        "max_devices_reached",
			description: register.ErrUserReachMaxDevices.Error(),
		}

	case errors.Is(err, register.ErrUserExists):
		return usecaseFailure{
			status:      http.StatusConflict,
			code:        "user_exists",
			description: register.ErrUserExists.Error(),
		}

	case errors.Is(err, register.ErrPhoneExists):
		return usecaseFailure{
			status:      http.StatusConflict,
			code:        "phone_exists",
			description: register.ErrPhoneExists.Error(),
		}

	case errors.Is(err, register.ErrDeviceExists):
		return usecaseFailure{
			status:      http.StatusConflict,
			code:        "device_exists",
			description: register.ErrDeviceExists.Error(),
		}

	case errors.Is(err, register.ErrBusy):
		return usecaseFailure{
			status:      http.StatusServiceUnavailable,
			code:        "busy",
			description: register.ErrBusy.Error(),
			retryAfter:  retryAfterBusySeconds,
		}

	case errors.Is(err, register.ErrTooManyAttempts):
		// The user comes from the token. Thus, the wait does not tell the client
		// whether another user exists.
		return usecaseFailure{
			status:          http.StatusTooManyRequests,
			code:            "too_many_attempts",
			description:     register.ErrTooManyAttempts.Error(),
			reason:          register.ErrTooManyAttempts,
			rejectionReason: rejection.RegisterAttemptsWait,
			retryAfter:      retryAfterAttemptsSeconds(err),
		}

	case errors.Is(err, register.ErrInternal):
		return usecaseFailure{
			status:      http.StatusInternalServerError,
			code:        "internal_error",
			description: httpx.ErrInternal.Error(),
		}

	default:
		return usecaseFailure{
			status:      http.StatusInternalServerError,
			code:        "internal_error",
			description: httpx.ErrInternal.Error(),
			unexpected:  true,
		}
	}
}

// retryAfterAttemptsSeconds gives the Retry-After value for the wait in err, in
// whole seconds. It rounds up, so that a client that obeys the header does not
// arrive before the wait ends. The value is at least 1.
func retryAfterAttemptsSeconds(err error) string {
	var attemptsErr *register.TooManyAttemptsError
	if !errors.As(err, &attemptsErr) || attemptsErr == nil {
		return "1"
	}
	seconds := (attemptsErr.RetryAfter + time.Second - 1) / time.Second
	return strconv.FormatInt(max(int64(seconds), 1), 10)
}
