/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"context"
	"errors"
	"net/http"
	"time"

	"xchat/services/iam/internal/adapter/http/httpx"
	"xchat/services/iam/internal/adapter/http/rejection"
	"xchat/services/iam/internal/application/device/register"
	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/log"
	slicepool "xchat/pkg/pool/slice"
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

// DeviceRegisterer is the use case that the handler of POST /api/device/register
// calls. *register.Usecase implements it.
type DeviceRegisterer interface {
	Register(
		ctx context.Context,
		identity *register.Identity,
		req *register.Request,
	) (*register.Response, error)
}

// RegisterDeviceHandler handles POST /api/device/register. It registers a
// device for the user in the token. The use case creates the user if it does
// not exist.
type RegisterDeviceHandler struct {
	usecase    DeviceRegisterer
	timeout    time.Duration
	logger     *log.Logger
	rejections *reject.Stats[rejection.Reason]

	// clearBuffer clears a buffer of the request and gives it back to the pool.
	// The buffers hold the password digest and the keys. The default is
	// slicepool.PutZeroed. A test replaces it to see each buffer that the
	// handler clears.
	clearBuffer func(buf []byte)
}

// NewRegisterDeviceHandler makes a RegisterDeviceHandler. The caller must give all
// arguments. timeout is the deadline of the use case. A timeout of zero or less
// disables the deadline.
func NewRegisterDeviceHandler(
	usecase DeviceRegisterer,
	timeout time.Duration,
	logger *log.Logger,
	rejections *reject.Stats[rejection.Reason],
) *RegisterDeviceHandler {
	return &RegisterDeviceHandler{
		usecase:     usecase,
		timeout:     timeout,
		logger:      logger,
		rejections:  rejections,
		clearBuffer: slicepool.PutZeroed,
	}
}

// Mount registers the route on group. group must run the authentication
// middleware, because the handler reads the claims that it attaches.
func (h *RegisterDeviceHandler) Mount(group *gin.RouterGroup) {
	group.POST("/device/register", h.handle)
}

func (h *RegisterDeviceHandler) handle(c *gin.Context) {
	userID, userExternalID, authenticated := requireAuthenticatedUser(c, h.rejections)
	if !authenticated {
		return
	}

	phoneHash, hasPhoneHash := requirePhoneHash(c, h.rejections)
	if !hasPhoneHash {
		return
	}

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRegisterDeviceBodyBytes)

	// The clear runs before the decoding can fail. The decoder can fill a buffer
	// before it reports an error, so a failed decoding also clears the buffers.
	var req register.Request
	defer func() {
		h.clearBuffer(req.Password)
		h.clearBuffer(req.DevicePeerPub)
		h.clearBuffer(req.DeviceIdentityPub)
	}()
	if !decodeRequestBody(c, h.rejections, &req) {
		return
	}

	ctx, cancel := withTimeout(c.Request.Context(), h.timeout)
	defer cancel()

	identity := register.Identity{
		UserID:     user.ID(userID),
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
			zap.Uint64("user_id", userID),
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
			zap.Uint64("user_id", userID),
			zap.String("device_id", resp.DeviceID),
		)

	default:
		// The encoding failed, or write failed for a reason that is not the
		// client.
		h.logger.Error(
			"failed to respond to register device",
			zap.Uint64("user_id", userID),
			zap.Error(err),
		)
	}
}

// mapRegisterDeviceError converts an error of the use case to a response.
//
// A wrong credential and an invalid field give the same response. A client
// cannot learn from the response whether the user exists.
//
// The phone_exists response does not tell a client about the phone number of
// another person. The phone hash comes from the token, so the token proves that
// the client has the phone number. The client cannot fix this error with another
// request body. The user must recover the account.
func mapRegisterDeviceError(err error) usecaseFailure {
	switch {
	case errors.Is(err, register.ErrRequestInvalid):
		return usecaseFailure{
			status:      http.StatusBadRequest,
			code:        "invalid_request",
			description: register.ErrRequestInvalid.Error(),
			reason:      register.ErrRequestInvalid,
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
