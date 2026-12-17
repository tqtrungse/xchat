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
	"xchat/services/iam/internal/application/device/issueticket"
	"xchat/services/iam/internal/domain/token"
	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/httpx"
	"xchat/pkg/log"
	slicepool "xchat/pkg/pool/slice"
	"xchat/pkg/ratelimit"
	"xchat/pkg/reject"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// maxIssueDeviceTicketBodyBytes limits the request body. A valid request has
// one device ID, so it takes less than 100 bytes.
const maxIssueDeviceTicketBodyBytes = 1 << 10

// IssueDeviceTicketHandler handles POST /api/device/ticket. It issues a ticket
// for a device of the user in the token. The device sends the ticket to the hub
// to connect.
type IssueDeviceTicketHandler struct {
	usecase     DeviceTicketIssuer
	timeout     time.Duration
	logger      *log.Logger
	rejections  *reject.Stats[rejection.Reason]
	rateLimiter *ratelimit.Limiter[user.ID]
}

// NewIssueDeviceTicketHandler makes a IssueDeviceTicketHandler. The caller must give all
// arguments. timeout is the deadline of the use case. A timeout of zero or less
// disables the deadline. rateLimiter limits the number of tickets that one user
// can request; the handler checks it before it calls usecase.
func NewIssueDeviceTicketHandler(
	usecase DeviceTicketIssuer,
	timeout time.Duration,
	logger *log.Logger,
	rejections *reject.Stats[rejection.Reason],
	rateLimiter *ratelimit.Limiter[user.ID],
) *IssueDeviceTicketHandler {
	return &IssueDeviceTicketHandler{
		usecase:     usecase,
		timeout:     timeout,
		logger:      logger,
		rejections:  rejections,
		rateLimiter: rateLimiter,
	}
}

// Mount registers the route on group. group must run the authentication
// middleware, because the handler reads the claims that it attaches.
func (h *IssueDeviceTicketHandler) Mount(group *gin.RouterGroup) {
	group.POST("/device/ticket", h.handle)
}

// allowTicketRequest checks the rate limit of userID. If the limiter rejects
// the request, allowTicketRequest records the rejection, writes the error
// response, and returns false. The caller must stop.
//
// A full limiter table is a server problem, not a user quota, so it answers
// 503 and has its own rejection reason. Any other rejection answers 429.
func (h *IssueDeviceTicketHandler) allowTicketRequest(c *gin.Context, userID user.ID) bool {
	decision := h.rateLimiter.Allow(userID)
	if decision.Reason == ratelimit.Allowed {
		return true
	}

	c.Header("Retry-After", strconv.Itoa(decision.RetryAfter))
	if decision.Overloaded() {
		h.rejections.Record(rejection.RateLimitCapacity, nil)
		httpx.RespondError(c, http.StatusServiceUnavailable, "busy", errServerBusy.Error())
	} else {
		h.rejections.Record(rejection.RateLimit, nil)
		httpx.RespondError(c, http.StatusTooManyRequests, "too_many_requests", errRateLimited.Error())
	}
	return false
}

func (h *IssueDeviceTicketHandler) handle(c *gin.Context) {
	authClaims, authenticated := claims.Authenticated(c)
	if !authenticated {
		rejectInvalidToken(c, h.rejections)
		return
	}

	tokenID, err := token.ParseID(authClaims.Extension.TokenID)
	if err != nil {
		rejectInvalidToken(c, h.rejections)
		return
	}

	userID, err := user.ParseID(authClaims.Extension.UserID)
	if err != nil {
		rejectInvalidToken(c, h.rejections)
		return
	}

	if !h.allowTicketRequest(c, userID) {
		return
	}

	var req issueticket.Request
	if !decodeRequestBody(c, h.rejections, &req, maxIssueDeviceTicketBodyBytes) {
		return
	}

	ctx, cancel := withTimeout(c.Request.Context(), h.timeout)
	defer cancel()

	resp, err := h.usecase.IssueTicket(ctx, tokenID, userID, req)
	if err != nil {
		respondUsecaseFailure(
			c,
			h.logger,
			h.rejections,
			"failed to issue device ticket",
			userID,
			err,
			mapIssueDeviceTicketError(err),
		)
		return
	}
	if resp == nil {
		// The use case must return a response when it returns no error.
		h.logger.Error(
			"issue device ticket returned no response",
			zap.String("user_id", userID.String()),
		)
		httpx.RespondError(c, http.StatusInternalServerError, "internal_error", httpx.ErrInternal.Error())
		return
	}
	// The ticket buffer belongs to the handler. It holds a signed credential,
	// so the handler clears it and returns it to the pool on each path.
	defer slicepool.PutZeroed(resp.Ticket)

	err = httpx.RespondSuccess(c, http.StatusOK, resp)
	switch {
	case err == nil:

	case httpx.IsClientGone(c, err):
		h.rejections.Record(rejection.ResponseWrite, err)

	default:
		// The encoding failed, or write failed for a reason that is not the
		// client.
		h.logger.Error(
			"failed to respond to issue device ticket",
			zap.String("user_id", userID.String()),
			zap.Error(err),
		)
	}
}

// mapIssueDeviceTicketError converts an error of the use case to a response.
//
// A device that does not exist and a device of another user give the same
// response. A client cannot learn from the response whether a device ID exists.
func mapIssueDeviceTicketError(err error) usecaseFailure {
	switch {
	case errors.Is(err, issueticket.ErrRequestInvalid):
		return usecaseFailure{
			status:      http.StatusBadRequest,
			code:        "invalid_request",
			description: issueticket.ErrRequestInvalid.Error(),
			reason:      issueticket.ErrRequestInvalid,
		}

	case errors.Is(err, issueticket.ErrDeviceNotFound):
		return usecaseFailure{
			status:      http.StatusNotFound,
			code:        "device_not_found",
			description: issueticket.ErrDeviceNotFound.Error(),
		}

	case errors.Is(err, issueticket.ErrTokenRevoked):
		return usecaseFailure{
			status:      http.StatusUnauthorized,
			code:        "invalid_token",
			description: "failed to verify token",
		}

	case errors.Is(err, issueticket.ErrDeviceInactive):
		return usecaseFailure{
			status:      http.StatusForbidden,
			code:        "device_inactive",
			description: issueticket.ErrDeviceInactive.Error(),
		}

	case errors.Is(err, issueticket.ErrBusy):
		return usecaseFailure{
			status:      http.StatusServiceUnavailable,
			code:        "busy",
			description: issueticket.ErrBusy.Error(),
			retryAfter:  retryAfterBusySeconds,
		}

	case errors.Is(err, issueticket.ErrInternal):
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
