/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"errors"
	"net/http"
	"time"

	"xchat/services/iam/internal/adapter/http/claims"
	"xchat/services/iam/internal/adapter/http/rejection"
	"xchat/services/iam/internal/application/device/logout"
	"xchat/services/iam/internal/domain/token"
	"xchat/services/iam/internal/domain/user"

	"xchat/pkg/httpx"
	"xchat/pkg/log"
	"xchat/pkg/reject"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// LogoutHandler handles POST /api/device/logout. It records the access token
// as revoked and answers the logout URL of the identity provider.
type LogoutHandler struct {
	usecase    LogoutUsecase
	timeout    time.Duration
	logger     *log.Logger
	rejections *reject.Stats[rejection.Reason]
}

// NewLogoutHandler makes a LogoutHandler. The caller must give all arguments.
// timeout is the deadline of the use case. A timeout of zero or less disables
// the deadline.
func NewLogoutHandler(
	usecase LogoutUsecase,
	timeout time.Duration,
	logger *log.Logger,
	rejections *reject.Stats[rejection.Reason],
) *LogoutHandler {
	return &LogoutHandler{
		usecase:    usecase,
		timeout:    timeout,
		logger:     logger,
		rejections: rejections,
	}
}

// Mount registers the route on group. group must run the authentication
// middleware, because the handler reads the claims that it attaches.
func (h *LogoutHandler) Mount(group *gin.RouterGroup) {
	group.POST("/device/logout", h.handle)
}

func (h *LogoutHandler) handle(c *gin.Context) {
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
	expiresAt := authClaims.ExpiresAt.Time

	ctx, cancel := withTimeout(c.Request.Context(), h.timeout)
	defer cancel()

	resp, err := h.usecase.Logout(ctx, tokenID, expiresAt)
	if err != nil {
		respondUsecaseFailure(
			c,
			h.logger,
			h.rejections,
			"failed to logout",
			userID,
			err,
			mapLogoutError(err),
		)
		return
	}
	if resp == nil {
		// The use case must return a response when it returns no error.
		h.logger.Error(
			"logout returned no response",
			zap.String("user_id", userID.String()),
		)
		httpx.RespondError(c, http.StatusInternalServerError, "internal_error", httpx.ErrInternal.Error())
		return
	}

	err = httpx.RespondSuccess(c, http.StatusOK, resp)
	switch {
	case err == nil:

	case httpx.IsClientGone(c, err):
		h.rejections.Record(rejection.ResponseWrite, err)

	default:
		// The encoding failed, or write failed for a reason that is not the
		// client.
		h.logger.Error(
			"failed to respond to logout",
			zap.String("user_id", userID.String()),
			zap.Error(err),
		)
	}
}

// mapLogoutError converts an error of the use case to a response.
func mapLogoutError(err error) usecaseFailure {
	switch {
	case errors.Is(err, logout.ErrBusy):
		return usecaseFailure{
			status:      http.StatusServiceUnavailable,
			code:        "busy",
			description: logout.ErrBusy.Error(),
			retryAfter:  retryAfterBusySeconds,
		}

	case errors.Is(err, logout.ErrInternal):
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
