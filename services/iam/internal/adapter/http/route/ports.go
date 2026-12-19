/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import (
	"context"
	"time"

	"xchat/services/iam/internal/application/device/issueticket"
	"xchat/services/iam/internal/application/device/logout"
	"xchat/services/iam/internal/application/device/register"
	"xchat/services/iam/internal/domain/token"
	"xchat/services/iam/internal/domain/user"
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

// DeviceTicketIssuer is the use case that the handler of POST /api/device/ticket
// calls. *issueticket.Usecase implements it.
type DeviceTicketIssuer interface {
	IssueTicket(
		ctx context.Context,
		tokenID token.ID,
		userID user.ID,
		req issueticket.Request,
	) (*issueticket.Response, error)
}

// LogoutUsecase is the use case that the handler of POST /api/device/logout
// calls. *logout.Usecase implements it.
type LogoutUsecase interface {
	Logout(
		ctx context.Context,
		tokenID token.ID,
		expiresAt time.Time,
	) (*logout.Response, error)
}
