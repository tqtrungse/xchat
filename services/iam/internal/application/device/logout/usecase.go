/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package logout

import (
	"context"
	"errors"
	"time"

	"xchat/services/iam/internal/domain/token"

	"xchat/pkg/database/sql"
	"xchat/pkg/jwt"
	"xchat/pkg/log"

	"go.uber.org/zap"
)

// Usecase records a token as revoked and gives the logout URL of the identity
// provider to the client.
type Usecase struct {
	db           sql.DB
	logger       *log.Logger
	tokenRevoker TokenRevoker
	logoutURL    string
}

// New creates a Usecase. All arguments are required. The caller must validate
// logoutURL before it calls New.
func New(
	db sql.DB,
	logger *log.Logger,
	tokenRevoker TokenRevoker,
	logoutURL string,
) *Usecase {
	return &Usecase{
		db:           db,
		logger:       logger,
		tokenRevoker: tokenRevoker,
		logoutURL:    logoutURL,
	}
}

// Logout records tokenID as revoked, then gives the logout URL of the identity
// provider. The caller must give the token ID and the exp claim of a verified
// access token. The client calls the returned URL after Logout succeeds.
//
// The token verifier accepts a token until exp plus jwt.ClockSkew. Logout keeps
// the revocation until the same time. With exp only, the token gets device
// tickets again in this last part of its life.
//
// Logout returns ErrBusy if the deadline of ctx expires before the write ends.
// It returns ErrInternal for any other failure.
func (u *Usecase) Logout(
	ctx context.Context,
	tokenID token.ID,
	expiresAt time.Time,
) (*Response, error) {
	revokedUntil := expiresAt.Add(jwt.ClockSkew)
	err := u.db.WithDB(ctx, sql.TxSourcePrimary, func(dbCtx context.Context) error {
		return u.tokenRevoker.Upsert(dbCtx, tokenID, revokedUntil)
	})
	if err == nil {
		return &Response{LogoutURL: u.logoutURL}, nil
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, ErrBusy
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		u.logger.Debug("failed to revoke token", zap.Error(err), zap.String("token_id", tokenID.String()))
	} else {
		u.logger.Error("failed to revoke token", zap.Error(err), zap.String("token_id", tokenID.String()))
	}
	return nil, ErrInternal
}
