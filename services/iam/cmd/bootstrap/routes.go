/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"time"

	iamhttp "xchat/services/iam/internal/adapter/http"
	"xchat/services/iam/internal/adapter/http/rejection"
	"xchat/services/iam/internal/adapter/http/route"
	"xchat/services/iam/internal/application/device/issueticket"
	"xchat/services/iam/internal/application/device/logout"
	"xchat/services/iam/internal/application/device/register"
	"xchat/services/iam/internal/domain/user"
	"xchat/services/iam/internal/infrastructure/crypto"
	devicestore "xchat/services/iam/internal/infrastructure/mysql/device"
	"xchat/services/iam/internal/infrastructure/mysql/revoketoken"
	userstore "xchat/services/iam/internal/infrastructure/mysql/user"

	"xchat/pkg/config"
	"xchat/pkg/database/sql"
	"xchat/pkg/generator"
	"xchat/pkg/log"
	"xchat/pkg/ratelimit"
	"xchat/pkg/reject"
	"xchat/pkg/secret"
)

// buildRoutes connects the dependencies of each use case by hand and gives the
// HTTP handlers that serve them. secretReader reads each secret that the config
// names. It opens the database. closeFn closes the database. The caller calls
// closeFn after the server stops, and not before: a request that is still active
// uses the database.
//
// The caller gives httpWriteTimeout, the write timeout of the HTTP server, so
// that buildRoutes can check that each use case deadline is less than it. The
// caller gives oidcIssuer, the issuer URL of the access tokens, so that
// buildRoutes can check that the logout URL is under it.
//
// To add a use case, build its dependencies here, make its handler, and append
// the handler to the result.
func buildRoutes(
	ctx context.Context,
	loader config.Loader,
	httpWriteTimeout time.Duration,
	oidcIssuer string,
	secretReader secret.Reader,
	logger *log.Logger,
	rejections *reject.Stats[rejection.Reason],
) (routes []iamhttp.Mounter, closeFn func() error, err error) {
	dbConfig, err := sql.LoadConfig(loader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load database config: %w", err)
	}

	id, err := machineID(loader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to make the machine ID: %w", err)
	}

	intGenerator, err := generator.NewInt(id)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create the ID generator: %w", err)
	}

	// Read and validate all config before the database opens. A wrong config then
	// does not open a connection.
	ticketSigner, err := loadTicketSigner(ctx, loader, secretReader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load the ticket signer: %w", err)
	}

	hubDescriptor, err := loadHubEndpoint(loader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load the hub descriptor: %w", err)
	}

	passwordPeppers, passwordPepperCurrent, err := loadPasswordPeppers(ctx, loader, secretReader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load the password peppers: %w", err)
	}

	passwordHasher, err := crypto.NewKeyedHasher(passwordPeppers, passwordPepperCurrent)
	// NewKeyedHasher copies each key, so the originals must not stay in memory.
	clearPasswordPeppers(passwordPeppers)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create the password hasher: %w", err)
	}

	routeConfig, err := route.LoadConfig(loader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load route config: %w", err)
	}

	err = routeConfig.Validate(httpWriteTimeout, oidcIssuer)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid route config: %w", err)
	}

	db := sql.NewMySql(logger)
	closeDB, err := db.Open(ctx, dbConfig)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open the database: %w", err)
	}
	defer func() {
		// Do not leave the database open if a later step fails. A return that
		// gives an error also sets closeFn to nil, so the deferred call uses
		// closeDB.
		if err != nil {
			err = errors.Join(err, closeDB())
		}
	}()

	// The methods of these types have pointer receivers, so the pointers, and not
	// the values, implement the ports of the use cases.
	var (
		keyDeriver         = crypto.NewX25519()
		userReader         = userstore.NewReader()
		userWriter         = userstore.NewWriter()
		deviceReader       = devicestore.NewReader()
		deviceWriter       = devicestore.NewWriter()
		revokedTokenWriter = revoketoken.NewWriter()
	)

	registerDeviceUsecase := register.New(
		db,
		logger,
		intGenerator,
		&keyDeriver,
		passwordHasher,
		&userReader,
		&userWriter,
		&deviceReader,
		&deviceWriter,
	)
	registerDeviceRateLimiter := ratelimit.New[user.ID](routeConfig.RegisterDeviceRateLimit())
	registerDeviceHandler := route.NewRegisterDeviceHandler(
		registerDeviceUsecase,
		routeConfig.RegisterDeviceTimeout,
		logger,
		rejections,
		registerDeviceRateLimiter,
	)

	// loadHubEndpoint validates the descriptor. The use case shares its public
	// key bytes with each response, and nothing changes them after this point.
	issueTicketUsecase := issueticket.New(
		db,
		logger,
		&deviceReader,
		ticketSigner,
		*hubDescriptor,
	)
	issueTicketRateLimiter := ratelimit.New[user.ID](routeConfig.IssueDeviceTicketRateLimit())
	issueDeviceTicketHandler := route.NewIssueDeviceTicketHandler(
		issueTicketUsecase,
		routeConfig.IssueDeviceTicketTimeout,
		logger,
		rejections,
		issueTicketRateLimiter,
	)

	logoutUsecase := logout.New(
		db,
		logger,
		&revokedTokenWriter,
		routeConfig.LogoutURL,
	)
	logoutHandler := route.NewLogoutHandler(
		logoutUsecase,
		routeConfig.LogoutTimeout,
		logger,
		rejections,
	)

	return []iamhttp.Mounter{registerDeviceHandler, issueDeviceTicketHandler, logoutHandler}, closeDB, nil
}
