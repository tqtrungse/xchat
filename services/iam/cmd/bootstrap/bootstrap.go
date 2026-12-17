/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	iamhttp "xchat/services/iam/internal/adapter/http"
	"xchat/services/iam/internal/adapter/http/rejection"

	"xchat/pkg/config"
	"xchat/pkg/log"
	"xchat/pkg/reject"
	awssecret "xchat/pkg/secret/aws"

	"go.uber.org/zap"
)

const shutdownTimeout = 30 * time.Second

// Run constructs IAM's dependencies, starts its HTTP API, and shuts it down
// gracefully when ctx is canceled. The graceful shutdown waits no more than
// shutdownTimeout for active requests. A canceled abort ends that wait early:
// the server closes each connection at once. Run flushes the logger after a
// normal shutdown and after an aborted shutdown. env selects the config file
// that Run reads.
func Run(ctx, abort context.Context, env config.Env) (retErr error) {
	loader, err := config.Load("iam", env)
	if err != nil {
		return fmt.Errorf("failed to load IAM config: %w", err)
	}

	logConfig, err := log.LoadConfig(loader)
	if err != nil {
		return fmt.Errorf("failed to load logger config: %w", err)
	}

	logger, closeLogger, err := log.NewLogger(logConfig)
	if err != nil {
		return fmt.Errorf("failed to create logger: %w", err)
	}

	defer func() {
		closeErr := closeLogger()
		if closeErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("failed to close logger: %w", closeErr))
		}
	}()

	httpConfig, err := iamhttp.LoadConfig(loader)
	if err != nil {
		return fmt.Errorf("failed to load HTTP config: %w", err)
	}

	rejections := reject.New[rejection.Reason](
		logger,
		5*time.Second,
		rejection.Names(),
	)

	// IAM reads each secret from AWS Secrets Manager. New only reads the AWS
	// Config, and sends no request.
	secretReader, err := awssecret.New(ctx)
	if err != nil {
		return err
	}

	routes, closeDB, err := buildRoutes(
		ctx,
		loader,
		httpConfig.WriteTimeout,
		secretReader,
		logger,
		rejections,
	)
	if err != nil {
		return err
	}
	// The deferred calls run in the reverse order. The database closes after the
	// server stops, and the logger closes last, so that the close of the database
	// can still write to it.
	defer func() {
		closeErr := closeDB()
		if closeErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("failed to close database: %w", closeErr))
		}
	}()

	server, err := iamhttp.NewServer(
		ctx,
		httpConfig,
		logger,
		rejections,
		routes...,
	)
	if err != nil {
		return fmt.Errorf("failed to initialize IAM HTTP server: %w", err)
	}

	serverResult := make(chan error, 1)
	go func() { serverResult <- server.Run() }()

	// The log shows the transport, so that an operator can see an IAM that
	// serves HTTP without a load balancer in front of it.
	logger.Info(
		"starting IAM HTTP server",
		zap.String("address", httpConfig.Addr),
		zap.Bool("tls", httpConfig.TLSEnabled()),
		zap.Int("trusted_proxies", len(httpConfig.TrustedProxies)),
		zap.Int("max_in_flight_requests", httpConfig.MaxInFlightRequests),
		zap.Duration("in_flight_wait", httpConfig.InFlightWait),
	)
	syncLogger(logger)

	select {
	// Run gives nil after Shutdown and wraps each other error. Run never gives
	// http.ErrServerClosed.
	case err = <-serverResult:
		if err != nil {
			return fmt.Errorf("failed to run IAM HTTP server: %w", err)
		}
		return nil

	case <-ctx.Done():
		logger.Info("shutting down IAM HTTP server")
		syncLogger(logger)

		// ctx is already canceled here. The shutdown context uses abort.
		// Therefore, only a second signal or the timeout ends the wait.
		timeoutCtx, cancel := context.WithTimeout(abort, shutdownTimeout)
		defer cancel()

		shutdownErr := server.Shutdown(timeoutCtx)
		if shutdownErr != nil && abort.Err() != nil {
			logger.Warn("graceful shutdown aborted, closed each connection")
		}
		serverErr := <-serverResult
		if serverErr != nil {
			serverErr = fmt.Errorf("failed to run IAM HTTP server: %w", serverErr)
		}

		return errors.Join(shutdownErr, serverErr)
	}
}

// syncLogger writes each queued log entry to the sink. A failed sync writes
// the error to stderr, not to the logger. The sink is stuck or broken in this
// case, so the sink would also lose an entry about the failure. The logger
// writes its own diagnostics to stderr too.
func syncLogger(logger *log.Logger) {
	err := logger.Sync()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "failed to sync logger:", err)
	}
}
