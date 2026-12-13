/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package http

import (
	"context"
	"errors"
	"net/http"
	"time"

	"xchat/services/iam/internal/adapter/http/rejection"

	"xchat/pkg/httpx"

	"github.com/gin-gonic/gin"
)

// inFlightLimit limits the number of requests that run at the same time. A
// request takes a slot before it runs and gives the slot back after it ends.
type inFlightLimit struct {
	// slots holds one value for each request that runs. A send takes a slot,
	// and a receive gives it back. The values have no size, so the buffer
	// uses no memory for a large limit.
	slots chan struct{}

	// wait is the maximum time to wait for a free slot. Zero or a negative
	// value disables the wait.
	wait time.Duration
}

// newInFlightLimit makes a limit of maxRequests slots. maxRequests must be
// positive.
func newInFlightLimit(maxRequests int, wait time.Duration) *inFlightLimit {
	return &inFlightLimit{
		slots: make(chan struct{}, maxRequests),
		wait:  wait,
	}
}

// acquire takes a slot. If no slot is free, acquire waits up to l.wait for
// one. acquire returns errServerBusy if no slot comes free in time, and the
// error of ctx if ctx ends first. After a nil error, the caller must call
// release one time.
func (l *inFlightLimit) acquire(ctx context.Context) error {
	// Most requests find a free slot. This path makes no timer.
	select {
	case l.slots <- struct{}{}:
		return nil
	default:
	}
	if l.wait <= 0 {
		return errServerBusy
	}

	timer := time.NewTimer(l.wait)
	defer timer.Stop()
	select {
	case l.slots <- struct{}{}:
		return nil
	case <-timer.C:
		return errServerBusy
	case <-ctx.Done():
		return ctx.Err()
	}
}

// release gives back a slot that acquire took.
func (l *inFlightLimit) release() {
	<-l.slots
}

// limitInFlight runs the next handlers only when the request gets a slot of
// s.inFlight. The server puts it before authenticate, so that a request
// without a slot costs no token check.
func (s *Server) limitInFlight(c *gin.Context) {
	err := s.inFlight.acquire(c.Request.Context())
	if err != nil {
		if errors.Is(err, errServerBusy) {
			s.rejections.Record(rejection.InFlightLimit, err)
		} else {
			// The client left during the wait, so no one reads the response.
			// Do not count a rejection, because the server did not refuse the
			// request. The busy status still goes to the access log.
			_ = c.Error(err)
		}
		c.Header("Retry-After", "1")
		httpx.RespondError(c, http.StatusServiceUnavailable, "busy", errServerBusy.Error())
		return
	}
	// The release must run also when a handler panics. recoverPanic is an
	// earlier handler, so the panic passes through this function first.
	defer s.inFlight.release()
	c.Next()
}
