/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package route

import "errors"

// The descriptions of these errors go to the client. They must be constants
// that never contain a value of the request.
var (
	errBodyInvalid  = errors.New("invalid request body")
	errBodyTooLarge = errors.New("request body is too large")
	errRateLimited  = errors.New("too many requests")
	errServerBusy   = errors.New("retry again")
)
