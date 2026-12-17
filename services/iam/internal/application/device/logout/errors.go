/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package logout

import "errors"

// The use case returns these errors to the HTTP adapter.
var (
	ErrInternal = errors.New("internal error")
	ErrBusy     = errors.New("retry again")
)
