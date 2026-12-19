/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 *  SPDX-License-Identifier: Apache-2.0
 */

package ticket

import "errors"

var (
	ErrIdentityPubInvalid      = errors.New("invalid identity public key")
	ErrRequestSignatureInvalid = errors.New("invalid ticket request signature")
	ErrTicketInvalid           = errors.New("invalid ticket")
)
