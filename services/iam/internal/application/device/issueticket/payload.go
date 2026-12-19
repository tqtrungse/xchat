/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package issueticket

import "xchat/services/internal/shared/hub"

type Request struct {
	DeviceID string `json:"device_id"`

	// Timestamp is the Unix time in seconds when the client starts to create the
	// signed request, before it signs. The signed message and the JSON body must
	// have the same value.
	Timestamp int64 `json:"timestamp"`

	// Signature is the 64-byte Ed25519 signature of the request by the identity
	// private key of the device.
	Signature []byte `json:"signature"`
}

type Response struct {
	// The handler must call `slicepool.PutZeroed` after writing the response.
	Ticket []byte `json:"ticket"`
	// Hub.PublicKey shares its bytes with the use case and with each other
	// response. Do not change these bytes. To change them, change a copy that
	// bytes.Clone makes.
	Hub hub.Descriptor `json:"hub"`
}
