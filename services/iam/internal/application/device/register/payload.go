/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package register

// Request is the body of POST /api/device/register.
type Request struct {
	// Username is the name that the user types.
	Username string `json:"username"`

	// Password is the credential of the user. The client applies Unicode NFC to
	// the password, then Argon2id with t=3, m=64 MiB, p=1, and a 16-byte salt
	// that it derives from the username. It sends the 32-byte result as standard
	// base64 in this field. The password-credential spec has the formula. IAM
	// hashes the value again and stores only that hash.
	Password []byte `json:"password"`

	// DeviceName is the model and the OS name that the client reads from the
	// device.
	DeviceName string `json:"device_name"`

	// DevicePeerPub is the X25519 public key of the device.
	DevicePeerPub []byte `json:"device_peer_pub"`

	// DeviceIdentityPub is the Ed25519 public key of the device.
	DeviceIdentityPub []byte `json:"device_identity_pub"`
}

// Response is the body of the response after the use case registers the
// device.
type Response struct {
	// DeviceID is the ID of the new device as a decimal string.
	DeviceID string `json:"device_id"`
}
