/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package ticket

import (
	"crypto/ed25519"
	"encoding/binary"
	"time"
)

const (
	// RequestSigningMessageSize is the size of the message that a device signs
	// to ask for a ticket: token ID (16), device ID (8), and timestamp (8).
	RequestSigningMessageSize = 16 + 8 + 8

	// RequestTimestampSkew is the maximum difference between the timestamp of a
	// ticket request and the IAM clock.
	RequestTimestampSkew = 30 * time.Second
)

// IsSignatureLenValid reports whether n is the length of an Ed25519 signature.
func IsSignatureLenValid(n int) bool {
	return n == ed25519.SignatureSize
}

// RequestSigningMessage builds the message that a device signs to ask for a
// ticket. The message is the raw 16-byte token ID, the device ID in
// little-endian order, and the timestamp in Unix seconds in little-endian
// order.
func RequestSigningMessage(tokenID [16]byte, deviceID uint64, timestamp int64) [RequestSigningMessageSize]byte {
	var message [RequestSigningMessageSize]byte
	copy(message[:16], tokenID[:])
	binary.LittleEndian.PutUint64(message[16:24], deviceID)
	binary.LittleEndian.PutUint64(message[24:32], uint64(timestamp))
	return message
}

// VerifyRequestSignature checks that signature is the Ed25519 signature of
// identityPub over the message for tokenID, deviceID, and timestamp. It returns
// ErrIdentityPubInvalid if identityPub is not a valid Ed25519 public key, and
// ErrRequestSignatureInvalid if the signature does not verify.
func VerifyRequestSignature(
	identityPub []byte,
	tokenID [16]byte,
	deviceID uint64,
	timestamp int64,
	signature []byte,
) error {
	err := ValidateIdentity(identityPub)
	if err != nil {
		return err
	}
	if len(signature) != ed25519.SignatureSize {
		return ErrRequestSignatureInvalid
	}
	message := RequestSigningMessage(tokenID, deviceID, timestamp)
	if !ed25519.Verify(identityPub, message[:], signature) {
		return ErrRequestSignatureInvalid
	}
	return nil
}
