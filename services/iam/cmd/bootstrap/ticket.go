/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"xchat/services/iam/internal/infrastructure/crypto"

	"xchat/pkg/config"
	"xchat/pkg/secret"
)

const (
	ticketSigningSecretIDKey = "TICKET_SIGNING_SECRET_ID"

	// secretReadTimeout limits the read of the ticket signing secret at start.
	secretReadTimeout = 10 * time.Second
)

// loadTicketSigner makes the signer with the seed that TICKET_SIGNING_KEY_ID
// names. reader reads the key ring from the secret that TICKET_SIGNING_SECRET_ID
// names.
func loadTicketSigner(
	ctx context.Context,
	loader config.Loader,
	reader secret.Reader,
) (*crypto.TicketSigner, error) {
	id := loader.GetUint8("TICKET_SIGNING_KEY_ID")
	if id == 0 {
		return nil, errors.New("invalid TICKET_SIGNING_KEY_ID")
	}

	secretID := strings.TrimSpace(loader.GetString(ticketSigningSecretIDKey))
	if len(secretID) == 0 {
		return nil, fmt.Errorf("%s is required", ticketSigningSecretIDKey)
	}

	keysValue, err := secret.Read(ctx, reader, secretID, secretReadTimeout)
	if err != nil {
		return nil, fmt.Errorf("failed to read the secret in %s: %w", ticketSigningSecretIDKey, err)
	}

	seedsByVersion, err := parseTicketSigningKeys(keysValue)
	if err != nil {
		return nil, err
	}

	seed, exists := seedsByVersion[id]
	if !exists {
		clearTicketSigningKeys(seedsByVersion)
		return nil, fmt.Errorf("TICKET_SIGNING_KEY_ID %d is not in the ticket signing key ring", id)
	}

	signer, err := crypto.NewTicketSigner(id, seed)
	clearTicketSigningKeys(seedsByVersion)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize ticket signer: %w", err)
	}

	return signer, nil
}

// parseTicketSigningKeys decodes the key ring. The key ring holds the pairs
// version:base64 in a comma-separated list. Each value is a 32-byte
// Ed25519 seed. The function rejects an empty list, an invalid version, a value
// that is not base64, a seed of another length, and a duplicate version. An
// error contains a version only, and not a seed value. The caller must clear the
// result.
func parseTicketSigningKeys(value string) (map[uint8][]byte, error) {
	value = strings.TrimSpace(value)
	if len(value) == 0 {
		return nil, errors.New("ticket signing key ring is empty")
	}

	seedsByVersion := make(map[uint8][]byte)
	fail := func(err error) (map[uint8][]byte, error) {
		clearTicketSigningKeys(seedsByVersion)
		return nil, err
	}
	for entry := range strings.SplitSeq(value, ",") {
		entry = strings.TrimSpace(entry)
		if len(entry) == 0 {
			continue
		}

		versionValue, seedValue, found := strings.Cut(entry, ":")
		if !found {
			return fail(errors.New("ticket signing key ring entry must have the form version:base64"))
		}

		version, err := strconv.ParseUint(strings.TrimSpace(versionValue), 10, 8)
		if err != nil || version == 0 {
			return fail(errors.New("ticket signing key ring has an invalid version"))
		}

		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seedValue))
		if err != nil {
			clear(seed[:cap(seed)])
			return fail(fmt.Errorf(
				"decode ticket signing seed of version %d: %w",
				version,
				err,
			))
		}
		if len(seed) != ed25519.SeedSize {
			clear(seed[:cap(seed)])
			return fail(fmt.Errorf(
				"ticket signing seed of version %d: want %d bytes, got %d",
				version,
				ed25519.SeedSize,
				len(seed),
			))
		}
		if _, exists := seedsByVersion[uint8(version)]; exists {
			clear(seed[:cap(seed)])
			return fail(fmt.Errorf(
				"ticket signing key ring has a duplicate version %d",
				version,
			))
		}
		seedsByVersion[uint8(version)] = seed
	}
	return seedsByVersion, nil
}

// clearTicketSigningKeys clears each seed of the key ring.
func clearTicketSigningKeys(seedsByVersion map[uint8][]byte) {
	for _, seed := range seedsByVersion {
		clear(seed[:cap(seed)])
	}
}
