/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

// Package uuidx parses the canonical text form of a UUID with a given version,
// and stores the 16 bytes of a UUID in a binary(16) column.
//
// A domain package declares its own ID type with uuid.UUID as the underlying
// type. Then the compiler rejects an ID of one kind in place of another kind.
// The methods of that type call the functions of this package.
package uuidx

import (
	"database/sql/driver"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// canonicalLength is the length of the canonical text form of a UUID, such as
// "0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d".
const canonicalLength = 36

var (
	// ErrNotCanonical means that a text is not the canonical text form of a
	// UUID.
	ErrNotCanonical = errors.New("uuid is not in the canonical text form")

	// ErrWrongVersion means that a UUID does not have the expected version, or
	// does not have the RFC 9562 variant.
	ErrWrongVersion = errors.New("uuid has a wrong version or variant")
)

// ParseCanonical parses the canonical text form of a UUID. The UUID must have
// the given version and the RFC 9562 variant. Upper case and lower case hex
// digits give the same UUID.
//
// ParseCanonical accepts only the canonical form. Other forms, such as a URN,
// a text in braces, or a text without hyphens, give ErrNotCanonical. Thus each
// UUID has one text form. The nil UUID has version 0, so it gives
// ErrWrongVersion.
func ParseCanonical(text string, version uuid.Version) (uuid.UUID, error) {
	if len(text) != canonicalLength {
		return uuid.UUID{}, ErrNotCanonical
	}
	parsed, err := uuid.Parse(text)
	if err != nil {
		return uuid.UUID{}, ErrNotCanonical
	}
	if parsed.Version() != version || parsed.Variant() != uuid.RFC4122 {
		return uuid.UUID{}, ErrWrongVersion
	}
	return parsed, nil
}

// Value gives the 16 bytes of id for a binary(16) column. The Value method of
// uuid.UUID gives the text form, which does not fit the column. Thus an ID
// type must not use the Value method of uuid.UUID.
func Value(id uuid.UUID) driver.Value {
	return id[:]
}

// Scan reads the 16 bytes of a binary(16) column into dst. Scan copies the
// bytes, because the driver can use its buffer again after Scan returns.
func Scan(dst *uuid.UUID, src any) error {
	if dst == nil {
		return errors.New("scan uuid: nil destination")
	}
	raw, isBytes := src.([]byte)
	if !isBytes {
		return fmt.Errorf("scan uuid: unsupported type %T", src)
	}
	if len(raw) != len(dst) {
		return fmt.Errorf("scan uuid: %d bytes, want %d", len(raw), len(dst))
	}
	copy(dst[:], raw)
	return nil
}
