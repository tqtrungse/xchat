/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package user

import (
	"database/sql/driver"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// canonicalIDLength is the length of the canonical text form of a UUID, such
// as "0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d".
const canonicalIDLength = 36

// ErrInvalidID means that a text is not the canonical form of a UUIDv7.
var ErrInvalidID = errors.New("user ID is not a canonical UUIDv7")

// ID is the ID of a user. It is a UUIDv7 (RFC 9562). The identity provider
// makes it. The database keeps the 16 bytes in a binary(16) column.
type ID uuid.UUID

// ParseID parses the canonical text form of a UUIDv7. Upper case and lower
// case hex digits give the same ID.
//
// ParseID accepts only the canonical form. Other forms, such as a URN or a
// text without hyphens, give ErrInvalidID. Thus each user has one text form.
// ParseID also rejects the nil UUID, another version, and another variant.
func ParseID(text string) (ID, error) {
	if len(text) != canonicalIDLength {
		return ID{}, ErrInvalidID
	}
	parsed, err := uuid.Parse(text)
	if err != nil {
		return ID{}, ErrInvalidID
	}
	if parsed.Version() != 7 || parsed.Variant() != uuid.RFC4122 {
		return ID{}, ErrInvalidID
	}
	return ID(parsed), nil
}

// IsZero reports whether id is the nil UUID. A valid user ID is never zero.
func (id ID) IsZero() bool {
	return id == ID{}
}

// String gives the canonical text form in lower case.
func (id ID) String() string {
	return uuid.UUID(id).String()
}

// Value gives the 16 bytes for a binary(16) column. uuid.UUID gives the text
// form, which does not fit the column. Thus ID must not use the Value of
// uuid.UUID.
func (id ID) Value() (driver.Value, error) {
	return id[:], nil
}

// Scan reads the 16 bytes of a binary(16) column.
func (id *ID) Scan(src any) error {
	if id == nil {
		return errors.New("scan user ID: nil destination")
	}
	raw, isBytes := src.([]byte)
	if !isBytes {
		return fmt.Errorf("scan user ID: unsupported type %T", src)
	}
	if len(raw) != len(id) {
		return fmt.Errorf("scan user ID: %d bytes, want %d", len(raw), len(id))
	}
	copy(id[:], raw)
	return nil
}
