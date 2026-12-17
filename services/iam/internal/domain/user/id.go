/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package user

import (
	"database/sql/driver"
	"errors"
	"fmt"

	"xchat/pkg/uuidx"

	"github.com/google/uuid"
)

// ErrInvalidID means that a text is not the canonical form of a UUIDv7.
var ErrInvalidID = errors.New("user ID is not a canonical UUIDv7")

// ID is the ID of a user. It is a UUIDv7 (RFC 9562). The identity provider
// makes it. The database keeps the 16 bytes in a binary(16) column.
type ID uuid.UUID

// ParseID parses the canonical text form of a UUIDv7. Upper case and lower
// case hex digits give the same ID.
//
// ParseID accepts only the canonical form. Other forms, such as a URN or a
// text without hyphens, give ErrInvalidID. Thus, each user has one text form.
// ParseID also rejects the nil UUID, another version, and another variant.
func ParseID(text string) (ID, error) {
	parsed, err := uuidx.ParseCanonical(text, 7)
	if err != nil {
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

// Value gives the 16 bytes for a binary(16) column.
func (id ID) Value() (driver.Value, error) {
	return uuidx.Value(uuid.UUID(id)), nil
}

// Scan reads the 16 bytes of a binary(16) column.
func (id *ID) Scan(src any) error {
	err := uuidx.Scan((*uuid.UUID)(id), src)
	if err != nil {
		return fmt.Errorf("scan user ID: %w", err)
	}
	return nil
}
