/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package config

import "time"

// Loader reads the settings of a service.
//
// A getter gives the zero value of its type and no error if the key is absent.
// It gives an error if the key is present but the value has the wrong type.
// A getter of a type other than string gives an error for a present empty value.
// IsSet tells an absent key from a key with an explicit zero value.
type Loader interface {
	// IsSet distinguishes an absent key from an explicitly configured zero value.
	IsSet(key string) bool

	GetString(key string) (string, error)

	// GetStringTrimmed returns the value of key without the surrounding space.
	GetStringTrimmed(key string) (string, error)

	GetInt(key string) (int, error)
	GetUint8(key string) (uint8, error)
	GetUint16(key string) (uint16, error)
	GetUint32(key string) (uint32, error)
	GetUint64(key string) (uint64, error)

	GetFloat64(key string) (float64, error)

	GetBool(key string) (bool, error)

	GetTime(key string) (time.Time, error)

	// GetDuration returns the value of key as a duration. The value must have
	// a unit, such as 5s or 1m30s. The value 0 is also valid.
	GetDuration(key string) (time.Duration, error)

	// ListStrings returns the items of the value of name. It splits the value
	// by sep, removes the space around each item, and drops each empty item.
	// It returns an error if sep is empty.
	ListStrings(name string, sep string) ([]string, error)
}
