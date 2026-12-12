/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package config

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cast"
	"github.com/spf13/viper"
)

// viperLoader is a Loader that reads a viper.Viper.
type viperLoader struct {
	v *viper.Viper
}

// NewViperLoader gives a Loader that reads v. A nil v gives an empty source.
func NewViperLoader(v *viper.Viper) Loader {
	if v == nil {
		v = viper.New()
	}
	return viperLoader{v: v}
}

// IsSet distinguishes an absent key from an explicitly configured zero value.
func (l viperLoader) IsSet(key string) bool {
	return l.v.IsSet(key)
}

func (l viperLoader) GetString(key string) (string, error) {
	value := l.v.Get(key)
	if value == nil {
		return "", nil
	}

	result, err := cast.ToStringE(value)
	if err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	return result, nil
}

// GetStringTrimmed returns the value of key without the surrounding space.
func (l viperLoader) GetStringTrimmed(key string) (string, error) {
	value, err := l.GetString(key)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(value), nil
}

func (l viperLoader) GetInt(key string) (int, error) {
	return getValue(l.v, key, cast.ToIntE)
}

func (l viperLoader) GetUint8(key string) (uint8, error) {
	return getValue(l.v, key, toUint8)
}

func (l viperLoader) GetUint16(key string) (uint16, error) {
	return getValue(l.v, key, func(value any) (uint16, error) {
		return toUint[uint16](value, math.MaxUint16)
	})
}

func (l viperLoader) GetUint32(key string) (uint32, error) {
	return getValue(l.v, key, func(value any) (uint32, error) {
		return toUint[uint32](value, math.MaxUint32)
	})
}

func (l viperLoader) GetUint64(key string) (uint64, error) {
	return getValue(l.v, key, cast.ToUint64E)
}

func (l viperLoader) GetFloat64(key string) (float64, error) {
	return getValue(l.v, key, cast.ToFloat64E)
}

func (l viperLoader) GetBool(key string) (bool, error) {
	return getValue(l.v, key, cast.ToBoolE)
}

func (l viperLoader) GetTime(key string) (time.Time, error) {
	return getValue(l.v, key, cast.ToTimeE)
}

// GetDuration returns the value of key as a duration. The value must have a
// unit, such as 5s or 1m30s. A bare number is an error, because Viper reads it
// as nanoseconds. The value 0 is also valid.
func (l viperLoader) GetDuration(key string) (time.Duration, error) {
	return getValue(l.v, key, toDuration)
}

// ListStrings returns the items of the value of name. It splits the value by
// sep, removes the space around each item, and drops each empty item. It
// returns an error if sep is empty.
func (l viperLoader) ListStrings(name string, sep string) ([]string, error) {
	if len(sep) == 0 {
		return nil, fmt.Errorf("%s: separator must not be empty", name)
	}

	value, err := l.GetString(name)
	if err != nil {
		return nil, err
	}

	var items []string
	for item := range strings.SplitSeq(value, sep) {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items, nil
}

// toUint8 converts value to uint8. It accepts only a decimal integer in 0..255.
// It rejects a sign, a prefix, an underscore, and a value above 255. The cast
// of spf13/cast accepts some of these forms and truncates a value that does not
// fit.
func toUint8(value any) (uint8, error) {
	text, err := cast.ToStringE(value)
	if err != nil {
		return 0, err
	}

	number, err := strconv.ParseUint(strings.TrimSpace(text), 10, 8)
	if err != nil {
		return 0, errors.New("must be a decimal integer in 0..255")
	}
	return uint8(number), nil
}

// toDuration parses a duration that has a unit. time.ParseDuration accepts 0
// without a unit, and rejects each other number that has no unit.
func toDuration(value any) (time.Duration, error) {
	text, err := cast.ToStringE(value)
	if err != nil {
		return 0, err
	}

	duration, err := time.ParseDuration(strings.TrimSpace(text))
	if err != nil {
		return 0, errors.New("must be a duration with a unit, such as 5s or 1m30s")
	}
	return duration, nil
}

// toUint converts value to T and rejects a value above limit. The cast of
// spf13/cast truncates such a value without an error.
func toUint[T ~uint16 | ~uint32](value any, limit uint64) (T, error) {
	number, err := cast.ToUint64E(value)
	if err != nil {
		return 0, err
	}
	if number > limit {
		return 0, fmt.Errorf("value %v is out of range", value)
	}
	return T(number), nil
}

// getValue converts the value of key to T. An absent key gives the zero value
// and no error, because IsSet tells absence. A present empty string is an
// error, because a setting of a type other than string cannot be empty. An
// error names the key.
func getValue[T any](v *viper.Viper, key string, convert func(any) (T, error)) (T, error) {
	var zero T

	value := v.Get(key)
	if value == nil {
		return zero, nil
	}
	if text, ok := value.(string); ok && strings.TrimSpace(text) == "" {
		return zero, fmt.Errorf("%s: value must not be empty", key)
	}

	result, err := convert(value)
	if err != nil {
		return zero, fmt.Errorf("%s: %w", key, err)
	}
	return result, nil
}
