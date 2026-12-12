/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package log

import (
	"testing"
	"time"

	"xchat/pkg/config"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestConfigLoadDefaults(t *testing.T) {
	defaultConfig := Config{}
	defaultConfig.applyDefault()

	for _, tc := range []struct {
		name   string
		loader config.Loader
	}{
		{
			name:   "nil loader",
			loader: nil,
		},
		{
			name:   "unset keys",
			loader: config.NewViperLoader(viper.New()),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := LoadConfig(tc.loader)
			require.NoError(t, err)
			require.Equal(t, defaultConfig, got)
		})
	}
}

func TestConfigLoadPreservesExplicitValues(t *testing.T) {
	l := viper.New()
	l.Set("LOGGER_QUEUE_SIZE", 32)
	l.Set("LOGGER_FLUSH_INTERVAL", "1s")
	l.Set("LOGGER_DISABLE_SAMPLING", true)

	got, err := LoadConfig(config.NewViperLoader(l))
	require.NoError(t, err)
	require.Equal(t, 32, got.QueueSize)
	require.Equal(t, time.Second, got.FlushInterval)
	require.True(t, got.DisableSampling)
	require.Equal(t, defaultBufferSize, got.BufferSize)
}

func TestConfigLoadRejectsEmptyValue(t *testing.T) {
	l := viper.New()
	l.Set("LOGGER_QUEUE_SIZE", "")

	_, err := LoadConfig(config.NewViperLoader(l))
	require.ErrorContains(t, err, "LOGGER_QUEUE_SIZE: value must not be empty")
}

func TestConfigLoadRejectsWrongType(t *testing.T) {
	l := viper.New()
	l.Set("LOGGER_QUEUE_SIZE", "not-a-number")

	_, err := LoadConfig(config.NewViperLoader(l))
	require.ErrorContains(t, err, "LOGGER_QUEUE_SIZE:")
}
