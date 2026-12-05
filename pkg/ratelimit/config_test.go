/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package ratelimit

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConfigApplyDefault(t *testing.T) {
	t.Parallel()

	defaults := Config{
		Interval:   defaultInterval,
		Burst:      defaultBurst,
		MaxEntries: defaultMaxEntries,
	}

	for _, test := range []struct {
		name string
		cfg  Config
		want Config
	}{
		{
			name: "zero values get the defaults",
			cfg:  Config{},
			want: defaults,
		},
		{
			name: "negative values get the defaults",
			cfg: Config{
				Interval:   -time.Second,
				Burst:      -1,
				MaxEntries: -1,
			},
			want: defaults,
		},
		{
			name: "positive values stay",
			cfg: Config{
				Interval:   2 * time.Second,
				Burst:      7,
				MaxEntries: 100,
			},
			want: Config{
				Interval:   2 * time.Second,
				Burst:      7,
				MaxEntries: 100,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := test.cfg
			cfg.applyDefault()
			require.Equal(t, test.want, cfg)
		})
	}
}
