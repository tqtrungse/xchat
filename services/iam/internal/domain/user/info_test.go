/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 *  SPDX-License-Identifier: Apache-2.0
 */

package user

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRecordFailedAttempt(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	for _, test := range []struct {
		name               string
		failedAttempts     uint8
		wantFailedAttempts uint8
		wantRetryAfter     time.Time
	}{
		{
			name:               "first failure has no wait",
			failedAttempts:     0,
			wantFailedAttempts: 1,
		},
		{
			name:               "second failure has no wait",
			failedAttempts:     1,
			wantFailedAttempts: 2,
		},
		{
			name:               "third failure starts the short wait",
			failedAttempts:     2,
			wantFailedAttempts: 3,
			wantRetryAfter:     now.Add(15 * time.Minute),
		},
		{
			name:               "fifth failure keeps the short wait",
			failedAttempts:     4,
			wantFailedAttempts: 5,
			wantRetryAfter:     now.Add(15 * time.Minute),
		},
		{
			name:               "sixth failure starts the long wait",
			failedAttempts:     5,
			wantFailedAttempts: 6,
			wantRetryAfter:     now.Add(24 * time.Hour),
		},
		{
			name:               "seventh failure keeps the long wait",
			failedAttempts:     6,
			wantFailedAttempts: 7,
			wantRetryAfter:     now.Add(24 * time.Hour),
		},
		{
			// A wrapped counter must not remove the wait.
			name:               "counter stops at the maximum",
			failedAttempts:     math.MaxUint8,
			wantFailedAttempts: math.MaxUint8,
			wantRetryAfter:     now.Add(24 * time.Hour),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			info := Info{FailedAttempts: test.failedAttempts}
			info.RecordFailedAttempt(now)
			require.Equal(t, test.wantFailedAttempts, info.FailedAttempts)
			require.Equal(t, test.wantRetryAfter, info.RetryAfter)
		})
	}
}

func TestRetryWait(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	for _, test := range []struct {
		name       string
		retryAfter time.Time
		want       time.Duration
	}{
		{
			name: "no wait",
		},
		{
			name:       "wait remains",
			retryAfter: now.Add(time.Minute),
			want:       time.Minute,
		},
		{
			name:       "wait ends now",
			retryAfter: now,
		},
		{
			name:       "wait ended",
			retryAfter: now.Add(-time.Minute),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			info := Info{RetryAfter: test.retryAfter}
			require.Equal(t, test.want, info.RetryWait(now))
		})
	}

	var nilInfo *Info
	require.Zero(t, nilInfo.RetryWait(now))
}

func TestHasFailedAttempts(t *testing.T) {
	t.Parallel()

	require.False(t, (&Info{}).HasFailedAttempts())
	require.True(t, (&Info{FailedAttempts: 1}).HasFailedAttempts())
	require.True(t, (&Info{RetryAfter: time.Unix(1, 0)}).HasFailedAttempts())

	var nilInfo *Info
	require.False(t, nilInfo.HasFailedAttempts())
}
