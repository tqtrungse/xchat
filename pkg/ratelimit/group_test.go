/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package ratelimit

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// subjectDevice is the key of a Limiter for subject-device pairs, as IAM uses
// it.
type subjectDevice struct {
	subject string
	device  uint64
}

func subjectOf(k subjectDevice) string {
	return k.subject
}

// newGroupLimiter makes a limiter for subject-device pairs, with at most
// maxPerSubject devices for each subject. testConfig gives room for 4 keys.
func newGroupLimiter(maxPerSubject int) (*Limiter[subjectDevice], *fakeClock) {
	clock := newFakeClock()
	l := newWithClock(testConfig(), clock.Now, GroupLimit(subjectOf, maxPerSubject))
	return l, clock
}

func requireGroupDenied(t *testing.T, d Decision) {
	t.Helper()
	require.Equal(t, GroupCapacity, d.Reason)
	require.False(t, d.Overloaded(), "a full group is a quota of the caller")
	require.GreaterOrEqual(t, d.RetryAfter, 5)
	require.LessOrEqual(t, d.RetryAfter, 10)
}

// checkGroupCounts checks that the count of each group is the number of its
// buckets in the table, and that a group with no bucket has no entry.
func checkGroupCounts[T, G comparable](t *testing.T, l *Limiter[T]) {
	t.Helper()
	checkInvariants(t, l)

	l.mu.Lock()
	defer l.mu.Unlock()

	counter, ok := l.groups.(*groupCount[T, G])
	require.True(t, ok, "the limiter has no group count of this type")

	want := make(map[G]int)
	for key := range l.table.entries {
		want[counter.group(key)]++
	}
	require.Equal(t, want, counter.counts)
}

func TestGroupLimitRejectsNewKeyOfFullGroup(t *testing.T) {
	l, _ := newGroupLimiter(2)

	requireAllowed(t, l.Allow(subjectDevice{"a", 1}))
	requireAllowed(t, l.Allow(subjectDevice{"a", 2}))
	for range 50 {
		requireGroupDenied(t, l.Allow(subjectDevice{"a", 3}))
	}

	// The rejection does not make a bucket, and does not touch the buckets
	// that exist.
	require.Len(t, l.table.entries, 2)
	requireAllowed(t, l.Allow(subjectDevice{"a", 1}))
	requireAllowed(t, l.Allow(subjectDevice{"a", 2}))

	// Another subject has its own slots.
	requireAllowed(t, l.Allow(subjectDevice{"b", 3}))
	checkGroupCounts[subjectDevice, string](t, l)
}

// TestGroupLimitCannotFillTable checks this attack: one subject sends a new
// device ID with each request. It must not take the slots of the other
// subjects.
func TestGroupLimitCannotFillTable(t *testing.T) {
	l, _ := newGroupLimiter(1)

	requireAllowed(t, l.Allow(subjectDevice{"attacker", 0}))
	for device := uint64(1); device <= 100; device++ {
		requireGroupDenied(t, l.Allow(subjectDevice{"attacker", device}))
	}
	for _, subject := range []string{"b", "c", "d"} {
		requireAllowed(t, l.Allow(subjectDevice{subject, 0}))
	}
	checkGroupCounts[subjectDevice, string](t, l)
}

func TestGroupSlotIsReclaimedWhenBucketRefills(t *testing.T) {
	l, clock := newGroupLimiter(2)

	requireAllowed(t, l.Allow(subjectDevice{"a", 1})) // tat = 1s
	for range 3 {
		requireAllowed(t, l.Allow(subjectDevice{"a", 2})) // tat = 3s
	}
	requireGroupDenied(t, l.Allow(subjectDevice{"a", 3}))

	clock.Advance(time.Second) // Device 1 is full again, device 2 is not.
	requireAllowed(t, l.Allow(subjectDevice{"a", 3}))
	require.NotContains(t, l.table.entries, subjectDevice{"a", 1})
	checkGroupCounts[subjectDevice, string](t, l)

	// After the window, all buckets are full again, and the group has no
	// entry.
	clock.Advance(3 * time.Second)
	requireAllowed(t, l.Allow(subjectDevice{"b", 1}))
	checkGroupCounts[subjectDevice, string](t, l)
	l.mu.Lock()
	require.NotContains(t, l.groups.(*groupCount[subjectDevice, string]).counts, "a")
	l.mu.Unlock()
}

// TestGroupLimitBeforeTableCapacity checks that a full group gives
// GroupCapacity also when the table is full. The rejection is then a quota of
// the caller, not an overload of the server.
func TestGroupLimitBeforeTableCapacity(t *testing.T) {
	l, _ := newGroupLimiter(2)

	requireAllowed(t, l.Allow(subjectDevice{"a", 1}))
	requireAllowed(t, l.Allow(subjectDevice{"a", 2}))
	requireAllowed(t, l.Allow(subjectDevice{"b", 1}))
	requireAllowed(t, l.Allow(subjectDevice{"c", 1})) // The table is full.

	requireGroupDenied(t, l.Allow(subjectDevice{"a", 3}))
	requireCapacityDenied(t, l.Allow(subjectDevice{"d", 1}))
	checkGroupCounts[subjectDevice, string](t, l)
}

func TestGroupLimitPanicsOnBadArguments(t *testing.T) {
	require.Panics(t, func() { GroupLimit[subjectDevice, string](nil, 1) })
	require.Panics(t, func() { GroupLimit(subjectOf, 0) })
	require.Panics(t, func() { GroupLimit(subjectOf, -1) })
}

func TestGroupLimitPanicsOnNaNGroup(t *testing.T) {
	l := newWithClock(testConfig(), newFakeClock().Now,
		GroupLimit(func(string) float64 { return math.NaN() }, 1))

	require.Panics(t, func() { l.Allow("a") })
	// The panic comes before a change, so the table stays empty and the
	// limiter stays usable.
	require.Empty(t, l.table.entries)
	checkGroupCounts[string, float64](t, l)
}
