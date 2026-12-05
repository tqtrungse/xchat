/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

// Package ratelimit limits requests with the generic cell rate algorithm
// (GCRA). The state is in memory, so each process has its own limits.
//
// A Limiter has one quota for all of its keys. For several quotas, such as one
// for each subject and one for each subject-device pair, make one Limiter for
// each and call them in sequence. When a later Limiter rejects a request, the
// earlier Limiters do not give back their tokens.
//
// Separate Limiters do not limit the number of keys in a group, such as the
// devices of one subject. Use GroupLimit for this. Without it, one subject can
// fill the table with new device IDs.
package ratelimit

import (
	"math"
	"math/rand/v2"
	"sync"
	"time"
)

// Limiter limits requests with one bucket for each key.
//
// Properties:
//   - It does not remove an active bucket (tat > now), so new keys cannot
//     reset the quota of other keys. A full table rejects a new key.
//   - It removes a bucket with all of its tokens back (tat <= now) at the next
//     access to the table.
//   - With GroupLimit, each group has a maximum number of buckets.
//   - A rejected request does not use a token.
//
// A key must be equal to itself. Allow panics for a key that is NaN or holds
// NaN, because the map cannot find such a key and its bucket stays forever. If
// T is an interface type, the dynamic type of each key must be comparable, or
// Allow panics as a map does. Use IDs as keys, not floats or interfaces.
//
// Limiter is safe for concurrent use. Make it with New. The zero value has no
// clock and no table, so Allow panics.
type Limiter[T comparable] struct {
	mu    sync.Mutex
	now   func() time.Time
	base  time.Time // origin of the int64 timeline
	last  int64     // largest time on the timeline that the limiter saw
	table rateTable[T]

	// groups counts the buckets of each group. It is nil without GroupLimit.
	groups groupCounter[T]
}

// New makes a Limiter with an empty table. It replaces a zero or negative
// field of cfg with its default.
func New[T comparable](cfg Config, opts ...Option[T]) *Limiter[T] {
	return newWithClock(cfg, time.Now, opts...)
}

// newWithClock makes a Limiter that reads the time from now. Tests use it
// with a manual clock.
func newWithClock[T comparable](cfg Config, now func() time.Time, opts ...Option[T]) *Limiter[T] {
	cfg.applyDefault()

	l := &Limiter[T]{
		now:   now,
		base:  now(),
		table: newRateTable[T](cfg.Interval, cfg.Burst, cfg.MaxEntries),
	}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// Allow checks the bucket of key. If it allows the request, it uses one token.
//
// Call Allow before work that can fail. An allowed request uses its token also
// when the work fails, so failed requests do not give a client more requests.
func (l *Limiter[T]) Allow(key T) Decision {
	// A NaN key never matches its map entry, so prune cannot delete it.
	if key != key {
		panic("ratelimit: key is not equal to itself (NaN)")
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	// Read the clock under the lock, so decisions see the time in order.
	now := l.tick()
	l.prune(now)

	bucket, exists := l.table.entries[key]
	if !exists {
		// Check the group first. A full group is a caller quota, also when the
		// table is full.
		if l.groups != nil && l.groups.full(key) {
			return Decision{Reason: GroupCapacity, RetryAfter: capacityRetryAfter()}
		}
		if len(l.table.entries) >= l.table.maxEntries {
			return Decision{Reason: Capacity, RetryAfter: capacityRetryAfter()}
		}
	}

	var tat int64
	if exists {
		tat = bucket.tat
	}

	newTAT, wait := l.table.take(tat, now)
	if wait > 0 {
		return Decision{Reason: Limited, RetryAfter: ceilSeconds(wait)}
	}

	if exists {
		l.table.commit(bucket, newTAT)
		return Decision{}
	}

	// The burst is 1 or more, so a new bucket always allows its first request.
	bucket = &rateBucket[T]{key: key, tat: newTAT}
	l.table.entries[key] = bucket
	l.table.push(bucket)
	if l.groups != nil {
		l.groups.add(key)
	}
	return Decision{}
}

// tick gives the current time on the int64 timeline. The time never goes back.
// If the clock steps back, tick gives the last time until the clock passes it
// again. This makes the limit stricter, never looser.
func (l *Limiter[T]) tick() int64 {
	n := int64(l.now().Sub(l.base)) // Sub uses the monotonic reading if it exists.
	if n < l.last {
		return l.last
	}
	l.last = n
	return n
}

// prune removes each bucket with all of its tokens back (tat <= now). The heap
// root has the smallest tat, so prune stops at the first active bucket. Each
// insert pays for one removal, so the amortized cost is O(log n).
func (l *Limiter[T]) prune(now int64) {
	for {
		root, ok := l.table.heap.Peek()
		if !ok || root.tat > now {
			return
		}

		l.table.popMin()
		delete(l.table.entries, root.key)
		if l.groups != nil {
			l.groups.remove(root.key)
		}
	}
}

// ceilSeconds rounds a wait in nanoseconds up to whole seconds, in the range 1
// to math.MaxInt32.
func ceilSeconds(wait int64) int {
	const second = int64(time.Second)
	return int(min(max((wait+second-1)/second, 1), math.MaxInt32))
}

// capacityRetryAfter gives a random wait of 5 to 10 seconds for a full table or
// group. The random value spreads the retries over time.
func capacityRetryAfter() int {
	return 5 + rand.IntN(6)
}
