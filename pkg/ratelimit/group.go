/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package ratelimit

// Option changes a Limiter that New makes.
type Option[T comparable] func(*Limiter[T])

// GroupLimit sets the maximum number of buckets for each group of keys. group
// gives the group of a key. For example, the Limiter of subject-device pairs
// uses the subject as the group, so one subject cannot fill the table with new
// device IDs.
//
// Allow rejects a new key with GroupCapacity when its group has maxPerGroup
// buckets. Keys that have a bucket are not affected. The limiter releases the
// slot when it removes the bucket.
//
// group must:
//   - give the same group for the same key each time, because the limiter
//     calls it again when it removes the bucket.
//   - be fast and not call the Limiter, because Allow calls it under the lock.
//   - not give NaN or a value that holds NaN, because a map cannot find it.
//
// GroupLimit panics if group is nil or maxPerGroup is less than 1.
func GroupLimit[T, G comparable](group func(T) G, maxPerGroup int) Option[T] {
	if group == nil {
		panic("ratelimit: GroupLimit needs a group function")
	}
	if maxPerGroup < 1 {
		panic("ratelimit: GroupLimit needs maxPerGroup of 1 or more")
	}

	return func(l *Limiter[T]) {
		l.groups = &groupCount[T, G]{
			group:  group,
			max:    maxPerGroup,
			counts: make(map[G]int),
		}
	}
}

// groupCounter counts the buckets of each group. It hides the group type, so
// Limiter has only one type parameter.
type groupCounter[T comparable] interface {
	// full reports whether the group of key has no free slot.
	full(key T) bool

	// add counts a new bucket of key.
	add(key T)

	// remove decreases the count for a removed bucket of key.
	remove(key T)
}

// groupCount is the groupCounter for group type G. counts has no entry for a
// group with no bucket, so it is never larger than the table.
type groupCount[T, G comparable] struct {
	group  func(T) G
	max    int
	counts map[G]int
}

func (c *groupCount[T, G]) full(key T) bool {
	return c.counts[c.groupOf(key)] >= c.max
}

func (c *groupCount[T, G]) add(key T) {
	c.counts[c.groupOf(key)]++
}

func (c *groupCount[T, G]) remove(key T) {
	g := c.groupOf(key)
	if c.counts[g] <= 1 {
		delete(c.counts, g)
		return
	}
	c.counts[g]--
}

// groupOf gives the group of key. It panics for a NaN group, because counts
// cannot find or delete a NaN entry.
func (c *groupCount[T, G]) groupOf(key T) G {
	g := c.group(key)
	if g != g {
		panic("ratelimit: group is not equal to itself (NaN)")
	}
	return g
}
