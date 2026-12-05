/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package ratelimit

import (
	"cmp"
	"math"
	"time"

	"xchat/pkg/collection"
)

// maxGCRAWindow keeps TAT+interval far from int64 overflow.
const maxGCRAWindow = math.MaxInt64 / 4

// rateBucket is the GCRA state of one key.
//
// TAT is the theoretical arrival time: the time, in nanoseconds on the limiter
// timeline, when the bucket has all of its tokens back. A bucket with
// TAT <= now is equal to a new bucket.
type rateBucket[T comparable] struct {
	key   T
	tat   int64
	index int // position in rateTable.heap
}

// rateTable holds the buckets of one Limiter. All buckets have the same
// interval and burst.
//
// The heap is ordered by TAT, so the root is the first bucket to have all of
// its tokens back. After prune, each bucket in the table has TAT > now. An
// admission only increases TAT, so a bucket moves only toward the leaves.
//
// rateTable is not safe for concurrent use. The Limiter holds its mutex during
// each access.
type rateTable[T comparable] struct {
	entries    map[T]*rateBucket[T]
	heap       *collection.Heap[*rateBucket[T]]
	interval   int64 // nanoseconds for one token
	window     int64 // interval * burst, in nanoseconds
	maxEntries int
}

// newRateTable makes an empty table with room for maxEntries buckets. It limits
// the interval and the window, so the GCRA arithmetic cannot overflow.
func newRateTable[T comparable](interval time.Duration, burst int, maxEntries int) rateTable[T] {
	iv := min(max(int64(interval), 1), maxGCRAWindow)
	b := max(int64(burst), 1)
	window := int64(maxGCRAWindow)
	if b <= window/iv {
		window = iv * b
	}

	return rateTable[T]{
		entries: make(map[T]*rateBucket[T]),
		heap: collection.NewIndexedHeap(
			0,
			compareTAT[T],
			setBucketIndex[T],
		),
		interval:   iv,
		window:     window,
		maxEntries: maxEntries,
	}
}

// compareTAT orders the heap by TAT, so the root is the first bucket to have
// all of its tokens back.
func compareTAT[T comparable](a, b *rateBucket[T]) int {
	return cmp.Compare(a.tat, b.tat)
}

// setBucketIndex records the heap position of the bucket for commit.
func setBucketIndex[T comparable](b *rateBucket[T], index int) {
	b.index = index
}

// push adds b to the heap. The caller must also add b to entries.
func (t *rateTable[T]) push(b *rateBucket[T]) {
	t.heap.Push(b)
}

// popMin removes and gives the bucket with the smallest TAT, or nil if the
// heap is empty. The caller must also remove the bucket from entries.
func (t *rateTable[T]) popMin() *rateBucket[T] {
	root, _ := t.heap.Pop()
	return root
}

// commit sets the TAT of an admitted request and restores the heap order.
func (t *rateTable[T]) commit(b *rateBucket[T], tat int64) {
	b.tat = tat
	t.heap.Fix(b.index)
}

// take calculates a GCRA decision. It does not change the table.
//
// For an admitted request, take gives the next TAT and a wait of 0, and the
// caller commits the TAT. For a rejected request, take gives the old TAT and
// the wait in nanoseconds. A rejection does not change the TAT, so it does not
// use capacity or make the wait longer.
func (t *rateTable[T]) take(tat, now int64) (newTAT, wait int64) {
	next := max(tat, now) + t.interval
	over := next - now - t.window
	if over > 0 {
		return tat, over
	}
	return next, 0
}
