/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package collection

// Heap is a binary heap of values of type T. The first value is the value that
// cmp puts before all other values. With cmp.Compare, the heap is a min-heap.
// Use NewHeap or NewIndexedHeap to make a heap. The zero value is not ready for
// use.
//
// Heap is not safe for concurrent use. Pop does not decrease the capacity, so
// the heap keeps the memory of its largest size. Limit the number of values if
// the size can grow in a burst.
type Heap[T any] struct {
	items    []T
	cmp      func(T, T) int
	setIndex func(T, int)
}

// NewHeap gives an empty heap. The heap reserves room for capacity values.
//
// cmp gives a negative number if a comes before b, zero if their order does
// not matter, and a positive number if a comes after b. cmp must not be nil.
func NewHeap[T any](capacity int, cmp func(T, T) int) *Heap[T] {
	if cmp == nil {
		panic("collection: NewHeap with nil cmp")
	}
	return &Heap[T]{
		items: make([]T, 0, capacity),
		cmp:   cmp,
	}
}

// NewIndexedHeap gives an empty heap, as NewHeap does. The heap also calls
// setIndex each time a value gets a new index, and calls setIndex with -1 when
// Pop removes the value. A value can thus keep its index, and the caller gives
// that index to Fix after the order of the value changes. setIndex must not be
// nil.
func NewIndexedHeap[T any](capacity int, cmp func(T, T) int, setIndex func(T, int)) *Heap[T] {
	if setIndex == nil {
		panic("collection: NewIndexedHeap with nil setIndex")
	}
	heap := NewHeap(capacity, cmp)
	heap.setIndex = setIndex
	return heap
}

// Len gives the number of values in the heap.
func (h *Heap[T]) Len() int {
	return len(h.items)
}

// Push adds value to the heap.
func (h *Heap[T]) Push(value T) {
	index := len(h.items)
	h.items = append(h.items, value)
	if h.setIndex != nil {
		h.setIndex(value, index)
	}
	h.up(index)
}

// Peek gives the first value of the heap. It reports false if the heap is
// empty. Peek does not remove the value.
func (h *Heap[T]) Peek() (T, bool) {
	if len(h.items) == 0 {
		var zero T
		return zero, false
	}
	return h.items[0], true
}

// Pop removes and gives the first value of the heap. It reports false if the
// heap is empty.
func (h *Heap[T]) Pop() (T, bool) {
	if len(h.items) == 0 {
		var zero T
		return zero, false
	}

	first := h.items[0]
	last := len(h.items) - 1
	h.swap(0, last)
	// The cleared slot does not keep the value alive through the backing array.
	var zero T
	h.items[last] = zero
	h.items = h.items[:last]
	if last > 0 {
		h.down(0)
	}
	if h.setIndex != nil {
		h.setIndex(first, -1)
	}
	return first, true
}

// Fix restores the order of the heap after the order of the value at index
// changed. Fix panics if index is not an index of the heap.
func (h *Heap[T]) Fix(index int) {
	if index < 0 || index >= len(h.items) {
		panic("collection: Heap.Fix index out of range")
	}
	if !h.down(index) {
		h.up(index)
	}
}

// swap exchanges two positions of the heap.
func (h *Heap[T]) swap(i, j int) {
	h.items[i], h.items[j] = h.items[j], h.items[i]
	if h.setIndex != nil {
		h.setIndex(h.items[i], i)
		h.setIndex(h.items[j], j)
	}
}

// up moves the value at index toward the root until the value before it does
// not come after it.
func (h *Heap[T]) up(index int) {
	for index > 0 {
		parent := (index - 1) / 2
		if h.cmp(h.items[parent], h.items[index]) <= 0 {
			return
		}
		h.swap(index, parent)
		index = parent
	}
}

// down moves the value at index toward the leaves until no child comes before
// it. down reports whether the value moved.
func (h *Heap[T]) down(index int) bool {
	start := index
	count := len(h.items)
	for {
		child := 2*index + 1
		if child >= count {
			break
		}

		right := child + 1
		if right < count && h.cmp(h.items[right], h.items[child]) < 0 {
			child = right
		}
		if h.cmp(h.items[index], h.items[child]) <= 0 {
			break
		}

		h.swap(index, child)
		index = child
	}
	return index > start
}
