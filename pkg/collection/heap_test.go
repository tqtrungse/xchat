/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package collection

import (
	"cmp"
	"math/rand/v2"
	"slices"
	"testing"
)

// requirePop checks that Pop gives want, and then removes want from the heap.
func requirePop(t *testing.T, heap *Heap[int], want int) {
	t.Helper()

	got, ok := heap.Pop()
	if !ok {
		t.Fatalf("Pop reported an empty heap, want %d", want)
	}
	if got != want {
		t.Fatalf("Pop() = %d, want %d", got, want)
	}
}

func TestHeapOrdersValues(t *testing.T) {
	t.Parallel()

	heap := NewHeap[int](2, cmp.Compare[int])
	for _, value := range []int{7, 3, 9, 1, 3, 0, 42, -5} {
		heap.Push(value)
	}

	var got []int
	for heap.Len() > 0 {
		value, ok := heap.Pop()
		if !ok {
			t.Fatal("Pop reported an empty heap")
		}
		got = append(got, value)
	}

	want := []int{-5, 0, 1, 3, 3, 7, 9, 42}
	if !slices.Equal(got, want) {
		t.Fatalf("Pop order = %v, want %v", got, want)
	}
}

func TestHeapPushPopInterleaved(t *testing.T) {
	t.Parallel()

	heap := NewHeap[int](0, cmp.Compare[int])
	heap.Push(5)
	heap.Push(2)
	heap.Push(8)
	requirePop(t, &heap, 2)

	heap.Push(1)
	requirePop(t, &heap, 1)

	heap.Push(3)
	requirePop(t, &heap, 3)
	requirePop(t, &heap, 5)
	requirePop(t, &heap, 8)

	if heap.Len() != 0 {
		t.Fatalf("Len() = %d after the last Pop, want 0", heap.Len())
	}
	value, ok := heap.Pop()
	if ok {
		t.Fatalf("Pop on an empty heap gave %d, want no value", value)
	}
}

func TestHeapPeek(t *testing.T) {
	t.Parallel()

	heap := NewHeap[int](0, cmp.Compare[int])
	value, ok := heap.Peek()
	if ok {
		t.Fatalf("Peek on an empty heap gave %d, want no value", value)
	}

	heap.Push(3)
	heap.Push(1)

	value, ok = heap.Peek()
	if !ok || value != 1 {
		t.Fatalf("Peek() = %d, %t, want 1, true", value, ok)
	}
	if heap.Len() != 2 {
		t.Fatalf("Len() = %d after Peek, want 2", heap.Len())
	}

	requirePop(t, &heap, 1)
	requirePop(t, &heap, 3)
}

func TestHeapUsesComparator(t *testing.T) {
	t.Parallel()

	// The comparator puts the larger value first.
	heap := NewHeap[int](0, func(a, b int) int {
		return cmp.Compare(b, a)
	})
	for _, value := range []int{2, 9, 1, 5} {
		heap.Push(value)
	}

	for _, want := range []int{9, 5, 2, 1} {
		requirePop(t, &heap, want)
	}
}

// TestHeapMatchesSortedOrder pushes and pops random values, and compares each
// popped value with the smallest value of a sorted copy. The seed is fixed, so
// a failure repeats.
func TestHeapMatchesSortedOrder(t *testing.T) {
	t.Parallel()

	random := rand.New(rand.NewPCG(1, 2))
	for round := range 200 {
		heap := NewHeap[int](0, cmp.Compare[int])
		var want []int
		for range 200 {
			if len(want) == 0 || random.IntN(3) > 0 {
				value := random.IntN(50) - 25
				heap.Push(value)
				want = append(want, value)
				continue
			}

			slices.Sort(want)
			got, ok := heap.Pop()
			if !ok || got != want[0] {
				t.Fatalf("round %d: Pop() = %d, %t, want %d, true", round, got, ok, want[0])
			}
			want = want[1:]
		}
		if heap.Len() != len(want) {
			t.Fatalf("round %d: Len() = %d, want %d", round, heap.Len(), len(want))
		}
	}
}

// TestHeapPopClearsSlot checks that Pop clears the slot that it frees. A
// reference in the slot keeps the value alive through the backing array.
func TestHeapPopClearsSlot(t *testing.T) {
	t.Parallel()

	one, two := 1, 2
	heap := NewHeap[*int](2, func(a, b *int) int { return cmp.Compare(*a, *b) })
	heap.Push(&one)
	heap.Push(&two)

	if got, ok := heap.Pop(); !ok || got != &one {
		t.Fatalf("Pop() = %v, %t, want the pointer to 1", got, ok)
	}
	if slot := heap.items[:2][1]; slot != nil {
		t.Fatalf("freed slot = %v, want nil", slot)
	}
}

// requirePanic checks that f panics.
func requirePanic(t *testing.T, name string, f func()) {
	t.Helper()

	defer func() {
		if recover() == nil {
			t.Fatalf("%s did not panic", name)
		}
	}()
	f()
}

func TestHeapPanicsOnMisuse(t *testing.T) {
	t.Parallel()

	requirePanic(t, "NewHeap with nil cmp", func() {
		NewHeap[int](0, nil)
	})
	requirePanic(t, "NewIndexedHeap with nil cmp", func() {
		NewIndexedHeap(0, nil, func(*indexedValue, int) {})
	})
	requirePanic(t, "NewIndexedHeap with nil setIndex", func() {
		NewIndexedHeap[*indexedValue](0, compareIndexedValues, nil)
	})

	heap := NewHeap[int](0, cmp.Compare[int])
	heap.Push(1)
	requirePanic(t, "Fix(-1)", func() { heap.Fix(-1) })
	requirePanic(t, "Fix(Len())", func() { heap.Fix(heap.Len()) })
}

// indexedValue is a value that keeps its index in the heap.
type indexedValue struct {
	value int
	index int
}

func compareIndexedValues(a, b *indexedValue) int {
	return cmp.Compare(a.value, b.value)
}

func newIndexedTestHeap() Heap[*indexedValue] {
	return NewIndexedHeap(0, compareIndexedValues, func(v *indexedValue, index int) {
		v.index = index
	})
}

// requireIndexes checks that each value in the heap has its own index.
func requireIndexes(t *testing.T, heap *Heap[*indexedValue]) {
	t.Helper()

	for index, item := range heap.items {
		if item.index != index {
			t.Fatalf("value %d at index %d has index %d", item.value, index, item.index)
		}
	}
}

// TestIndexedHeapFix changes random values to larger and smaller values, and
// gives the stored index to Fix. After each step, each value must have its own
// index, and Pop must give the smallest value with the index -1.
func TestIndexedHeapFix(t *testing.T) {
	t.Parallel()

	random := rand.New(rand.NewPCG(3, 4))
	heap := newIndexedTestHeap()
	var live []*indexedValue
	for range 64 {
		item := &indexedValue{value: random.IntN(100)}
		heap.Push(item)
		live = append(live, item)
		requireIndexes(t, &heap)
	}

	for step := range 2000 {
		if random.IntN(8) > 0 {
			item := live[random.IntN(len(live))]
			item.value = random.IntN(100)
			heap.Fix(item.index)
			requireIndexes(t, &heap)
			continue
		}

		smallest := slices.MinFunc(live, compareIndexedValues).value
		got, ok := heap.Pop()
		if !ok || got.value != smallest {
			t.Fatalf("step %d: Pop() gave %v, %t, want the value %d", step, got, ok, smallest)
		}
		if got.index != -1 {
			t.Fatalf("step %d: popped value has index %d, want -1", step, got.index)
		}
		requireIndexes(t, &heap)

		live = slices.DeleteFunc(live, func(item *indexedValue) bool { return item == got })
		item := &indexedValue{value: random.IntN(100)}
		heap.Push(item)
		live = append(live, item)
	}
}
