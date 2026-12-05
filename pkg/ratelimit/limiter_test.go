/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package ratelimit

import (
	"math"
	"math/rand/v2"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeClock is a clock that a test moves by hand. Its times have no monotonic
// reading, so the limiter subtracts the wall-clock times.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Unix(1_700_000_000, 0)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// testConfig has a limit of 1/s with a burst of 3 (window 3s), and room for 4
// keys.
func testConfig() Config {
	return Config{
		Interval:   time.Second,
		Burst:      3,
		MaxEntries: 4,
	}
}

func newTestLimiter(cfg Config) (*Limiter[string], *fakeClock) {
	clock := newFakeClock()
	return newWithClock[string](cfg, clock.Now), clock
}

func requireAllowed(t *testing.T, d Decision) {
	t.Helper()
	require.Equal(t, Decision{}, d, "want allowed")
}

func requireDenied(t *testing.T, d Decision, reason Reason, retryAfter int) {
	t.Helper()
	require.Equal(t, Decision{Reason: reason, RetryAfter: retryAfter}, d)
}

func requireCapacityDenied(t *testing.T, d Decision) {
	t.Helper()
	require.Equal(t, Capacity, d.Reason)
	require.True(t, d.Overloaded(), "a full table is an overload of the server")
	require.GreaterOrEqual(t, d.RetryAfter, 5)
	require.LessOrEqual(t, d.RetryAfter, 10)
}

// checkInvariants checks that the map and the heap of the table agree. No
// other goroutine can call the limiter during the check.
func checkInvariants[T comparable](t testing.TB, l *Limiter[T]) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()

	table := &l.table
	require.LessOrEqual(t, len(table.entries), table.maxEntries, "entries exceed the capacity")
	require.Equal(t, len(table.entries), table.heap.Len(), "heap and map sizes differ")

	root, hasRoot := table.heap.Peek()
	if hasRoot {
		require.Equal(t, 0, root.index, "root has index %d", root.index)
		require.Same(t, root, table.entries[root.key], "root is not in the map")
	}

	used := make([]bool, table.heap.Len())
	for key, bucket := range table.entries {
		require.Equal(t, key, bucket.key, "map key differs from the bucket key")
		require.Truef(
			t,
			bucket.index >= 0 && bucket.index < len(used) && !used[bucket.index],
			"bucket %+v has a wrong index %d", key, bucket.index,
		)
		used[bucket.index] = true
		require.LessOrEqual(t, root.tat, bucket.tat, "root does not have the smallest tat")
	}
}

func TestBurstRefillAndRetryAfter(t *testing.T) {
	l, clock := newTestLimiter(testConfig())

	for range 3 {
		requireAllowed(t, l.Allow("a"))
	}
	requireDenied(t, l.Allow("a"), Limited, 1)

	clock.Advance(400 * time.Millisecond) // 600ms to the next token gives 1s
	requireDenied(t, l.Allow("a"), Limited, 1)

	clock.Advance(600 * time.Millisecond)
	requireAllowed(t, l.Allow("a"))
	requireDenied(t, l.Allow("a"), Limited, 1)
	checkInvariants(t, l)
}

func TestRejectedRequestsAreFree(t *testing.T) {
	l, clock := newTestLimiter(testConfig())

	for range 3 {
		requireAllowed(t, l.Allow("a"))
	}
	for range 1000 {
		requireDenied(t, l.Allow("a"), Limited, 1)
	}

	// The rejected requests do not use tokens, so one token is back after 1s.
	clock.Advance(time.Second)
	requireAllowed(t, l.Allow("a"))
	requireDenied(t, l.Allow("a"), Limited, 1)
}

func TestRefillGranularity(t *testing.T) {
	l, clock := newTestLimiter(testConfig())

	for range 3 {
		requireAllowed(t, l.Allow("a"))
	}

	clock.Advance(3*time.Second - time.Millisecond) // 2.999 tokens
	requireAllowed(t, l.Allow("a"))
	requireAllowed(t, l.Allow("a"))
	requireDenied(t, l.Allow("a"), Limited, 1)

	clock.Advance(time.Millisecond)
	requireAllowed(t, l.Allow("a"))
}

func TestPruneBoundary(t *testing.T) {
	cfg := testConfig()
	cfg.Burst = 1 // A bucket that allows a request at t0 is full again at t0+1s.
	l, clock := newTestLimiter(cfg)

	requireAllowed(t, l.Allow("a"))
	clock.Advance(time.Second - time.Nanosecond)
	requireAllowed(t, l.Allow("b"))
	require.Len(t, l.table.entries, 2, "a must stay until tat <= now")

	clock.Advance(time.Nanosecond)
	requireAllowed(t, l.Allow("c"))
	require.NotContains(t, l.table.entries, "a", "prune must remove a when tat == now")
	require.Len(t, l.table.entries, 2, "want b and c")
	checkInvariants(t, l)
}

func TestCapacityNeverEvictsActiveBuckets(t *testing.T) {
	cfg := testConfig()
	cfg.MaxEntries = 2
	l, clock := newTestLimiter(cfg)

	requireAllowed(t, l.Allow("a"))
	requireAllowed(t, l.Allow("b"))

	for range 50 {
		requireCapacityDenied(t, l.Allow("c"))
	}
	// The buckets that exist keep their quotas. The new keys reset nothing.
	requireAllowed(t, l.Allow("a"))
	requireAllowed(t, l.Allow("a"))
	requireDenied(t, l.Allow("a"), Limited, 1)

	clock.Advance(3 * time.Second) // After the window, a and b are full again.
	requireAllowed(t, l.Allow("c"))
	checkInvariants(t, l)
}

// TestActiveBucketDoesNotBlockPrune checks that an active bucket does not stop
// the removal of full buckets with a smaller tat. Otherwise the table is full
// when it has free space.
func TestActiveBucketDoesNotBlockPrune(t *testing.T) {
	cfg := testConfig()
	cfg.MaxEntries = 3
	l, clock := newTestLimiter(cfg)

	requireAllowed(t, l.Allow("a"))
	requireAllowed(t, l.Allow("b"))
	requireAllowed(t, l.Allow("c"))
	// Two requests in each interval keep a active (tat stays after now), while
	// b and c become full again.
	for range 4 {
		clock.Advance(500 * time.Millisecond)
		requireAllowed(t, l.Allow("a"))
	}

	requireAllowed(t, l.Allow("d"))
	require.Len(t, l.table.entries, 2, "want only a and d")
	checkInvariants(t, l)
}

// TestExpiredBucketBehindActiveOneIsReclaimed checks the order of removal. The
// order of the last admission is not the order of tat. A full bucket that was
// admitted after an active bucket must be removed at once. Otherwise it holds a
// slot, and the table rejects a new key when it has free space.
func TestExpiredBucketBehindActiveOneIsReclaimed(t *testing.T) {
	cfg := testConfig()
	cfg.MaxEntries = 2
	l, clock := newTestLimiter(cfg)

	for range 3 {
		requireAllowed(t, l.Allow("A")) // tat = 3s
	}
	requireAllowed(t, l.Allow("B")) // tat = 1s, admitted after A

	clock.Advance(1100 * time.Millisecond) // B is full again, A is not.
	requireAllowed(t, l.Allow("C"))
	require.NotContains(t, l.table.entries, "B", "prune must remove the full bucket B")
	require.Contains(t, l.table.entries, "A", "prune must keep the active bucket A")
	checkInvariants(t, l)
}

func TestClockStepBackIsNotAnExploit(t *testing.T) {
	l, clock := newTestLimiter(testConfig())
	start := clock.Now()
	for range 3 {
		requireAllowed(t, l.Allow("a"))
	}

	clock.Set(start.Add(-time.Hour))
	requireDenied(t, l.Allow("a"), Limited, 1)
	requireAllowed(t, l.Allow("new")) // Must not panic or break the order.
	checkInvariants(t, l)

	clock.Set(start.Add(time.Second))
	requireAllowed(t, l.Allow("a"))
	checkInvariants(t, l)
}

func TestNormalizationAndExtremeConfig(t *testing.T) {
	l := newWithClock[string](Config{}, newFakeClock().Now)
	for range defaultBurst {
		requireAllowed(t, l.Allow("a"))
	}
	requireDenied(t, l.Allow("a"), Limited, int(defaultInterval/time.Second))

	huge := newWithClock[string](Config{
		Interval: time.Duration(1 << 62),
		Burst:    1 << 40,
	}, newFakeClock().Now)
	requireAllowed(t, huge.Allow("a"))
}

// TestGenericKeyType checks that the limiter works with a key type other than
// string, such as a struct that an IAM caller would use for a subject-device
// pair.
func TestGenericKeyType(t *testing.T) {
	type deviceKey struct {
		subject string
		device  uint64
	}

	clock := newFakeClock()
	l := newWithClock[deviceKey](testConfig(), clock.Now)

	for range 3 {
		requireAllowed(t, l.Allow(deviceKey{subject: "a", device: 1}))
	}
	requireDenied(t, l.Allow(deviceKey{subject: "a", device: 1}), Limited, 1)
	// A different key has its own bucket.
	requireAllowed(t, l.Allow(deviceKey{subject: "a", device: 2}))
	checkInvariants(t, l)
}

// TestKeyNotEqualToItselfPanics checks that a NaN key cannot get a bucket.
// Such a bucket is never removed from the map, so it holds its slot forever.
func TestKeyNotEqualToItselfPanics(t *testing.T) {
	t.Run("float", func(t *testing.T) {
		l := newWithClock[float64](testConfig(), newFakeClock().Now)
		for range 10 {
			require.Panics(t, func() { l.Allow(math.NaN()) })
		}
		require.Empty(t, l.table.entries, "a NaN key must not get a bucket")

		// The limiter stays usable after the panic, and the lock is free.
		requireAllowed(t, l.Allow(1.5))
		checkInvariants(t, l)
	})

	t.Run("struct with NaN field", func(t *testing.T) {
		type scoredKey struct {
			id    string
			score float64
		}
		l := newWithClock[scoredKey](testConfig(), newFakeClock().Now)
		require.Panics(t, func() { l.Allow(scoredKey{id: "a", score: math.NaN()}) })
		require.Empty(t, l.table.entries)
		requireAllowed(t, l.Allow(scoredKey{id: "a", score: 1}))
		checkInvariants(t, l)
	})

	t.Run("interface with NaN", func(t *testing.T) {
		l := newWithClock[any](testConfig(), newFakeClock().Now)
		require.Panics(t, func() { l.Allow(math.NaN()) })
		require.Empty(t, l.table.entries)
		checkInvariants(t, l)
	})
}

// TestInterfaceKeyWithUncomparableTypePanics checks that the limiter panics as
// a map does for a key that cannot be compared, and that it stays usable.
func TestInterfaceKeyWithUncomparableTypePanics(t *testing.T) {
	l := newWithClock[any](testConfig(), newFakeClock().Now)

	require.Panics(t, func() { l.Allow([]byte("a")) })
	require.Empty(t, l.table.entries)
	requireAllowed(t, l.Allow("a"))
	checkInvariants(t, l)
}

// TestMatchesTokenBucketModel compares each decision, also RetryAfter, with an
// independent integer token bucket model. The random workload is long enough
// to remove buckets and make them again.
func TestMatchesTokenBucketModel(t *testing.T) {
	cfg := Config{
		Interval:   time.Second,
		Burst:      4,
		MaxEntries: 1 << 20,
	}
	l, clock := newTestLimiter(cfg)
	origin := clock.Now()

	type state struct {
		credit int64
		seen   int64
	}

	model := make(map[string]*state)
	step := func(key string, now int64) (ok bool, wait int64) {
		iv, window := int64(cfg.Interval), int64(cfg.Interval)*int64(cfg.Burst)
		s := model[key]
		if s == nil {
			s = &state{credit: window, seen: now}
			model[key] = s
		}

		s.credit = min(window, s.credit+now-s.seen)
		s.seen = now
		if s.credit >= iv {
			s.credit -= iv
			return true, 0
		}
		return false, iv - s.credit
	}

	random := rand.New(rand.NewPCG(1, 2))
	steps := []time.Duration{
		0,
		0,
		0,
		100 * time.Millisecond,
		700 * time.Millisecond,
		time.Second,
		4 * time.Second,
		12 * time.Second,
	}

	for i := range 60_000 {
		clock.Advance(steps[random.IntN(len(steps))])
		now := int64(clock.Now().Sub(origin))
		key := "s" + strconv.Itoa(random.IntN(6))

		got := l.Allow(key)
		ok, wait := step(key, now)

		want := Decision{}
		if !ok {
			want = Decision{Reason: Limited, RetryAfter: ceilSeconds(wait)}
		}
		require.Equal(t, want, got, "op %d", i)

		// The expiry is exact: no full bucket stays after a call.
		if root, hasRoot := l.table.heap.Peek(); hasRoot {
			require.Greater(t, root.tat, l.last, "op %d: a full bucket stayed after prune", i)
		}
		if i%1000 == 0 {
			checkInvariants(t, l)
		}
	}
	checkInvariants(t, l)
}

func TestConcurrentAdmissionIsExact(t *testing.T) {
	// One token in each hour: no token comes back during the test, so exactly
	// burst requests pass in each order of the goroutines.
	l := New[string](Config{
		Interval: time.Hour,
		Burst:    100,
	})

	var admitted atomic.Int64
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				if l.Allow("a").Reason == Allowed {
					admitted.Add(1)
				}
			}
		})
	}
	wg.Wait()
	require.Equal(t, int64(100), admitted.Load(), "want exactly 100 admitted requests")
}

func TestConcurrentMixedKeys(t *testing.T) {
	// A small table and a short interval make the capacity rejection, the
	// prune, and the new buckets race. Run the test with -race.
	l := New[string](Config{
		Interval:   time.Millisecond,
		Burst:      2,
		MaxEntries: 8,
	})

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			random := rand.New(rand.NewPCG(uint64(g), 7))
			for range 20_000 {
				key := "s" + strconv.Itoa(random.IntN(12))
				l.Allow(key)
			}
		})
	}
	wg.Wait()
	checkInvariants(t, l)
}

func BenchmarkAllowExistingKey(b *testing.B) {
	// The bucket stays active (tat far in the future), and the limiter never
	// rejects a request.
	l := New[string](Config{
		Interval: time.Millisecond,
		Burst:    1 << 30,
	})
	b.ReportAllocs()

	for b.Loop() {
		l.Allow("key")
	}
}

// BenchmarkAllowChurn makes a new bucket in each call. With an interval of 1ns,
// the next call removes the bucket. This measures a steady insert and prune.
func BenchmarkAllowChurn(b *testing.B) {
	keys := make([]string, 1<<16)
	for i := range keys {
		keys[i] = "key-" + strconv.Itoa(i)
	}

	l := New[string](Config{
		Interval: time.Nanosecond,
		Burst:    1,
	})
	b.ReportAllocs()

	i := 0
	for b.Loop() {
		l.Allow(keys[i&(len(keys)-1)])
		i++
	}
}

func BenchmarkAllowParallelManyKeys(b *testing.B) {
	keys := make([]string, 4096)
	for i := range keys {
		keys[i] = "key-" + strconv.Itoa(i)
	}

	l := New[string](Config{
		Interval: time.Millisecond,
		Burst:    1 << 30,
	})
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		random := rand.New(rand.NewPCG(rand.Uint64(), 1))
		for pb.Next() {
			l.Allow(keys[random.IntN(len(keys))])
		}
	})
}

// BenchmarkAllowLargeTable keeps 65536 active buckets. An interval of 1h keeps
// each tat far after now. Thus the heap has a real depth of about 16 levels, and
// each call takes the path of a bucket that exists.
func BenchmarkAllowLargeTable(b *testing.B) {
	keys := make([]string, 1<<16)
	for i := range keys {
		keys[i] = "key-" + strconv.Itoa(i)
	}

	l := New[string](Config{
		Interval:   time.Hour,
		Burst:      1 << 30,
		MaxEntries: 1 << 17,
	})
	for _, key := range keys {
		l.Allow(key)
	}

	random := rand.New(rand.NewPCG(3, 4))
	b.ReportAllocs()
	for b.Loop() {
		l.Allow(keys[random.IntN(len(keys))])
	}
}
