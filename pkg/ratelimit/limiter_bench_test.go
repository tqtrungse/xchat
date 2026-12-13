/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package ratelimit

import (
	"fmt"
	"math"
	"math/rand/v2"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// contentionTableSize is the number of buckets in the benchmark table. IAM
// accepts 30 000 users per second at its peak, and each user keeps a bucket for
// the default interval of 5s. Thus the IAM table holds 150 000 buckets. A large
// table has more cache misses while Allow holds the lock.
const contentionTableSize = 150_000

// contentionSink keeps the result of spin, so the compiler does not remove the
// work loop.
var contentionSink atomic.Uint64

// spinCalibration holds the number of spin iterations in one microsecond. The
// first benchmark that needs work measures it one time.
var spinCalibration struct {
	once           sync.Once
	perMicrosecond int
}

// keyKind selects the keys that a worker goroutine gives to Allow.
type keyKind uint8

const (
	// keysPrefilled gives keys that have a bucket, in a random order.
	keysPrefilled keyKind = iota

	// keysHot gives the same key to all workers.
	keysHot

	// keysNew gives a key that has no bucket in each call. Each worker has its
	// own key range. No range contains a key of the prefill.
	keysNew
)

// contentionScenario is one state of the table and the path that Allow takes
// in that state.
type contentionScenario struct {
	name   string
	config Config

	// prefill is the number of keys that get a bucket before the timer starts.
	// These are the keys 0 to prefill-1.
	prefill int
	keys    keyKind

	// want is the reason that each call must give. Another reason means that
	// Allow took another path, so the result does not measure the scenario.
	want Reason

	// works are the CPU work in microseconds that a worker does before each
	// call. The work stands for the cost of a request outside the limiter.
	works []int

	// private also runs the scenario with one Limiter for each worker. This run
	// has no shared lock and no shared table, so it is the upper limit.
	private bool
}

// contentionScenarios gives the scenarios of BenchmarkAllowContention.
func contentionScenarios() []contentionScenario {
	// An admission moves TAT one hour forward. Thus TAT stays after now, and
	// prune does not remove a bucket. The window holds about 640 000
	// admissions for each key. A run makes much fewer.
	allowedConfig := Config{
		Interval:   time.Hour,
		Burst:      1 << 20,
		MaxEntries: contentionTableSize,
	}
	// After one admission, the bucket has no token for one hour.
	limitedConfig := Config{
		Interval:   time.Hour,
		Burst:      1,
		MaxEntries: contentionTableSize,
	}
	// A bucket has all of its tokens back 1ns after its admission. The next
	// clock tick removes it, so each call inserts one bucket and removes about
	// one bucket.
	churnConfig := Config{
		Interval:   time.Nanosecond,
		Burst:      1,
		MaxEntries: contentionTableSize,
	}
	// 25µs is about the cost of one JWT verification in IAM. Each request of
	// POST /api/device/ticket does this verification before Allow.
	requestWorks := []int{0, 1, 5, 25}
	tightLoop := []int{0}

	return []contentionScenario{
		{
			name:    "allowed",
			config:  allowedConfig,
			prefill: contentionTableSize,
			keys:    keysPrefilled,
			want:    Allowed,
			works:   requestWorks,
			private: true,
		},
		{
			name:    "churn",
			config:  churnConfig,
			keys:    keysNew,
			want:    Allowed,
			works:   requestWorks,
			private: true,
		},
		{
			name:    "limited",
			config:  limitedConfig,
			prefill: contentionTableSize,
			keys:    keysPrefilled,
			want:    Limited,
			works:   tightLoop,
		},
		{
			name:    "hot_key",
			config:  limitedConfig,
			prefill: 1,
			keys:    keysHot,
			want:    Limited,
			works:   tightLoop,
		},
		{
			name:    "capacity",
			config:  limitedConfig,
			prefill: contentionTableSize,
			keys:    keysNew,
			want:    Capacity,
			works:   tightLoop,
		},
	}
}

// BenchmarkAllowContention shows if the one mutex and the one table of a
// Limiter limit the throughput when many goroutines call Allow. Run it with
// -cpu 1,2,4,8,12, and compare table=shared with table=private. The difference
// is the cost of the shared lock and the shared table.
//
// ns/op is the wall time of one call for all workers together. Thus
// 1e9 / ns/op is the throughput of the Limiter.
func BenchmarkAllowContention(b *testing.B) {
	for _, scenario := range contentionScenarios() {
		b.Run(scenario.name, func(b *testing.B) {
			for _, workMicroseconds := range scenario.works {
				b.Run(fmt.Sprintf("work=%dus", workMicroseconds), func(b *testing.B) {
					workIterations := spinIterations(workMicroseconds)
					b.Run("table=shared", func(b *testing.B) {
						runContention(b, scenario, workIterations, false)
					})
					if scenario.private {
						b.Run("table=private", func(b *testing.B) {
							runContention(b, scenario, workIterations, true)
						})
					}
				})
			}
		})
	}
}

// runContention calls Allow from GOMAXPROCS worker goroutines. Before each
// call, a worker does workIterations of spin. If private is true, each worker
// has its own Limiter.
func runContention(b *testing.B, scenario contentionScenario, workIterations int, private bool) {
	// RunParallel starts GOMAXPROCS workers, because the parallelism is 1.
	// Make all limiters before the timer starts, so the prefill is not in the
	// result.
	limiters := make([]*Limiter[uint64], runtime.GOMAXPROCS(0))
	var shared *Limiter[uint64]
	if !private {
		shared = newScenarioLimiter(b, scenario)
	}
	for idx := range limiters {
		if private {
			limiters[idx] = newScenarioLimiter(b, scenario)
			continue
		}
		limiters[idx] = shared
	}

	var keyOrder []uint64
	if scenario.keys == keysPrefilled {
		keyOrder = randomKeyOrder(scenario.prefill)
	}

	var (
		nextWorker atomic.Uint64
		unexpected atomic.Int64
	)
	b.ReportAllocs()
	// RunParallel does not reset the timer as b.Loop does.
	b.ResetTimer()

	b.RunParallel(func(pb *testing.PB) {
		worker := nextWorker.Add(1)
		limiter := limiters[(worker-1)%uint64(len(limiters))]
		nextKey := newKeyFunc(scenario.keys, worker, keyOrder)

		var (
			checksum uint64
			wrong    int64
		)
		for pb.Next() {
			checksum = spin(workIterations, checksum)
			if limiter.Allow(nextKey()).Reason != scenario.want {
				wrong++
			}
		}
		contentionSink.Add(checksum)
		unexpected.Add(wrong)
	})

	b.StopTimer()
	if wrongCount := unexpected.Load(); wrongCount != 0 {
		b.Fatalf("%d calls did not give reason %d", wrongCount, scenario.want)
	}
}

// newScenarioLimiter makes a Limiter with the config of scenario. It gives a
// bucket to the keys 0 to prefill-1.
func newScenarioLimiter(b *testing.B, scenario contentionScenario) *Limiter[uint64] {
	b.Helper()

	limiter := New[uint64](scenario.config)
	for key := range uint64(scenario.prefill) {
		if limiter.Allow(key).Reason != Allowed {
			b.Fatalf("the limiter rejected prefill key %d", key)
		}
	}
	return limiter
}

// newKeyFunc gives the key function of one worker. The first worker is 1.
func newKeyFunc(kind keyKind, worker uint64, keyOrder []uint64) func() uint64 {
	switch kind {
	case keysHot:
		return func() uint64 {
			return 0
		}
	case keysNew:
		// The prefill keys are less than 2^40. Each worker has its own range
		// of 2^40 keys.
		nextKey := worker << 40
		return func() uint64 {
			nextKey++
			return nextKey
		}
	default:
		// Each worker starts at a different position, so the workers do not
		// use the same key at the same time.
		mask := uint64(len(keyOrder) - 1)
		position := worker * 7919
		return func() uint64 {
			key := keyOrder[position&mask]
			position++
			return key
		}
	}
}

// randomKeyOrder gives a fixed random sequence of keys less than keyCount. The
// length is a power of two, so a worker wraps its position with a mask.
func randomKeyOrder(keyCount int) []uint64 {
	keyOrder := make([]uint64, 1<<16)
	if keyCount <= 0 {
		return keyOrder
	}

	random := rand.New(rand.NewPCG(1, 2))
	for idx := range keyOrder {
		keyOrder[idx] = random.Uint64N(uint64(keyCount))
	}
	return keyOrder
}

// spin does CPU work that the compiler cannot remove. Each iteration depends
// on the previous one, so the CPU cannot run them in parallel.
func spin(iterations int, seed uint64) uint64 {
	value := seed | 1
	for range iterations {
		value ^= value << 13
		value ^= value >> 7
		value ^= value << 17
	}
	return value
}

// spinIterations gives the number of spin iterations for workMicroseconds of
// CPU work. It measures the speed of spin one time, on one goroutine. A core
// with a lower clock needs more time for the same iterations. table=shared and
// table=private do the same iterations, so the comparison stays correct.
func spinIterations(workMicroseconds int) int {
	if workMicroseconds <= 0 {
		return 0
	}

	spinCalibration.once.Do(func() {
		const probeIterations = 1 << 22
		fastest := time.Duration(math.MaxInt64)
		for range 5 {
			start := time.Now()
			contentionSink.Add(spin(probeIterations, uint64(start.UnixNano())))
			fastest = min(fastest, time.Since(start))
		}
		fastest = max(fastest, 1)
		spinCalibration.perMicrosecond = max(int(probeIterations*int64(time.Microsecond)/int64(fastest)), 1)
	})
	return spinCalibration.perMicrosecond * workMicroseconds
}
