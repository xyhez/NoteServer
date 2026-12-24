package app

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRateLimiterFixedWindow(t *testing.T) {
	now := time.Unix(1000, 0)
	limiter := NewRateLimiter(2, time.Minute)
	limiter.now = func() time.Time { return now }

	if !limiter.Allow("a") || !limiter.Allow("a") {
		t.Fatal("first two attempts for a should be allowed")
	}
	if limiter.Allow("a") {
		t.Fatal("third attempt for a should be denied")
	}
	if !limiter.Allow("b") {
		t.Fatal("other key should be allowed")
	}
	now = now.Add(30 * time.Second)
	if limiter.Allow("a") {
		t.Fatal("a should remain denied inside window")
	}
	now = now.Add(30 * time.Second)
	if !limiter.Allow("a") || !limiter.Allow("a") {
		t.Fatal("a should have two allowed attempts in the new window")
	}
	if limiter.Allow("a") {
		t.Fatal("a should be denied after exhausting the new window")
	}
}

func TestRateLimiterLimitOneAndZero(t *testing.T) {
	limiter := NewRateLimiter(1, time.Second)
	if !limiter.Allow("x") {
		t.Fatal("first attempt should be allowed")
	}
	if limiter.Allow("x") {
		t.Fatal("second attempt should be denied")
	}
	zero := NewRateLimiter(0, time.Second)
	if zero.Allow("x") {
		t.Fatal("zero limit should deny")
	}
}

func TestRateLimiterConcurrent(t *testing.T) {
	limiter := NewRateLimiter(10, time.Minute)
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if limiter.Allow("same") {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 10 {
		t.Fatalf("allowed = %d, want 10", allowed.Load())
	}
}
