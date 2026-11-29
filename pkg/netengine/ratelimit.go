package netengine

import (
	"context"
	"sync"
	"time"
)

// AdaptiveLimiter provides smooth token-bucket pacing with optional adaptive backoff for intranet safety.
type AdaptiveLimiter struct {
	mu            sync.Mutex
	basePPS       float64
	currentPPS    float64
	minPPS        float64
	tokens        float64
	maxBurst      float64
	lastRefill    time.Time
	adaptive      bool
}

// NewAdaptiveLimiter constructs a smooth rate limiter. If adaptive is true (intranet profile),
// ReportCongestion() will halve the sending rate down to minPPS and gradually recover.
func NewAdaptiveLimiter(pps int, adaptive bool) *AdaptiveLimiter {
	if pps <= 0 {
		pps = 1000
	}
	burst := float64(pps) / 10.0
	if burst < 1 {
		burst = 1
	}
	if adaptive && burst > 50 {
		burst = 50 // prevent micro-bursts on fragile intranet switches
	}
	minRate := float64(pps) * 0.1
	if minRate < 10 {
		minRate = 10
	}
	if minRate > float64(pps) {
		minRate = float64(pps)
	}
	if minRate < 1 {
		minRate = 1
	}
	return &AdaptiveLimiter{
		basePPS:    float64(pps),
		currentPPS: float64(pps),
		minPPS:     minRate,
		tokens:     burst,
		maxBurst:   burst,
		lastRefill: time.Now(),
		adaptive:   adaptive,
	}
}

// Wait blocks until one packet token is available or ctx is cancelled.
func (l *AdaptiveLimiter) Wait(ctx context.Context) error {
	return l.WaitN(ctx, 1)
}

// WaitN blocks until n packet tokens are available (for high-PPS sendmmsg batch pacing)
// or ctx is cancelled. Reduces lock & clock overhead by n-fold under high PPS.
func (l *AdaptiveLimiter) WaitN(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}
	need := float64(n)
	for {
		l.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(l.lastRefill).Seconds()
		l.lastRefill = now
		l.tokens += elapsed * l.currentPPS
		maxB := l.maxBurst
		if need > maxB {
			maxB = need
		}
		if l.tokens > maxB {
			l.tokens = maxB
		}
		if l.tokens >= need {
			l.tokens -= need
			l.mu.Unlock()
			return nil
		}
		waitSec := (need - l.tokens) / l.currentPPS
		l.mu.Unlock()

		sleepDur := time.Duration(waitSec * float64(time.Second))
		if sleepDur < 50*time.Microsecond {
			sleepDur = 50 * time.Microsecond
		}
		timer := time.NewTimer(sleepDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// ReportCongestion reduces sending rate by 50% when adaptive mode is enabled.
func (l *AdaptiveLimiter) ReportCongestion() {
	if !l.adaptive {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.currentPPS *= 0.5
	if l.currentPPS < l.minPPS {
		l.currentPPS = l.minPPS
	}
}

// ReportHealthy slowly recovers sending rate back toward basePPS.
func (l *AdaptiveLimiter) ReportHealthy() {
	if !l.adaptive {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.currentPPS < l.basePPS {
		l.currentPPS *= 1.05
		if l.currentPPS > l.basePPS {
			l.currentPPS = l.basePPS
		}
	}
}

// CurrentRate returns the active packets-per-second target.
func (l *AdaptiveLimiter) CurrentRate() float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.currentPPS
}
