package internal

import (
	"context"
	"sync"
	"time"
)

// Pacer spaces operation starts evenly. A zero rate disables pacing.
type Pacer struct {
	interval time.Duration
	mu       sync.Mutex
	next     time.Time
}

func NewPacer(rate int) *Pacer {
	if rate <= 0 {
		return nil
	}
	return &Pacer{interval: time.Second / time.Duration(rate)}
}

func (p *Pacer) Wait(ctx context.Context) error {
	if p == nil {
		return ctx.Err()
	}
	p.mu.Lock()
	now := time.Now()
	target := p.next
	if target.Before(now) {
		target = now
	}
	p.next = target.Add(p.interval)
	p.mu.Unlock()

	if delay := time.Until(target); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	return ctx.Err()
}
