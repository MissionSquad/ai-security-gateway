// Package batcher collects bounded per-service event batches for asynchronous delivery.
package batcher

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

type Payload struct {
	Service    string           `json:"service"`
	EventCount int              `json:"event_count"`
	Events     []map[string]any `json:"events"`
}
type pending struct {
	events []map[string]any
	timer  *time.Timer
}
type Batcher struct {
	mu      sync.Mutex
	batches map[string]*pending
	queue   chan Payload
	done    chan struct{}
	send    func(context.Context, any) error
	closed  bool
	dropped uint64
	err     error
	cancel  context.CancelFunc
	ctx     context.Context
}

func New(send func(context.Context, any) error) *Batcher {
	ctx, cancel := context.WithCancel(context.Background())
	b := &Batcher{batches: make(map[string]*pending), queue: make(chan Payload, 128), done: make(chan struct{}), send: send, ctx: ctx, cancel: cancel}
	go func() {
		defer close(b.done)
		var allErr error
		for p := range b.queue {
			ctx, cancel := context.WithTimeout(b.ctx, 30*time.Second)
			err := b.send(ctx, p)
			cancel()
			if err != nil {
				slog.Error("batch delivery failed", "service", p.Service, "error", err)
			}
			if err != nil && allErr == nil {
				allErr = err
			}
		}
		b.mu.Lock()
		b.err = allErr
		b.mu.Unlock()
	}()
	return b
}

// Add collects events without blocking on delivery. Overload drops are counted
// and logged.
func (b *Batcher) Add(service string, fields map[string]any, size int, window time.Duration) {
	if size < 1 {
		size = 25
	}
	if window <= 0 {
		window = 15 * time.Second
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	p := b.batches[service]
	if p == nil {
		if len(b.batches) >= 256 {
			for name := range b.batches {
				b.flushLocked(name)
				break
			}
		}
		p = &pending{}
		b.batches[service] = p
		p.timer = time.AfterFunc(window, func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.batches[service] == p {
				b.flushLocked(service)
			}
		})
	}
	copyFields := make(map[string]any, len(fields))
	for k, v := range fields {
		copyFields[k] = v
	}
	p.events = append(p.events, copyFields)
	if len(p.events) >= size {
		b.flushLocked(service)
	}
}
func (b *Batcher) flushLocked(service string) {
	p := b.batches[service]
	if p == nil {
		return
	}
	delete(b.batches, service)
	p.timer.Stop()
	payload := Payload{Service: service, EventCount: len(p.events), Events: p.events}
	if b.closed {
		select {
		case b.queue <- payload:
		case <-b.ctx.Done():
			b.dropped++
		}
		return
	}
	select {
	case b.queue <- payload:
	default:
		b.dropped++
		slog.Warn("batch dropped: delivery queue full", "service", service, "event_count", len(p.events), "dropped_batches", b.dropped)
	}
}

// FlushAll stops collection and waits for queued events to be delivered.
// Calling it repeatedly is safe. Cancellation cancels in-flight delivery.
func (b *Batcher) FlushAll(ctx context.Context) error {
	// Cancel blocked deliveries even while shutdown is enqueueing remaining batches.
	finished := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			b.cancel()
		case <-finished:
		}
	}()
	defer close(finished)
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		for s := range b.batches {
			b.flushLocked(s)
		}
		close(b.queue)
	}
	b.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-b.done:
		b.cancel()
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.dropped > 0 {
			return errors.Join(fmt.Errorf("%d batches dropped", b.dropped), b.err)
		}
		return b.err
	}
}

// Dropped reports overload losses in whole batches.
func (b *Batcher) Dropped() uint64 { b.mu.Lock(); defer b.mu.Unlock(); return b.dropped }
