package batcher

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestSizeWindowAndShutdown(t *testing.T) {
	var mu sync.Mutex
	var got []Payload
	ch := make(chan struct{}, 10)
	b := New(func(_ context.Context, v any) error {
		mu.Lock()
		got = append(got, v.(Payload))
		mu.Unlock()
		ch <- struct{}{}
		return nil
	})
	b.Add("a", map[string]any{"n": 1}, 2, time.Hour)
	b.Add("a", map[string]any{"n": 2}, 2, time.Hour)
	b.Add("b", map[string]any{"n": 3}, 10, 5*time.Millisecond)
	for i := 0; i < 2; i++ {
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatal("batch not delivered")
		}
	}
	b.Add("c", map[string]any{}, 10, time.Hour)
	if err := b.FlushAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := b.FlushAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 3 || got[0].Service != "a" || got[0].EventCount != 2 || got[1].Service != "b" {
		t.Fatalf("bad batches: %+v", got)
	}
}
func TestDeliveryError(t *testing.T) {
	want := errors.New("delivery")
	b := New(func(context.Context, any) error { return want })
	b.Add("a", nil, 1, time.Hour)
	if !errors.Is(b.FlushAll(context.Background()), want) {
		t.Fatal("missing delivery error")
	}
}
func TestCancellation(t *testing.T) {
	b := New(func(ctx context.Context, _ any) error { <-ctx.Done(); return ctx.Err() })
	b.Add("a", nil, 1, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if !errors.Is(b.FlushAll(ctx), context.DeadlineExceeded) {
		t.Fatal("missing deadline")
	}
}

func TestQueueOverloadDoesNotBlock(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	b := New(func(context.Context, any) error { once.Do(func() { close(started) }); <-release; return nil })
	b.Add("a", nil, 1, time.Hour)
	<-started
	for i := 0; i < 140; i++ {
		b.Add("a", nil, 1, time.Hour)
	}
	if b.Dropped() == 0 {
		t.Fatal("expected visible overload")
	}
	close(release)
	if b.FlushAll(context.Background()) == nil {
		t.Fatal("expected overload error")
	}
}
