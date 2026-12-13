package sampler

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/MissionSquad/ai-security-gateway/internal/otlp"
	_ "modernc.org/sqlite"
	"strings"
	"testing"
	"time"
)

func TestSizeTriggerRedactsWithoutMutation(t *testing.T) {
	ch := make(chan string, 2)
	s := New(nil, func(_ context.Context, service, p string) error {
		if service != "svc" {
			t.Error(service)
		}
		ch <- p
		return nil
	}, 2, time.Hour)
	defer s.Close()
	attrs := map[string]any{"nested": map[string]any{"api_key": "secret"}, "safe": []any{map[string]any{"Authorization": "Bearer secret"}}}
	e := otlp.Event{ServiceName: "svc", Attributes: attrs, ResourceAttrs: map[string]any{"password": "secret"}}
	s.Add(e)
	s.Add(e)
	select {
	case p := <-ch:
		var v map[string]any
		if err := json.Unmarshal([]byte(p), &v); err != nil {
			t.Fatal(err)
		}
		events := v["sample_events"].([]any)
		if len(events) != 2 {
			t.Fatal(events)
		}
		a := events[0].(map[string]any)["attributes"].(map[string]any)
		if a["nested"].(map[string]any)["api_key"] != "[REDACTED]" {
			t.Fatal(a)
		}
	case <-time.After(time.Second):
		t.Fatal("no trigger")
	}
	if attrs["nested"].(map[string]any)["api_key"] != "secret" {
		t.Fatal("mutated input")
	}
}
func TestWindowAndClose(t *testing.T) {
	ch := make(chan string, 2)
	s := New(nil, func(_ context.Context, _, p string) error { ch <- p; return nil }, 10, 10*time.Millisecond)
	s.Add(otlp.Event{ServiceName: "svc"})
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("timer did not fire")
	}
	s.Close()
	s.Add(otlp.Event{ServiceName: "new"})
	select {
	case <-ch:
		t.Fatal("triggered after Close")
	case <-time.After(30 * time.Millisecond):
	}
}

func TestCloseWaitsForInFlight(t *testing.T) {
	entered := make(chan struct{})
	exited := make(chan struct{})
	s := New(nil, func(ctx context.Context, _, _ string) error {
		close(entered)
		<-ctx.Done()
		close(exited)
		return ctx.Err()
	}, 1, time.Hour)
	s.Add(otlp.Event{ServiceName: "svc"})
	<-entered
	s.Close()
	select {
	case <-exited:
	default:
		t.Fatal("Close did not join callback")
	}
}

func TestLearningInsertAndStructuredBody(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{"CREATE TABLE service_configs(service_name TEXT PRIMARY KEY,status TEXT,yaml_config TEXT,version INTEGER,updated_at INTEGER)", "CREATE TABLE learning_runs(service_name TEXT,status TEXT)"} {
		if _, err = db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ch := make(chan string, 1)
	s := New(db, func(_ context.Context, _, p string) error { ch <- p; return nil }, 1, time.Hour)
	defer s.Close()
	s.Add(otlp.Event{ServiceName: "new", Body: `{"credit_card":"1234","nested":{"token":"secret"}}`})
	var stamp int64
	if err = db.QueryRow("SELECT updated_at FROM service_configs WHERE service_name='new'").Scan(&stamp); err != nil || stamp < 1 {
		t.Fatalf("timestamp %d %v", stamp, err)
	}
	var status string
	if err = db.QueryRow("SELECT status FROM service_configs WHERE service_name='new'").Scan(&status); err != nil || status != "LEARNING" {
		t.Fatalf("%s %v", status, err)
	}
	select {
	case p := <-ch:
		if strings.Contains(p, "1234") || strings.Contains(p, "secret") {
			t.Fatal(p)
		}
	case <-time.After(time.Second):
		t.Fatal("no trigger")
	}
}

func TestStaleTimerCannotFlushNewSample(t *testing.T) {
	ch := make(chan string, 1)
	s := New(nil, func(_ context.Context, _, p string) error { ch <- p; return nil }, 10, time.Hour)
	defer s.Close()
	s.Add(otlp.Event{ServiceName: "svc"})
	s.mu.Lock()
	b := s.services["svc"]
	stale := b.generation
	b.timer.Stop()
	b.timer = nil
	b.generation++
	b.events = nil
	s.mu.Unlock()
	s.Add(otlp.Event{ServiceName: "svc", Body: "new sample"})
	s.flush("svc", b, stale)
	select {
	case <-ch:
		t.Fatal("stale timer flushed new sample")
	default:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(b.events) != 1 || b.busy {
		t.Fatal("new sample consumed")
	}
}

// Exercise a stale timer racing size dispatch and inspect the serialized egress,
// including credentials nested in resource attributes rather than only log fields.
func TestSizeTimerRaceRedactsSerializedResources(t *testing.T) {
	payloads := make(chan string, 4)
	s := New(nil, func(_ context.Context, _, p string) error { payloads <- p; return nil }, 2, time.Hour)
	defer s.Close()
	event := otlp.Event{ServiceName: "svc", Attributes: map[string]any{"nested": []any{map[string]any{"password": "ATTR_MARKER"}}}, ResourceAttrs: map[string]any{"nested": map[string]any{"token": "RESOURCE_MARKER"}}, Body: `{"nested":{"api_key":"BODY_MARKER"}}`}
	s.Add(event)
	s.mu.Lock()
	bucket := s.services["svc"]
	generation := bucket.generation
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.flush("svc", bucket, generation); close(done) }()
	s.Add(event)
	<-done
	select {
	case p := <-payloads:
		for _, marker := range []string{"ATTR_MARKER", "RESOURCE_MARKER", "BODY_MARKER"} {
			if strings.Contains(p, marker) {
				t.Fatalf("credential escaped: %s", marker)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("missing learning dispatch")
	}
	s.Close()
	select {
	case <-payloads:
		t.Fatal("duplicate learning generation")
	default:
	}
}
