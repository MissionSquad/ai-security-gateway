// Package sampler gathers bounded, redacted examples for asynchronous learning.
package sampler

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/MissionSquad/ai-security-gateway/internal/otlp"
)

type bucket struct {
	events     []otlp.Event
	timer      *time.Timer
	busy       bool
	done       bool
	generation uint64
}
type Sampler struct {
	db       *sql.DB
	start    func(context.Context, string, string) error
	max      int
	window   time.Duration
	mu       sync.Mutex
	services map[string]*bucket
	closed   bool
	wg       sync.WaitGroup
	ctx      context.Context
	cancel   context.CancelFunc
}

func New(db *sql.DB, start func(context.Context, string, string) error, max int, window time.Duration) *Sampler {
	if max < 1 {
		max = 20
	}
	if window <= 0 {
		window = time.Minute
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Sampler{db: db, start: start, max: max, window: window, services: map[string]*bucket{}, ctx: ctx, cancel: cancel}
}
func (s *Sampler) Add(e otlp.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	b := s.services[e.ServiceName]
	if b == nil {
		if s.db != nil {
			if _, err := s.db.ExecContext(s.ctx, "INSERT OR IGNORE INTO service_configs (service_name, status, yaml_config, version, updated_at) VALUES (?, 'LEARNING', '', 0, ?)", e.ServiceName, time.Now().Unix()); err != nil {
				slog.Error("initialize learning service", "service", e.ServiceName, "error", err)
				return
			}
		}
		b = &bucket{}
		s.services[e.ServiceName] = b
	}
	if b.busy {
		return
	}
	if b.done {
		if s.db == nil {
			return
		}
		var status string
		err := s.db.QueryRowContext(s.ctx, "SELECT status FROM service_configs WHERE service_name = ?", e.ServiceName).Scan(&status)
		if err != nil && err != sql.ErrNoRows {
			return
		}
		if strings.EqualFold(status, "ACTIVE") {
			return
		}
		var count int
		if err := s.db.QueryRowContext(s.ctx, "SELECT COUNT(*) FROM learning_runs WHERE service_name = ? AND UPPER(status) IN ('QUEUED', 'RUNNING')", e.ServiceName).Scan(&count); err != nil || count > 0 {
			return
		}
		b.done = false
	}
	if len(b.events) < s.max {
		e.Attributes = redactMap(e.Attributes)
		e.ResourceAttrs = redactMap(e.ResourceAttrs)
		var structured any
		if json.Unmarshal([]byte(e.Body), &structured) == nil {
			if data, err := json.Marshal(redact(structured)); err == nil {
				e.Body = string(data)
			}
		}
		b.events = append(b.events, e)
	}
	if b.timer == nil {
		b.generation++
		generation := b.generation
		b.timer = time.AfterFunc(s.window, func() { s.flush(e.ServiceName, b, generation) })
	}
	if len(b.events) >= s.max {
		s.launch(e.ServiceName, b)
	}
}

// flush ignores callbacks belonging to an already stopped or replaced timer.
func (s *Sampler) flush(service string, b *bucket, generation uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed && !b.busy && !b.done && b.generation == generation {
		s.launch(service, b)
	}
}

// launch is called while mu is held, ensuring Close cannot race a WaitGroup Add.
func (s *Sampler) launch(service string, b *bucket) {
	b.generation++
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	if len(b.events) == 0 {
		return
	}
	b.busy = true
	events := b.events
	b.events = nil
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		success := s.trigger(service, events)
		s.mu.Lock()
		defer s.mu.Unlock()
		b.busy = false
		b.done = success
	}()
}
func (s *Sampler) trigger(service string, events []otlp.Event) bool {
	if s.db != nil {
		var status string
		err := s.db.QueryRowContext(s.ctx, "SELECT status FROM service_configs WHERE service_name = ?", service).Scan(&status)
		if err != nil && err != sql.ErrNoRows {
			return false
		}
		if strings.EqualFold(status, "ACTIVE") {
			return true
		}
		var count int
		if err = s.db.QueryRowContext(s.ctx, "SELECT COUNT(*) FROM learning_runs WHERE service_name = ? AND UPPER(status) IN ('QUEUED', 'RUNNING')", service).Scan(&count); err != nil {
			return false
		}
		if count > 0 {
			return true
		}
	}
	payload, err := json.Marshal(struct {
		Service string       `json:"service"`
		Events  []otlp.Event `json:"sample_events"`
	}{service, events})
	if err != nil || s.start == nil {
		return false
	}
	if err := s.start(s.ctx, service, string(payload)); err != nil {
		slog.Error("start learning failed", "service", service, "error", err)
		return false
	}
	return true
}
func (s *Sampler) Close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.cancel()
		for _, b := range s.services {
			if b.timer != nil {
				b.timer.Stop()
			}
		}
	}
	s.mu.Unlock()
	s.wg.Wait()
}
func redactMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if secret(k) {
			out[k] = "[REDACTED]"
		} else {
			out[k] = redact(v)
		}
	}
	return out
}
func secret(k string) bool {
	k = strings.ToLower(k)
	for _, s := range []string{"authorization", "password", "passwd", "secret", "token", "api_key", "api-key", "apikey", "cookie", "credential", "credit_card", "credit-card"} {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}
func redact(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return redactMap(x)
	case []any:
		r := make([]any, len(x))
		for i, v := range x {
			r[i] = redact(v)
		}
		return r
	case []byte:
		return append([]byte(nil), x...)
	default:
		return v
	}
}

// Reset begins a fresh generation after a control-plane relearn command.
func (s *Sampler) Reset(service string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.services[service]; b != nil {
		b.generation++
		if b.timer != nil {
			b.timer.Stop()
		}
		delete(s.services, service)
	}
}

// Drain persists partial samples during graceful paired shutdown, before
// cancelling the local persistence context. No remote call is made here.
func (s *Sampler) Drain() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		for name, b := range s.services {
			if !b.busy && !b.done {
				s.launch(name, b)
			}
		}
	}
	s.mu.Unlock()
	s.wg.Wait()
	s.cancel()
}
