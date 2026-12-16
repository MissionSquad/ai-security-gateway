package otlp

import (
	"bytes"
	"net/http/httptest"
	"testing"
)

const benchmarkLog = `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"42","body":{"stringValue":"message"}}]}]}]}`

func TestQueueMetrics(t *testing.T) {
	m := &Metrics{}
	accepted := true
	h := NewReceiverWithMetrics(func(Event) bool { return accepted }, m)
	send := func(body string) int {
		r := httptest.NewRequest("POST", "/v1/logs", bytes.NewBufferString(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if send(benchmarkLog) != 200 {
		t.Fatal("accepted request failed")
	}
	accepted = false
	if send(benchmarkLog) != 200 {
		t.Fatal("queue loss changed response contract")
	}
	if send("{") != 400 {
		t.Fatal("corruption accepted")
	}
	got := m.Snapshot()
	if got != (Snapshot{RawEvents: 2, QueuedEvents: 1, QueueLost: 1}) {
		t.Fatalf("counters: %+v", got)
	}
}

// BenchmarkReceiverJSON measures normalization and queue handoff without a model,
// exporter, database or network. It does not establish end-to-end KS-E08 claims.
func BenchmarkReceiverJSON(b *testing.B) {
	h := NewReceiverWithMetrics(func(Event) bool { return true }, &Metrics{})
	b.ReportAllocs()
	b.SetBytes(int64(len(benchmarkLog)))
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest("POST", "/v1/logs", bytes.NewBufferString(benchmarkLog))
		r.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
}
