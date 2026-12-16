package otlp

import "sync/atomic"

// Metrics counts normalized events at the receiver boundary. It intentionally has
// no service labels, so untrusted service names cannot increase cardinality.
// QueueLost is independent of downstream CEL exclusions and decoding failures.
// Snapshot is cumulative for this process; concurrent fields may advance while read.
type Metrics struct {
	raw, queued, lost atomic.Uint64
}

type Snapshot struct {
	RawEvents    uint64 `json:"raw_events"`
	QueuedEvents uint64 `json:"queued_events"`
	QueueLost    uint64 `json:"queue_lost"`
}

func (m *Metrics) Snapshot() Snapshot {
	return Snapshot{m.raw.Load(), m.queued.Load(), m.lost.Load()}
}
