// Package otlp normalizes OTLP telemetry before handing it to a bounded queue.
package otlp

import (
	"compress/gzip"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	logs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	traces "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	trace "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const maxBody = 8 << 20

type Event struct {
	SignalType     string         `json:"signal_type"`
	ServiceName    string         `json:"service_name"`
	TimestampNano  int64          `json:"time_unix_nano"`
	SeverityNumber int32          `json:"severity_number"`
	Body           string         `json:"body"`
	Attributes     map[string]any `json:"attributes"`
	ResourceAttrs  map[string]any `json:"resource_attrs"`
}

// NewReceiver accepts OTLP HTTP export requests. emit must enqueue without blocking;
// false indicates a full queue, in which case the event is deliberately dropped.
func NewReceiver(emit func(Event) bool) http.Handler {
	return NewReceiverWithMetrics(emit, nil)
}

// NewReceiverWithMetrics preserves OTLP responses while recording bounded counters.
func NewReceiverWithMetrics(emit func(Event) bool, metrics *Metrics) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/logs" && r.URL.Path != "/v1/traces" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", 405)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		var reader io.Reader = r.Body
		if enc := r.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
			if !strings.EqualFold(enc, "gzip") {
				http.Error(w, "unsupported encoding", 415)
				return
			}
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, "invalid gzip", 400)
				return
			}
			defer gz.Close()
			reader = gz
		}
		data, err := io.ReadAll(io.LimitReader(reader, maxBody+1))
		if err != nil || len(data) > maxBody {
			http.Error(w, "invalid or oversized payload", 400)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			http.Error(w, "invalid content type", 415)
			return
		}
		var msg proto.Message
		if r.URL.Path == "/v1/logs" {
			msg = &logs.ExportLogsServiceRequest{}
		} else {
			msg = &traces.ExportTraceServiceRequest{}
		}
		switch media {
		case "application/json":
			err = protojson.Unmarshal(data, msg)
		case "application/x-protobuf":
			err = proto.Unmarshal(data, msg)
		default:
			err = errors.New("unsupported media type")
			http.Error(w, err.Error(), 415)
			return
		}
		if err != nil {
			http.Error(w, "invalid OTLP payload", 400)
			return
		}
		send := func(e Event) {
			if metrics != nil {
				metrics.raw.Add(1)
			}
			accepted := emit != nil && emit(e)
			if metrics != nil {
				if accepted {
					metrics.queued.Add(1)
				} else {
					metrics.lost.Add(1)
				}
			}
		}
		switch v := msg.(type) {
		case *logs.ExportLogsServiceRequest:
			for _, rl := range v.ResourceLogs {
				ra := attrs(rl.GetResource().GetAttributes())
				svc := service(ra)
				for _, sl := range rl.ScopeLogs {
					for _, l := range sl.LogRecords {
						ts := l.TimeUnixNano
						if ts == 0 {
							ts = l.ObservedTimeUnixNano
						}
						send(Event{"log", svc, int64(ts), int32(l.SeverityNumber), body(l.Body), attrs(l.Attributes), ra})
					}
				}
			}
		case *traces.ExportTraceServiceRequest:
			for _, rs := range v.ResourceSpans {
				ra := attrs(rs.GetResource().GetAttributes())
				svc := service(ra)
				for _, ss := range rs.ScopeSpans {
					for _, s := range ss.Spans {
						severity := int32(9)
						if s.GetStatus().GetCode() == trace.Status_STATUS_CODE_ERROR {
							severity = 17
						}
						send(Event{"trace", svc, int64(s.StartTimeUnixNano), severity, s.Name, attrs(s.Attributes), ra})
					}
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	})
}
