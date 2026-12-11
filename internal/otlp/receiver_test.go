package otlp

import (
	"bytes"
	"compress/gzip"
	"fmt"
	logs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	traces "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	logpb "go.opentelemetry.io/proto/otlp/logs/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"net/http/httptest"
	"testing"
)

func TestReceiverJSONGzip(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		data := []byte(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"123","severityNumber":17,"body":{"stringValue":"hello"},"attributes":[{"key":"nested","value":{"kvlistValue":{"values":[{"key":"ok","value":{"boolValue":true}}]}}}]}]}]}]}`)
		if compressed {
			var b bytes.Buffer
			w := gzip.NewWriter(&b)
			w.Write(data)
			w.Close()
			data = b.Bytes()
		}
		var got []Event
		h := NewReceiver(func(e Event) bool { got = append(got, e); return false })
		r := httptest.NewRequest("POST", "/v1/logs", bytes.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		if compressed {
			r.Header.Set("Content-Encoding", "gzip")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || w.Body.String() != "{}" {
			t.Fatalf("response %d %s", w.Code, w.Body.String())
		}
		if len(got) != 1 || got[0].SignalType != "log" || got[0].ServiceName != "svc" || got[0].TimestampNano != 123 || got[0].Attributes["nested"].(map[string]any)["ok"] != true {
			t.Fatalf("events: %#v", got)
		}
	}
}
func TestReceiverProtobufAndInvalid(t *testing.T) {
	p, _ := proto.Marshal(&logs.ExportLogsServiceRequest{ResourceLogs: []*logpb.ResourceLogs{{Resource: &resource.Resource{}, ScopeLogs: []*logpb.ScopeLogs{{LogRecords: []*logpb.LogRecord{{Body: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: 42}}}}}}}}})
	var got Event
	h := NewReceiver(func(e Event) bool { got = e; return true })
	r := httptest.NewRequest("POST", "/v1/logs", bytes.NewReader(p))
	r.Header.Set("Content-Type", "application/x-protobuf")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || got.ServiceName != "unknown" || got.Body != "42" {
		t.Fatalf("%d %#v", w.Code, got)
	}
	r = httptest.NewRequest("POST", "/v1/traces", bytes.NewBufferString("{"))
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
}

func TestTraceNormalization(t *testing.T) {
	payload := `{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"failed operation","startTimeUnixNano":"100","status":{"code":2}},{"name":"ok","startTimeUnixNano":"101"}]}]}]}`
	var got []Event
	h := NewReceiver(func(e Event) bool { got = append(got, e); return true })
	r := httptest.NewRequest("POST", "/v1/traces", bytes.NewBufferString(payload))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || len(got) != 2 {
		t.Fatalf("%d %#v", w.Code, got)
	}
	if got[0].SignalType != "trace" || got[0].SeverityNumber != 17 || got[1].SeverityNumber != 9 || got[0].Body != "failed operation" || got[0].TimestampNano != 100 {
		t.Fatal(got)
	}
}

func TestTransportMatrix(t *testing.T) {
	inputs := []struct {
		path, json string
		message    proto.Message
		signal     string
	}{
		{"/v1/logs", `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"42","body":{"stringValue":"message"}}]}]}]}`, &logs.ExportLogsServiceRequest{}, "log"},
		{"/v1/traces", `{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"operation","startTimeUnixNano":"42"}]}]}]}`, &traces.ExportTraceServiceRequest{}, "trace"},
	}
	for _, input := range inputs {
		for _, format := range []string{"json", "protobuf"} {
			for _, compressed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/gzip=%t", input.signal, format, compressed), func(t *testing.T) {
					data := []byte(input.json)
					contentType := "application/json"
					if format == "protobuf" {
						if err := protojson.Unmarshal(data, input.message); err != nil {
							t.Fatal(err)
						}
						var err error
						data, err = proto.Marshal(input.message)
						if err != nil {
							t.Fatal(err)
						}
						contentType = "application/x-protobuf"
					}
					if compressed {
						var buf bytes.Buffer
						gz := gzip.NewWriter(&buf)
						if _, err := gz.Write(data); err != nil {
							t.Fatal(err)
						}
						if err := gz.Close(); err != nil {
							t.Fatal(err)
						}
						data = buf.Bytes()
					}
					var got []Event
					h := NewReceiver(func(e Event) bool { got = append(got, e); return true })
					r := httptest.NewRequest("POST", input.path, bytes.NewReader(data))
					r.Header.Set("Content-Type", contentType)
					if compressed {
						r.Header.Set("Content-Encoding", "gzip")
					}
					w := httptest.NewRecorder()
					h.ServeHTTP(w, r)
					if w.Code != 200 || w.Body.String() != "{}" || len(got) != 1 {
						t.Fatalf("status=%d body=%s events=%#v", w.Code, w.Body.String(), got)
					}
					if got[0].SignalType != input.signal || got[0].TimestampNano != 42 || got[0].Body == "" {
						t.Fatal(got)
					}
				})
			}
		}
	}
}
