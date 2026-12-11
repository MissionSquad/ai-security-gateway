package filter

import (
	"github.com/MissionSquad/ai-security-gateway/internal/otlp"
	"testing"
	"time"
)

const sample = `version: "1.0"
service_name: api
filtering:
  include_conditions:
    - 'severity_number >= 17'
    - 'has(attributes["suspicious"])'
  exclude_conditions:
    - 'body == "health"'
extraction:
  fields:
    message: body
    service: service_name
`

func TestCompileEvaluateAndInstall(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.CompileAndValidate(sample)
	if err != nil {
		t.Fatal(err)
	}
	if r.Window != 15*time.Second || r.BatchSize != 25 {
		t.Fatal("incorrect defaults")
	}
	e.Install(r)
	if e.Lookup("api") != r {
		t.Fatal("rule not installed")
	}
	cases := []struct {
		ev   otlp.Event
		keep bool
	}{{otlp.Event{SeverityNumber: 17, Body: "attack"}, true}, {otlp.Event{Attributes: map[string]any{"suspicious": false}}, true}, {otlp.Event{SeverityNumber: 17, Body: "health"}, false}, {otlp.Event{Body: "normal"}, false}}
	for _, c := range cases {
		v, err := r.Evaluate(c.ev)
		if err != nil {
			t.Fatal(err)
		}
		if (v != nil) != c.keep {
			t.Fatalf("event %+v result %v", c.ev, v)
		}
		if v != nil && v["message"] != c.ev.Body {
			t.Fatal(v)
		}
	}
}
func TestRejectInvalidRules(t *testing.T) {
	e, _ := New()
	for _, src := range []string{`version: "2.0"`, "version: '1.0'\nservice_name: api\nfiltering:\n include_conditions: ['body + 1']", "version: '1.0'\nservice_name: api\nrouting:\n max_batch_size: 0", "version: '1.0'\nservice_name: api\nunknown: value"} {
		if _, err := e.CompileAndValidate(src); err == nil {
			t.Fatalf("accepted %s", src)
		}
	}
}

func TestExtractionPreservesIntegersAndJSONContainers(t *testing.T) {
	e, _ := New()
	r, err := e.CompileAndValidate(`version: '1.0'
service_name: api
filtering:
 include_conditions: ['true']
extraction:
 fields:
  timestamp: time_unix_nano
  nested: '{"values": [time_unix_nano, null, true]}'
`)
	if err != nil {
		t.Fatal(err)
	}
	const timestamp int64 = 1789000000000000001
	got, err := r.Evaluate(otlp.Event{TimestampNano: timestamp, Body: ""})
	if err != nil {
		t.Fatal(err)
	}
	if got["timestamp"] != timestamp {
		t.Fatalf("rounded timestamp %#v", got)
	}
	nested := got["nested"].(map[string]any)["values"].([]any)
	if nested[0] != timestamp || nested[1] != nil {
		t.Fatal(nested)
	}
}
func TestExcludesFirstAndEmptyIncludeDrops(t *testing.T) {
	e, _ := New()
	for _, src := range []string{`version: '1.0'
service_name: api`, `version: '1.0'
service_name: api
filtering:
 exclude_conditions: ['true']
 include_conditions: ['attributes["missing"] == true']`} {
		r, err := e.CompileAndValidate(src)
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.Evaluate(otlp.Event{Body: ""})
		if err != nil || got != nil {
			t.Fatalf("got %v error %v", got, err)
		}
	}
}
