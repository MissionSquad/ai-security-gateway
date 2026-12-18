package paired

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MissionSquad/keensoc/internal/filter"
	"github.com/MissionSquad/keensoc/internal/otlp"
)

// Opt in because this check uses the locally installed Docker daemon and Collector image.
func TestCollectorLearningSimulation(t *testing.T) {
	if os.Getenv("KEENSOC_COLLECTOR_TEST") != "1" {
		t.Skip("set KEENSOC_COLLECTOR_TEST=1 to use local Collector")
	}
	events := make(chan otlp.Event, 2)
	receiver := httptest.NewServer(otlp.NewReceiver(func(e otlp.Event) bool { events <- e; return true }))
	defer receiver.Close()
	cfg := fmt.Sprintf("receivers:\n  otlp:\n    protocols:\n      http:\n        endpoint: 0.0.0.0:4318\nexporters:\n  otlphttp:\n    endpoint: %s\n    encoding: json\n    compression: gzip\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [otlphttp]\n", strings.Replace(receiver.URL, "127.0.0.1", "host.docker.internal", 1))
	file := filepath.Join(t.TempDir(), "collector.yaml")
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("keensoc-simulation-%d", os.Getpid())
	output, err := exec.Command("docker", "run", "-d", "--name", name, "-p", "127.0.0.1::4318", "-v", file+":/etc/otelcol-contrib/config.yaml:ro", "otel/opentelemetry-collector-contrib:0.146.0").CombinedOutput()
	if err != nil {
		t.Fatalf("collector: %s %v", output, err)
	}
	defer exec.Command("docker", "rm", "-f", name).Run()
	port, err := exec.Command("docker", "port", name, "4318/tcp").Output()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "http://" + strings.TrimSpace(string(port)) + "/v1/logs"
	body := []byte(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"auth"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1800000000000000000","severityNumber":17,"body":{"stringValue":"test"},"attributes":[{"key":"client.address","value":{"stringValue":"203.0.113.1"}}]}]}]}]}`)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for {
		req, _ := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		response, failure := http.DefaultClient.Do(req)
		if failure == nil {
			response.Body.Close()
			if response.StatusCode == 200 {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("collector did not become ready")
		case <-time.After(100 * time.Millisecond):
		}
	}
	var event otlp.Event
	select {
	case event = <-events:
	case <-ctx.Done():
		t.Fatal("collector did not forward OTLP")
	}
	if event.TimestampNano != 1800000000000000000 || event.ServiceName != "auth" {
		t.Fatalf("invalid normalized event: %+v", event)
	}
	engine, _ := filter.New()
	candidate, err := engine.CompileAndValidate(yaml)
	if err != nil {
		t.Fatal(err)
	}
	fields, reason, err := candidate.EvaluateDetailed(event)
	if err != nil || fields == nil || reason != "include_conditions[0]" {
		t.Fatalf("simulation %v %s %v", fields, reason, err)
	}
	if engine.Lookup("auth") != nil {
		t.Fatal("candidate activated during simulation")
	}
	engine.Install(candidate)
	fields, err = engine.Lookup("auth").Evaluate(event)
	if err != nil || fields["source_ip"] != "203.0.113.1" {
		t.Fatal("approved rule did not extract telemetry")
	}
}
