package paired

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MissionSquad/keensoc/internal/batcher"
	"github.com/MissionSquad/keensoc/internal/config"
	"github.com/MissionSquad/keensoc/internal/filter"
	"github.com/MissionSquad/keensoc/internal/otlp"
	"github.com/MissionSquad/keensoc/internal/store"
)

const yaml = `version: "1.0"
service_name: auth
filtering:
  include_conditions: ['severity_number >= 17']
extraction:
  fields:
    severity_number: severity_number
    source_ip: 'attributes["client.address"]'
    event_type: body
`

func TestProtocolReplayAndScope(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	ctx := context.Background()
	token := "ksg_" + strings.Repeat("a", 64)
	requests := make(chan []byte, 30)
	replies := make(chan string, 30)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ksg_") {
			t.Error("bad request headers")
		}
		payload, _ := io.ReadAll(r.Body)
		requests <- payload
		switch r.URL.Path {
		case "/v1/edge/heartbeat":
			fmt.Fprint(w, <-replies)
		case "/v1/edge/samples", "/v1/edge/batches":
			reply := <-replies
			if reply == "retry" {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(202)
			fmt.Fprint(w, reply)
		default:
			t.Error(r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	cfg := config.Config{EdgeURL: server.URL, GatewayToken: token, SampleMaxEvents: 10, SampleWindow: time.Hour}
	path := filepath.Join(t.TempDir(), "edge.db")
	database := func() *sql.DB {
		db, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	db := database()
	engine, _ := filter.New()
	connect := func() (*Client, error) { return open(ctx, cfg, db, engine, &otlp.Metrics{}, server.Client().Transport) }
	const first = `{"success":true,"gatewayId":"A","updatedConfigs":[],"commands":[]}`
	const receipt = `{"success":true,"receiptId":"r","status":"queued"}`
	failure := `{"success":true,"gatewayId":"A","lastFailure":{"receiptId":"failed123","kind":"samples","service":"auth","code":"OUTPUT_LIMIT","at":1}}`
	replies <- failure
	c, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	<-requests
	event := otlp.Event{ServiceName: "auth", SignalType: "log", SeverityNumber: 17, Body: "sensitive", Attributes: map[string]any{"token": "sensitive", "client.address": "192.0.2.2", "user.id": map[string]any{"info": "sensitive"}}, ResourceAttrs: map[string]any{"authorization": "sensitive"}}
	replies <- failure
	if err := c.heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	<-requests
	if strings.Count(logs.String(), "edge workflow failed") != 1 || !strings.Contains(logs.String(), "OUTPUT_LIMIT") {
		t.Fatal("missing or duplicate failure log")
	}
	c.Observe(event, false)
	c.Close()
	replies <- "retry"
	if err := c.deliver(ctx); err != nil {
		t.Fatal(err)
	}
	original := string(<-requests)
	if strings.Contains(original, "sensitive") || !strings.Contains(original, "192.0.2.2") || !strings.Contains(original, "sample_events") {
		t.Fatal(original)
	}
	db.Close()
	db = database()
	replies <- first
	c, err = connect()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	<-requests
	if _, err := db.Exec("UPDATE edge_outbox SET retry_at=0"); err != nil {
		t.Fatal(err)
	}
	replies <- receipt
	if err := c.deliver(ctx); err != nil {
		t.Fatal(err)
	}
	if string(<-requests) != original {
		t.Fatal("retry changed payload")
	}
	if err := c.deliver(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	bad := strings.Replace(yaml, "severity_number >= 17", "severity_number >= secret_operand", 1)
	candidates, _ := json.Marshal(map[string]any{"gatewayId": "A", "success": true, "candidateConfigs": []revision{
		{nil, "auth", "PENDING_APPROVAL", 2, digest(bad), bad},
		{[]otlp.Event{{ServiceName: "auth", SeverityNumber: 17, Attributes: map[string]any{"client.address": "203.0.113.1"}, ResourceAttrs: map[string]any{}}, {ServiceName: "other"}}, "auth", "PENDING_APPROVAL", 3, digest(yaml), yaml},
	}})
	replies <- string(candidates)
	if err := c.heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if len(c.validations) != 2 || c.validations[1].Simulation == nil {
		t.Fatal("missing simulation")
	}
	simulation := c.validations[1].Simulation
	if simulation.Evaluated != 2 || len(simulation.Matched) != 1 || simulation.Matched[0] != 0 || len(simulation.Errors) != 1 || simulation.Errors[0] != 1 {
		t.Fatalf("invalid simulation: %+v", simulation)
	}
	if strings.Contains(c.validations[0].Error, "secret_operand") || !strings.Contains(c.validations[0].Error, "include_conditions[0]") {
		t.Fatal("compile error must identify field without exposing literals")
	}

	<-requests
	if engine.Lookup("auth") != nil {
		t.Fatal("candidate activated before approval")
	}
	response := map[string]any{"success": true, "gatewayId": "A", "updatedConfigs": []any{map[string]any{"mode": "ACTIVE", "serviceName": "auth", "revision": 4, "digest": digest(yaml), "yamlConfig": yaml}}}
	raw, _ := json.Marshal(response)
	replies <- string(raw)
	if err := c.heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	proof := string(<-requests)
	if strings.Contains(proof, "secret_operand") || !strings.Contains(proof, `"valid":false`) || !strings.Contains(proof, `"valid":true`) || !strings.Contains(proof, digest(yaml)) {
		t.Fatal(proof)
	}
	rule := engine.Lookup("auth")
	if rule == nil {
		t.Fatal("missing active config")
	}
	for _, r := range []revision{{nil, "auth", "ACTIVE", 3, digest(yaml), yaml}, {nil, "auth", "ACTIVE", 4, digest(yaml + "\n"), yaml + "\n"}, {nil, "auth", "ACTIVE", 5, "bad", yaml}, {nil, "auth", "PENDING_APPROVAL", 5, digest(yaml), yaml}, {nil, "wrong", "ACTIVE", 5, digest(yaml), yaml}, {nil, "auth", "ACTIVE", 5, digest("bad"), "bad"}} {
		if c.apply(ctx, r) == nil || engine.Lookup("auth") != rule {
			t.Fatal("invalid update applied", r)
		}
	}
	fields, err := rule.Evaluate(Sanitize(event))
	if err != nil {
		t.Fatal(err)
	}
	fields["password"] = "sensitive"
	if err := c.Batch(ctx, batcher.Payload{Service: "auth", EventCount: 1, Events: []map[string]any{fields}}); err != nil {
		t.Fatal(err)
	}
	replies <- receipt
	if err := c.deliver(ctx); err != nil {
		t.Fatal(err)
	}
	batch := string(<-requests)
	if strings.Contains(batch, "sensitive") || !strings.Contains(batch, "192.0.2.2") || strings.Contains(batch, "message") {
		t.Fatal(batch)
	}
	c.Evaluated("auth", true)
	c.Evaluated("auth", false)
	replies <- `{}`
	if err := c.heartbeat(ctx); err == nil {
		t.Fatal("accepted invalid heartbeat")
	}
	var failed map[string]any
	if err := json.Unmarshal(<-requests, &failed); err != nil {
		t.Fatal(err)
	}
	replies <- `{"success":true,"gatewayId":"A","commands":[{"id":"cmd1","type":"relearn","serviceName":"auth"}]}`
	if err := c.heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	ack := string(<-requests)
	var retry map[string]any
	if err := json.Unmarshal([]byte(ack), &retry); err != nil || retry["counterWindowId"] == nil || retry["counterWindowId"] != failed["counterWindowId"] {
		t.Fatal("lost counter window on retry")
	}
	if !strings.Contains(ack, `"auth":{"evaluated":2,"dropped":1}`) || !strings.Contains(ack, `"auth":4`) || !strings.Contains(ack, `"batchesDispatchedLastHour":1`) {
		t.Fatal(ack)
	}
	c.Observe(event, true)
	c.Close()
	if engine.Lookup("auth") != rule {
		t.Fatal("relearn replaced active rule")
	}
	replies <- first
	if err := c.heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if sent := string(<-requests); !strings.Contains(sent, "cmd1") || !strings.Contains(sent, `"serviceCounters":{}`) {
		t.Fatal("missing command acknowledgement")
	}
	for _, label := range []string{"edge heartbeat", "learning sample queued", "edge submission accepted", "candidate validated", "candidate rejected", "approved rule applied", "relearning requested"} {
		if !strings.Contains(logs.String(), label) {
			t.Errorf("missing log %s", label)
		}
	}
	for _, sensitive := range []string{token, "secret_operand", "sensitive", "192.0.2.2", "severity_number >= 17"} {
		if strings.Contains(logs.String(), sensitive) {
			t.Fatal("sensitive data exposed in operational logs")
		}
	}
	cfg.GatewayToken = "ksg_" + strings.Repeat("b", 64)
	replies <- `{"success":true,"gatewayId":"B"}`
	if _, err := connect(); !errors.Is(err, denied) {
		t.Fatal("cross workspace reuse", err)
	}
	if strings.Contains(string(<-requests), `"auth"`) {
		t.Fatal("sent old scope with unverified token")
	}
	replies <- first
	replies <- first
	rotated, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	rotated.Close()
	cfg.EdgeURL = ""
	if _, err := connect(); err == nil {
		t.Fatal("paired to standalone downgrade")
	}
}
