package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MissionSquad/ai-security-gateway/internal/config"
	"github.com/MissionSquad/ai-security-gateway/internal/filter"
	"github.com/MissionSquad/ai-security-gateway/internal/store"
)

func TestLearningThroughTriageAndRestart(t *testing.T) {
	learned := make(chan string, 1)
	sent := make(chan string, 1)
	msq := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/v1/core/workflow-runs":
			var req map[string]string
			if json.Unmarshal(raw, &req) != nil || req["workflowId"] != "architect" || req["callback_url"] != "https://gateway.example.com/callbacks/learning" || r.Header.Get("x-api-key") != "api" {
				t.Error("bad workflow request")
			}
			learned <- req["dataPayload"]
			w.WriteHeader(202)
			io.WriteString(w, `{"success":true,"runId":"learn","callback_secret":"per-run"}`)
		case "/webhooks/trigger/triage":
			if r.Header.Get("X-Hub-Signature-256") != signature(raw, "trigger") {
				t.Error("bad outbound signature")
			}
			sent <- string(raw)
			w.WriteHeader(202)
			io.WriteString(w, `{"success":true,"accepted":true,"executionId":"exec","runId":"triage"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer msq.Close()
	cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "gateway.db"), MSQBaseURL: msq.URL, PublicCallbackBaseURL: "https://gateway.example.com", LearningWorkflowID: "architect", TriageWebhookID: "triage", APIKey: "api", TriageWebhookSecret: "trigger", TriageCallbackSecret: "verdict", SampleMaxEvents: 1, SampleWindow: time.Hour}
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	engine, err := filter.New()
	if err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	internal, external := listen(), listen()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, db, engine, internal, external) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	post := func(l net.Listener, path, body, secret string) int {
		req, err := http.NewRequest("POST", "http://"+l.Addr().String()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if secret != "" {
			req.Header.Set("X-MissionSquad-Signature", signature([]byte(body), secret))
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	log := `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"api"}}]},"scopeLogs":[{"logRecords":[{"severityNumber":17,"body":{"stringValue":"denied"},"attributes":[{"key":"token","value":{"stringValue":"private-value"}}]}]}]}]}`
	if got := post(external, "/v1/logs", log, ""); got != 404 {
		t.Fatal(got)
	}
	if got := post(internal, "/v1/logs", log, ""); got != 200 {
		t.Fatal(got)
	}
	receive := func(ch chan string) string {
		select {
		case v := <-ch:
			return v
		case <-time.After(5 * time.Second):
			t.Fatal("delivery timed out")
			return ""
		}
	}
	sample := receive(learned)
	if strings.Contains(sample, "private-value") || !strings.Contains(sample, "[REDACTED]") {
		t.Fatalf("sample redaction failed")
	}
	raw := `version: "1.0"
service_name: api
filtering:
  include_conditions: ['signal_type == "log" && severity_number >= 17']
extraction:
  fields:
    message: body
routing:
  max_batch_size: 1
`
	body, _ := json.Marshal(map[string]string{"eventId": "config", "kind": "workflow", "runId": "learn", "status": "completed", "result": raw})
	deadline := time.Now().Add(5 * time.Second)
	for {
		code := post(external, "/callbacks/learning", string(body), "per-run")
		if code == 200 {
			break
		}
		if code != 404 || time.Now().After(deadline) {
			t.Fatal(code)
		}
		time.Sleep(time.Millisecond * 10)
	}
	if got := post(internal, "/v1/logs", log, ""); got != 200 {
		t.Fatal(got)
	}
	var payload struct {
		Service    string
		EventCount int `json:"event_count"`
		Events     []map[string]string
	}
	if err := json.Unmarshal([]byte(receive(sent)), &payload); err != nil || payload.Service != "api" || payload.EventCount != 1 || len(payload.Events) != 1 || len(payload.Events[0]) != 1 || payload.Events[0]["message"] != "denied" {
		t.Fatalf("unexpected extracted batch %+v, %v", payload, err)
	}
	verdict := `{"eventId":"verdict","kind":"workflow","runId":"triage","executionId":"exec","status":"completed","result":"investigate"}`
	for range 2 {
		if code := post(external, "/callbacks/triage", verdict, "verdict"); code != 200 {
			t.Fatal(code)
		}
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM processed_callbacks").Scan(&count); err != nil || count != 2 {
		t.Fatal(count, err)
	}
	reopened, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	fresh, err := filter.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := loadRules(reopened, fresh); err != nil || fresh.Lookup("api") == nil {
		t.Fatal("persisted rule unavailable", err)
	}
}
func signature(b []byte, key string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(b)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
