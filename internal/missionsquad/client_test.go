package missionsquad

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/MissionSquad/ai-security-gateway/internal/config"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestTriageSignatureAndAcceptance(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte("secret"))
		mac.Write(raw)
		if r.Header.Get("X-Hub-Signature-256") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			t.Error("invalid signature")
		}
		if r.URL.Path != "/webhooks/trigger/triage" {
			t.Error(r.URL.Path)
		}
		w.WriteHeader(202)
		io.WriteString(w, `{"success":true,"accepted":true,"executionId":"exec-1"}`)
	})
	c := New(config.Config{MSQBaseURL: "https://msq.example", TriageWebhookID: "triage", TriageWebhookSecret: "secret"}, nil)
	c.http.Transport = testTransport{handler}
	if err := c.TriggerTriageWebhook(context.Background(), map[string]any{"message": "hello"}); err != nil {
		t.Fatal(err)
	}
}
func TestRejectIncompleteTriage(t *testing.T) {
	for _, body := range []string{`{"success":true,"accepted":false,"executionId":"x"}`, `{"success":true,"accepted":true}`, `{"success":false,"accepted":true,"executionId":"x"}`, `bad json`} {
		t.Run(body, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(202); io.WriteString(w, body) })
			c := New(config.Config{MSQBaseURL: "https://msq.example"}, nil)
			c.http.Transport = testTransport{handler}
			if c.TriggerTriageWebhook(context.Background(), nil) == nil {
				t.Fatal("expected error")
			}
		})
	}
}

type testTransport struct{ handler http.Handler }

func (t testTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	t.handler.ServeHTTP(w, r)
	return w.Result(), nil
}

func TestLearningRequestAndPersistence(t *testing.T) {
	registerLearning.Do(func() { sql.Register("learning-client-test", learningDriver{}) })
	db, err := sql.Open("learning-client-test", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c := New(config.Config{MSQBaseURL: "https://msq.example", PublicCallbackBaseURL: "https://gateway.example/", APIKey: "key", LearningWorkflowID: "workflow"}, db)
	c.http.Transport = testTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/core/workflow-runs" || r.Header.Get("x-api-key") != "key" {
			t.Error("invalid endpoint/auth")
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body["workflowId"] != "workflow" || body["callback_url"] != "https://gateway.example/callbacks/learning" || body["dataPayload"] != `{"events":[]}` {
			t.Errorf("bad request: %+v", body)
		}
		w.WriteHeader(202)
		io.WriteString(w, `{"success":true,"runId":"run","callback_secret":"secret"}`)
	})}
	if err := c.StartLearningWorkflow(context.Background(), "service", `{"events":[]}`); err != nil {
		t.Fatal(err)
	}
}

type learningDriver struct{}

func (learningDriver) Open(string) (driver.Conn, error) { return learningConn{}, nil }

type learningConn struct{}

func (learningConn) Prepare(string) (driver.Stmt, error) { return nil, fmt.Errorf("unsupported") }
func (learningConn) Close() error                        { return nil }
func (learningConn) Begin() (driver.Tx, error)           { return nil, fmt.Errorf("unsupported") }
func (learningConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if !strings.HasPrefix(query, "INSERT INTO learning_runs") || len(args) != 5 || args[0].Value != "run" || args[1].Value != "service" || args[2].Value != "secret" || args[3].Value != "queued" || args[4].Value.(int64) <= 0 {
		return nil, fmt.Errorf("invalid persistence: %s %+v", query, args)
	}
	return driver.RowsAffected(1), nil
}

var registerLearning sync.Once
