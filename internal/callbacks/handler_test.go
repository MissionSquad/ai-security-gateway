package callbacks

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MissionSquad/ai-security-gateway/internal/filter"
	"github.com/MissionSquad/ai-security-gateway/internal/store"
)

func fixture(t *testing.T) (http.Handler, *sql.DB, *filter.Engine) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	_, err = db.Exec("INSERT INTO learning_runs VALUES ('run','api','secret','queued',0)")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := filter.New()
	if err != nil {
		t.Fatal(err)
	}
	return New(db, engine, "triage"), db, engine
}
func send(h http.Handler, path string, payload []byte, secret string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, bytes.NewReader(payload))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	req.Header.Set("X-MissionSquad-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
func payload(id, status, result string) []byte {
	b, _ := json.Marshal(event{EventID: id, RunID: "run", Status: status, Result: result})
	return b
}
func TestLearningAtomicActivationAndIdempotency(t *testing.T) {
	h, db, engine := fixture(t)
	yaml := "```yaml\nversion: '1.0'\nservice_name: api\nfiltering:\n include_conditions: ['true']\nextraction:\n fields:\n  message: body\n```"
	body := payload("one", "completed", yaml)
	for i := 0; i < 2; i++ {
		w := send(h, "/callbacks/learning", body, "secret")
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
	var version int
	var status string
	if err := db.QueryRow("SELECT version,status FROM service_configs WHERE service_name='api'").Scan(&version, &status); err != nil {
		t.Fatal(err)
	}
	if version != 1 || status != "ACTIVE" || engine.Lookup("api") == nil {
		t.Fatalf("version=%d status=%s", version, status)
	}
	w := send(h, "/callbacks/learning", payload("two", "completed", "invalid YAML"), "secret")
	if w.Code != 422 {
		t.Fatal(w.Code)
	}
	db.QueryRow("SELECT version FROM service_configs WHERE service_name='api'").Scan(&version)
	if version != 1 {
		t.Fatal("invalid rule overwrote active version")
	}
	db.QueryRow("SELECT status FROM learning_runs WHERE run_id='run'").Scan(&status)
	if status != "error" {
		t.Fatal(status)
	}
}
func TestCallbackAuthenticationAndLimits(t *testing.T) {
	h, _, _ := fixture(t)
	cases := []struct {
		path   string
		body   []byte
		secret string
		code   int
	}{
		{"/callbacks/learning", payload("one", "completed", ""), "wrong", 401},
		{"/callbacks/learning", []byte(`{"eventId":"x","runId":"missing"}`), "secret", 404},
		{"/callbacks/triage", []byte(`not json`), "wrong", 401},
		{"/callbacks/triage", []byte(`not json`), "triage", 400},
		{"/callbacks/learning", []byte(strings.Repeat("x", maxBody+1)), "secret", 413},
		{"/callbacks/triage", payload("triage", "completed", `{"risk":"high"}`), "triage", 200},
	}
	for _, c := range cases {
		w := send(h, c.path, c.body, c.secret)
		if w.Code != c.code {
			t.Fatalf("%s got %d want %d: %s", c.path, w.Code, c.code, w.Body.String())
		}
	}
}
func TestTerminalRuns(t *testing.T) {
	for _, status := range []string{"cancelled", "error"} {
		t.Run(status, func(t *testing.T) {
			h, db, _ := fixture(t)
			w := send(h, "/callbacks/learning", payload("terminal", status, ""), "secret")
			if w.Code != 200 {
				t.Fatal(w.Code)
			}
			var got string
			db.QueryRow("SELECT status FROM learning_runs WHERE run_id='run'").Scan(&got)
			if got != status {
				t.Fatal(got)
			}
		})
	}
}
