// Package callbacks handles authenticated, idempotent MissionSquad webhooks.
package callbacks

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/MissionSquad/ai-security-gateway/internal/filter"
)

const maxBody = 5 << 20

type event struct {
	EventID     string          `json:"eventId"`
	Kind        string          `json:"kind"`
	RunID       string          `json:"runId"`
	ExecutionID string          `json:"executionId"`
	Status      string          `json:"status"`
	Result      string          `json:"result"`
	Error       json.RawMessage `json:"error"`
}
type handler struct {
	db           *sql.DB
	engine       *filter.Engine
	triageSecret string
	mu           sync.Mutex
}

func New(db *sql.DB, engine *filter.Engine, triageSecret string) http.Handler {
	h := &handler{db: db, engine: engine, triageSecret: triageSecret}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /callbacks/learning", h.learning)
	mux.HandleFunc("POST /callbacks/triage", h.triage)
	return mux
}
func read(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			http.Error(w, "body too large", 413)
		} else {
			http.Error(w, "invalid body", 400)
		}
		return nil, false
	}
	return raw, true
}
func parse(w http.ResponseWriter, raw []byte) (*event, bool) {
	var ev event
	if json.Unmarshal(raw, &ev) != nil || ev.EventID == "" {
		http.Error(w, "invalid callback", 400)
		return nil, false
	}
	return &ev, true
}
func record(tx *sql.Tx, id string) (bool, error) {
	res, err := tx.Exec("INSERT INTO processed_callbacks(event_id, received_at) VALUES (?, ?) ON CONFLICT(event_id) DO NOTHING", id, time.Now().Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
func (h *handler) learning(w http.ResponseWriter, r *http.Request) {
	raw, ok := read(w, r)
	if !ok {
		return
	}
	var locator struct {
		RunID string `json:"runId"`
	}
	if json.Unmarshal(raw, &locator) != nil {
		http.Error(w, "invalid callback", 400)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var service, secret string
	err := h.db.QueryRowContext(r.Context(), "SELECT service_name, callback_secret FROM learning_runs WHERE run_id = ?", locator.RunID).Scan(&service, &secret)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "unknown run", 404)
		return
	}
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	if !authenticated(raw, secret, r.Header.Get("X-MissionSquad-Signature")) {
		http.Error(w, "invalid signature", 401)
		return
	}
	ev, ok := parse(w, raw)
	if !ok {
		return
	}
	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	defer tx.Rollback()
	fresh, err := record(tx, ev.EventID)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	if !fresh {
		w.WriteHeader(200)
		return
	}
	var rule *filter.CompiledServiceRule
	status := strings.ToLower(ev.Status)
	switch status {
	case "completed", "complete", "success", "succeeded":
		rule, err = h.engine.CompileAndValidate(unfence(ev.Result))
		if err == nil && rule.ServiceName != service {
			err = errors.New("service_name does not match run")
		}
		if err != nil {
			// Invalid generated rules never replace the last working service config.
			if _, dbErr := tx.Exec("UPDATE learning_runs SET status = ? WHERE run_id = ?", "error", ev.RunID); dbErr != nil {
				http.Error(w, "database error", 500)
				return
			}
			if tx.Commit() != nil {
				http.Error(w, "database error", 500)
				return
			}
			http.Error(w, "invalid rule", 422)
			return
		}
		_, err = tx.Exec("INSERT INTO service_configs(service_name,status,yaml_config,version,updated_at) VALUES (?, ?, ?, 1, ?) ON CONFLICT(service_name) DO UPDATE SET status=excluded.status,yaml_config=excluded.yaml_config,version=service_configs.version+1,updated_at=excluded.updated_at", service, "ACTIVE", unfence(ev.Result), time.Now().Unix())
		status = "completed"
	case "cancelled", "canceled":
		status = "cancelled"
	case "error", "failed":
		slog.Error("learning callback failed", "runId", ev.RunID, "error", string(ev.Error))
		status = "error"
	default:
		http.Error(w, "invalid status", 400)
		return
	}
	if err == nil {
		_, err = tx.Exec("UPDATE learning_runs SET status = ? WHERE run_id = ?", status, ev.RunID)
	}
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	if tx.Commit() != nil {
		http.Error(w, "database error", 500)
		return
	}
	if rule != nil {
		h.engine.Install(rule)
	}
	w.WriteHeader(200)
}
func unfence(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		lines := strings.Split(s, "\n")
		if len(lines) >= 3 && strings.TrimSpace(lines[len(lines)-1]) == "```" {
			return strings.Join(lines[1:len(lines)-1], "\n")
		}
	}
	return s
}
func (h *handler) triage(w http.ResponseWriter, r *http.Request) {
	raw, ok := read(w, r)
	if !ok {
		return
	}
	if !authenticated(raw, h.triageSecret, r.Header.Get("X-MissionSquad-Signature")) {
		http.Error(w, "invalid signature", 401)
		return
	}
	ev, ok := parse(w, raw)
	if !ok {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	defer tx.Rollback()
	fresh, err := record(tx, ev.EventID)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	if tx.Commit() != nil {
		http.Error(w, "database error", 500)
		return
	}
	if fresh {
		slog.Info("triage callback", "eventId", ev.EventID, "kind", ev.Kind, "runId", ev.RunID, "executionId", ev.ExecutionID, "status", ev.Status, "result", ev.Result, "error", string(ev.Error))
	}
	w.WriteHeader(200)
}
