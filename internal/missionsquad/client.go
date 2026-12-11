package missionsquad

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/MissionSquad/ai-security-gateway/internal/config"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	cfg  config.Config
	db   *sql.DB
	http *http.Client
}

func New(cfg config.Config, db *sql.DB) *Client {
	return &Client{cfg: cfg, db: db, http: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type response struct {
	Success        bool   `json:"success"`
	Accepted       bool   `json:"accepted"`
	RunID          string `json:"runId"`
	ExecutionID    string `json:"executionId"`
	CallbackSecret string `json:"callback_secret"`
}

func (c *Client) post(ctx context.Context, path string, payload any, webhook bool) (response, error) {
	var out response
	raw, err := json.Marshal(payload)
	if err != nil {
		return out, fmt.Errorf("encode MissionSquad request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.cfg.MSQBaseURL, "/")+path, bytes.NewReader(raw))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	if webhook {
		mac := hmac.New(sha256.New, []byte(c.cfg.TriageWebhookSecret))
		mac.Write(raw)
		req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	} else {
		req.Header.Set("x-api-key", c.cfg.APIKey)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return out, fmt.Errorf("MissionSquad request: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusAccepted {
		return out, fmt.Errorf("MissionSquad returned HTTP %d", res.StatusCode)
	}
	if err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&out); err != nil {
		return out, fmt.Errorf("decode MissionSquad response: %w", err)
	}
	if !out.Success {
		return out, fmt.Errorf("MissionSquad did not accept request")
	}
	return out, nil
}
func (c *Client) StartLearningWorkflow(ctx context.Context, serviceName, dataPayloadJSON string) error {
	if !json.Valid([]byte(dataPayloadJSON)) {
		return fmt.Errorf("dataPayload must be valid JSON")
	}
	if c.db == nil {
		return fmt.Errorf("learning database is unavailable")
	}
	out, err := c.post(ctx, "/v1/core/workflow-runs", map[string]string{"workflowId": c.cfg.LearningWorkflowID, "callback_url": strings.TrimRight(c.cfg.PublicCallbackBaseURL, "/") + "/callbacks/learning", "dataPayload": dataPayloadJSON}, false)
	if err != nil {
		return err
	}
	if out.RunID == "" || out.CallbackSecret == "" {
		return fmt.Errorf("learning response missing runId or callback_secret")
	}
	_, err = c.db.ExecContext(ctx, "INSERT INTO learning_runs (run_id, service_name, callback_secret, status, created_at) VALUES (?, ?, ?, ?, ?)", out.RunID, serviceName, out.CallbackSecret, "queued", time.Now().Unix())
	if err != nil {
		return fmt.Errorf("persist learning run: %w", err)
	}
	return nil
}
func (c *Client) TriggerTriageWebhook(ctx context.Context, payload any) error {
	out, err := c.post(ctx, "/webhooks/trigger/"+url.PathEscape(c.cfg.TriageWebhookID), payload, true)
	if err != nil {
		return err
	}
	if !out.Accepted || out.ExecutionID == "" {
		return fmt.Errorf("triage response missing acceptance or execution ID")
	}
	return nil
}
