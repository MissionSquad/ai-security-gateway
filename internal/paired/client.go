// Package paired implements the outbound-only gateway protocol.
package paired

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MissionSquad/keensoc/internal/config"
	"github.com/MissionSquad/keensoc/internal/filter"
	"github.com/MissionSquad/keensoc/internal/otlp"
	"github.com/MissionSquad/keensoc/internal/sampler"
)

var Version = "0.1.2"
var denied = errors.New("gateway credential rejected")

type serviceCounter struct {
	Evaluated uint64 `json:"evaluated"`
	Dropped   uint64 `json:"dropped"`
}
type Client struct {
	lastFailure         string
	pendingCounters     map[string]serviceCounter
	counterWindowID     string
	counterMu           sync.Mutex
	counters            map[string]serviceCounter
	db                  *sql.DB
	engine              *filter.Engine
	http                *http.Client
	url, token, gateway string
	metrics             *otlp.Metrics
	last                time.Time
	raw, drops          uint64
	Dropped             atomic.Uint64
	applyErrors         map[string]string
	validations         []validation
	wake                chan struct{}
	samples             *sampler.Sampler
	learning            sync.Map
}
type revision struct {
	SampleEvents []otlp.Event
	ServiceName  string
	Mode         string
	Revision     int64
	Digest       string
	YAMLConfig   string
}
type simulation struct {
	Evaluated int      `json:"evaluated"`
	Matched   []int    `json:"matched"`
	Errors    []int    `json:"errors"`
	Reasons   []string `json:"reasons"`
}
type validation struct {
	Simulation  *simulation `json:"simulation,omitempty"`
	ServiceName string      `json:"serviceName"`
	Revision    int64       `json:"revision"`
	Digest      string      `json:"digest"`
	Valid       bool        `json:"valid"`
	Error       string      `json:"error,omitempty"`
}
type response struct {
	LastFailure *struct {
		ReceiptID, Service, Kind, Code string
		At                             int64
	}

	CandidateConfigs []revision
	Success          bool
	GatewayID        string
	UpdatedConfigs   []revision
	Commands         []struct{ ID, Type, ServiceName string }
}

func digest(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

// Open verifies the durable binding before any cached rule or queued payload
// can cross tenants. Standalone and paired mode must use separate databases.
func Open(ctx context.Context, cfg config.Config, db *sql.DB, engine *filter.Engine, metrics *otlp.Metrics) (*Client, error) {
	return open(ctx, cfg, db, engine, metrics, http.DefaultTransport)
}

func open(ctx context.Context, cfg config.Config, db *sql.DB, engine *filter.Engine, metrics *otlp.Metrics, transport http.RoundTripper) (*Client, error) {
	var gateway, origin, hash string
	err := db.QueryRow("SELECT gateway,origin,token_hash FROM edge_binding").Scan(&gateway, &origin, &hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if cfg.EdgeURL == "" {
		if gateway != "" {
			return nil, errors.New("cannot use paired database in standalone mode")
		}
		return nil, nil
	}
	if gateway == "" {
		var used bool
		if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM service_configs UNION ALL SELECT 1 FROM learning_runs UNION ALL SELECT 1 FROM processed_callbacks)").Scan(&used); err != nil {
			return nil, err
		}
		if used {
			return nil, errors.New("pairing requires a fresh DB_PATH")
		}
	} else if origin != cfg.EdgeURL {
		return nil, errors.New("paired API changed: use a fresh DB_PATH")
	}
	c := &Client{db: db, engine: engine, url: cfg.EdgeURL, token: cfg.GatewayToken, gateway: gateway, metrics: metrics, last: time.Now(), applyErrors: map[string]string{}, wake: make(chan struct{}, 1),
		http: &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	c.samples = sampler.New(nil, c.sample, cfg.SampleMaxEvents, cfg.SampleWindow)
	rows, err := db.Query("SELECT service,state FROM edge_learning")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, state string
		if err := rows.Scan(&name, &state); err != nil {
			return nil, err
		}
		c.learning.Store(name, state)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// A rotated token must prove the original identity before receiving even
	// the names and revisions of cached services.
	if gateway != "" && hash != digest(c.token) {
		var reply response
		probe, err := json.Marshal(map[string]any{"protocolVersion": 1, "version": Version, "supportsSimulation": true, "gatewayId": gateway})
		if err != nil {
			return nil, err
		}
		if _, err := c.post(ctx, "heartbeat", probe, 200, &reply); err != nil {
			return nil, err
		}
		if !reply.Success || reply.GatewayID != gateway {
			return nil, denied
		}
	}
	if err := c.heartbeat(ctx); err != nil {
		if hash != digest(c.token) || errors.Is(err, denied) {
			return nil, err
		}
		slog.Warn("heartbeat failed, retaining bound local rules", "error", err)
	}
	return c, nil
}

func (c *Client) post(ctx context.Context, path string, data []byte, want int, dest any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", c.url+"/v1/edge/"+path, bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	res, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	status := res.StatusCode
	if status == 401 || status == 403 {
		return status, denied
	}
	if status != want {
		return status, fmt.Errorf("edge %s returned %d", path, status)
	}
	// Candidate simulation includes a sanitized sample alongside normal heartbeat data.
	limit := 2 << 20
	if path == "heartbeat" {
		limit = 4 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, int64(limit+1)))
	if err != nil || len(raw) > limit || json.Unmarshal(raw, dest) != nil {
		return status, errors.New("invalid gateway response")
	}
	return status, nil
}

// Evaluated counts actual CEL outcomes, never ingestion losses or evaluation errors.
func (c *Client) Evaluated(service string, dropped bool) {
	if dropped {
		c.Dropped.Add(1)
	}
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	if c.counters == nil {
		c.counters = make(map[string]serviceCounter)
	}
	value, ok := c.counters[service]
	if !ok && len(c.counters) >= 256 {
		return
	}
	value.Evaluated++
	if dropped {
		value.Dropped++
	}
	c.counters[service] = value
}
func (c *Client) heartbeat(ctx context.Context) error {
	versions := map[string]int64{}
	rows, err := c.db.QueryContext(ctx, "SELECT service_name,version FROM service_configs WHERE status='ACTIVE'")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var n int64
		if err := rows.Scan(&name, &n); err != nil {
			return err
		}
		versions[name] = n
	}
	if err := rows.Err(); err != nil {
		return err
	}
	acks := []string{}
	commands, err := c.db.QueryContext(ctx, "SELECT id FROM edge_commands LIMIT 100")
	if err != nil {
		return err
	}
	defer commands.Close()
	for commands.Next() {
		var id string
		if err := commands.Scan(&id); err != nil {
			return err
		}
		acks = append(acks, id)
	}
	if err := commands.Err(); err != nil {
		return err
	}
	var batches int
	if err := c.db.QueryRowContext(ctx, "SELECT COALESCE(SUM(count),0) FROM edge_dispatch WHERE minute>?", time.Now().Unix()/60-60).Scan(&batches); err != nil {
		return err
	}
	now := time.Now()
	m, d := c.metrics.Snapshot(), c.Dropped.Load()
	window := max(1, now.Sub(c.last).Seconds())
	if c.pendingCounters == nil {
		c.counterMu.Lock()
		c.pendingCounters = c.counters
		if c.pendingCounters == nil {
			c.pendingCounters = map[string]serviceCounter{}
		}
		c.counters = nil
		c.counterMu.Unlock()
		c.counterWindowID = rand.Text()
	}
	body := map[string]any{
		"serviceCounters": c.pendingCounters, "counterWindowId": c.counterWindowID,
		"protocolVersion": 1, "version": Version, "supportsSimulation": true,
		"configVersions": versions, "acknowledgedCommands": acks, "applyErrors": c.applyErrors,
		"rawEventsPerSec":           float64(m.RawEvents-c.raw) / window,
		"celDroppedPerSec":          float64(d-c.drops) / window,
		"batchesDispatchedLastHour": batches, "windowSeconds": window, "queueLost": m.QueueLost,
	}
	if len(c.validations) > 0 {
		body["validations"] = c.validations
	}
	if c.gateway != "" {
		body["gatewayId"] = c.gateway
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	var reply response
	if _, err = c.post(ctx, "heartbeat", payload, 200, &reply); err != nil {
		return err
	}
	if !reply.Success || !validName(reply.GatewayID) || (c.gateway != "" && c.gateway != reply.GatewayID) {
		return denied
	}
	res, err := c.db.ExecContext(ctx, "INSERT INTO edge_binding VALUES (1,?,?,?) ON CONFLICT(singleton) DO UPDATE SET token_hash=excluded.token_hash WHERE gateway=excluded.gateway AND origin=excluded.origin", reply.GatewayID, c.url, digest(c.token))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return denied
	}
	if c.gateway == "" {
		c.gateway = reply.GatewayID
	}
	// Only report confirmed heartbeats. Log operational metadata, never events,
	// bearer tokens, candidate YAML, provider responses or request headers.
	slog.Info("edge heartbeat", "gateway", c.gateway, "events", m.RawEvents-c.raw,
		"cel_dropped", d-c.drops, "queue_lost", m.QueueLost, "active_services", len(versions),
		"batches_last_hour", batches, "window_seconds", int(window))
	if f := reply.LastFailure; f != nil && validName(f.ReceiptID) && f.ReceiptID != c.lastFailure {
		slog.Warn("edge workflow failed", "receipt", f.ReceiptID, "kind", f.Kind, "service", f.Service, "code", f.Code, "failed_at_ms", f.At)
		c.lastFailure = f.ReceiptID
	}
	c.raw, c.drops, c.last = m.RawEvents, d, now
	c.pendingCounters = nil
	for _, id := range acks {
		if _, err = c.db.ExecContext(ctx, "DELETE FROM edge_commands WHERE id=?", id); err != nil {
			return err
		}
	}
	clear(c.applyErrors)
	// A candidate may compile successfully but only an approved revision can
	// alter local rules. Bind each result to the exact bytes and revision.
	c.validations = c.validations[:0]
	for _, r := range reply.CandidateConfigs {
		if len(c.validations) >= 50 {
			break
		}
		if !validName(r.ServiceName) || r.Revision <= 0 || r.Digest != digest(r.YAMLConfig) {
			continue
		}
		compiled, err := c.compile(r)
		result := validation{ServiceName: r.ServiceName, Revision: r.Revision, Digest: r.Digest, Valid: err == nil}
		if err != nil {
			result.Error = safeCompileError(err)
			slog.Warn("candidate rejected", "service", r.ServiceName, "revision", r.Revision, "code", result.Error)
		} else {
			if r.SampleEvents != nil {
				result.Simulation = &simulation{Evaluated: len(r.SampleEvents), Matched: []int{}, Errors: []int{}, Reasons: []string{}}
				for i, event := range r.SampleEvents {
					reason := "No include matched"
					if event.ServiceName != r.ServiceName {
						result.Simulation.Errors = append(result.Simulation.Errors, i)
						reason = "service_name: sample does not match candidate"
					} else {
						fields, detail, failure := compiled.EvaluateDetailed(event)
						reason = detail
						if failure != nil {
							result.Simulation.Errors = append(result.Simulation.Errors, i)
							reason = detail
						} else if fields != nil {
							result.Simulation.Matched = append(result.Simulation.Matched, i)
							reason = detail
						}
					}
					result.Simulation.Reasons = append(result.Simulation.Reasons, reason)
				}
			}
			slog.Info("candidate validated", "service", r.ServiceName, "revision", r.Revision)
		}
		c.validations = append(c.validations, result)
	}
	for _, r := range reply.UpdatedConfigs {
		if !validName(r.ServiceName) {
			continue
		}
		if err := c.apply(ctx, r); err != nil {
			c.applyErrors[r.ServiceName] = "invalid or stale revision"
			slog.Warn("rejected config", "service", r.ServiceName, "revision", r.Revision)
		}
	}
	for _, cmd := range reply.Commands {
		if cmd.Type != "relearn" || !validName(cmd.ID) || !validName(cmd.ServiceName) {
			continue
		}
		if err := c.relearn(ctx, cmd.ID, cmd.ServiceName); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) compile(r revision) (*filter.CompiledServiceRule, error) {
	rule, err := c.engine.CompileAndValidate(r.YAMLConfig)
	if err != nil {
		return nil, err
	}
	if rule.ServiceName != r.ServiceName || rule.BatchSize > 1000 || !rule.HasField(allowedField) {
		return nil, errors.New("invalid rule")
	}
	return rule, nil
}

func (c *Client) apply(ctx context.Context, r revision) error {
	if r.Mode != "ACTIVE" || r.Revision <= 0 || r.Digest != digest(r.YAMLConfig) {
		return errors.New("unapproved or corrupt config")
	}
	rule, err := c.compile(r)
	if err != nil {
		return err
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec("INSERT INTO service_configs VALUES (?, 'ACTIVE', ?, ?, ?) ON CONFLICT(service_name) DO UPDATE SET status='ACTIVE', yaml_config=excluded.yaml_config,version=excluded.version,updated_at=excluded.updated_at WHERE service_configs.version<excluded.version", r.ServiceName, r.YAMLConfig, r.Revision, time.Now().Unix())
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		var existing string
		if err := tx.QueryRow("SELECT yaml_config FROM service_configs WHERE service_name=? AND version=?", r.ServiceName, r.Revision).Scan(&existing); err != nil || existing != r.YAMLConfig {
			return errors.New("revision conflict")
		}
		return nil
	}
	if _, err = tx.Exec("DELETE FROM edge_learning WHERE service=?", r.ServiceName); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	c.engine.Install(rule)
	slog.Info("approved rule applied", "service", r.ServiceName, "revision", r.Revision)
	c.learning.Delete(r.ServiceName)
	c.samples.Reset(r.ServiceName)
	return nil
}

func (c *Client) Run(ctx context.Context) error {
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			if err := c.heartbeat(ctx); errors.Is(err, denied) {
				return err
			} else if err != nil && ctx.Err() == nil {
				slog.Warn("edge heartbeat", "error", err)
			}
			var jitter [1]byte
			rand.Read(jitter[:])
			timer.Reset(time.Duration(28+jitter[0]%5) * time.Second)
		}
	}
}

// safeCompileError omits provider text and CEL literals from validation proofs.
func safeCompileError(err error) string {
	message := err.Error()
	if strings.HasPrefix(message, "filtering.include_conditions[") || strings.HasPrefix(message, "filtering.exclude_conditions[") {
		return message
	}
	if field, _, ok := strings.Cut(strings.TrimPrefix(message, "extraction.fields."), ":"); ok && strings.HasPrefix(message, "extraction.fields.") && allowedField(field) {
		return message
	}
	for _, field := range []string{"version", "service_name", "max_batch_size", "batch_window_seconds", "extraction.fields"} {
		if strings.HasPrefix(message, field) {
			return field + ": invalid field value or expression"
		}
	}
	return "yaml: invalid schema or CEL expression"
}
