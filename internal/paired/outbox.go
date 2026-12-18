package paired

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/MissionSquad/keensoc/internal/batcher"
	"github.com/MissionSquad/keensoc/internal/otlp"
	"log/slog"
	"time"
)

func (c *Client) relearn(ctx context.Context, id, service string) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec("INSERT OR IGNORE INTO edge_commands VALUES(?)", id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return nil
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO edge_learning VALUES(?,'requested')", service); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	slog.Info("relearning requested", "service", service)
	c.learning.Store(service, "requested")
	c.samples.Reset(service)
	return nil
}

// Observe samples an unknown service or an explicitly requested relearn while
// continuing to run its previous approved rule.
func (c *Client) Observe(e otlp.Event, active bool) {
	state, _ := c.learning.Load(e.ServiceName)
	if (state == "requested" || !active && state == nil) && validName(e.ServiceName) {
		c.samples.Add(e)
	}
}

func (c *Client) sample(ctx context.Context, service, payload string) error {
	var body struct {
		Events []otlp.Event `json:"sample_events"`
	}
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return err
	}
	for i := range body.Events {
		body.Events[i] = Sanitize(body.Events[i])
	}
	return c.enqueue(ctx, "samples", service, map[string]any{"sample_events": body.Events})
}
func (c *Client) Batch(ctx context.Context, payload any) error {
	b, ok := payload.(batcher.Payload)
	if !ok {
		return errors.New("invalid batch")
	}
	for i := range b.Events {
		b.Events[i] = Project(b.Events[i])
	}
	return c.enqueue(ctx, "batches", b.Service, map[string]any{"events": b.Events, "event_count": len(b.Events)})
}

func (c *Client) enqueue(ctx context.Context, kind, service string, body map[string]any) error {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	body["id"] = fmt.Sprintf("%x", id)
	body["service"] = service
	body["gatewayId"] = c.gateway
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if len(payload) > 1900000 || !validName(service) {
		return errors.New("submission outside transport limits")
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if kind == "samples" {
		var pending bool
		if err = tx.QueryRow("SELECT EXISTS (SELECT 1 FROM edge_learning WHERE service=? AND state='pending') OR (EXISTS(SELECT 1 FROM service_configs WHERE service_name=? AND status='ACTIVE') AND NOT EXISTS(SELECT 1 FROM edge_learning WHERE service=? AND state='requested'))", service, service, service).Scan(&pending); err != nil {
			return err
		}
		if pending {
			return nil
		}
		if _, err = tx.Exec("INSERT OR REPLACE INTO edge_learning VALUES(?,'pending')", service); err != nil {
			return err
		}
	}
	res, err := tx.Exec("INSERT INTO edge_outbox (id,kind,service,payload) SELECT ?,?,?,? WHERE (SELECT count(*)<1024 AND COALESCE(sum(length(payload)),0)+?<=67108864 FROM edge_outbox)", body["id"], kind, service, payload, len(payload))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("edge outbox full")
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if kind == "samples" {
		c.learning.Store(service, "pending")
		slog.Info("learning sample queued", "service", service, "id", body["id"], "bytes", len(payload))
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return nil
}

// Each retry sends the exact original bytes and stable ID. A missing receipt
// leaves the item queued even if the remote server may have committed it.
func (c *Client) deliver(ctx context.Context) error {
	var id, kind, service string
	var payload []byte
	var attempts int
	err := c.db.QueryRowContext(ctx, "SELECT id,kind,service,payload,attempts FROM edge_outbox WHERE retry_at<=? ORDER BY rowid LIMIT 1", time.Now().Unix()).Scan(&id, &kind, &service, &payload, &attempts)
	if err != nil {
		return err
	}
	var receipt struct {
		Success   bool
		ReceiptID string
	}
	status, err := c.post(ctx, kind, payload, 202, &receipt)
	if errors.Is(err, denied) {
		return err
	}
	rejected := status == 400 || status == 413 || status == 422
	if !rejected && (err != nil || !receipt.Success || receipt.ReceiptID == "") {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		slog.Warn("edge retry scheduled", "kind", kind, "service", service, "id", id, "status", status, "attempt", attempts+1)
		_, err = c.db.ExecContext(ctx, "UPDATE edge_outbox SET attempts=attempts+1,retry_at=? WHERE id=?", time.Now().Unix()+(1<<min(attempts, 8)), id)
		return err
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM edge_outbox WHERE id=?", id); err != nil {
		return err
	}
	minute := time.Now().Unix() / 60
	if rejected {
		slog.Error("edge submission rejected", "kind", kind, "service", service, "id", id, "status", status)
		if kind == "samples" {
			if _, err = tx.Exec("DELETE FROM edge_learning WHERE service=?", service); err != nil {
				return err
			}
		}
	} else if kind == "batches" {
		if _, err = tx.Exec("DELETE FROM edge_dispatch WHERE minute<=?", minute-60); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO edge_dispatch VALUES (?,1) ON CONFLICT(minute) DO UPDATE SET count=count+1", minute); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if !rejected {
		slog.Info("edge submission accepted", "kind", kind, "service", service, "id", id, "receipt", receipt.ReceiptID, "status", status)
	}
	if rejected && kind == "samples" {
		c.learning.Delete(service)
		c.samples.Reset(service)
	}
	return nil
}

func (c *Client) Send(ctx context.Context) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		err := c.deliver(ctx)
		if err == nil {
			continue
		}
		if errors.Is(err, denied) {
			return err
		}
		if !errors.Is(err, sql.ErrNoRows) && ctx.Err() == nil {
			slog.Error("outbox delivery failed", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		case <-c.wake:
		}
	}
	return nil
}

func (c *Client) Close() { c.samples.Drain() }
