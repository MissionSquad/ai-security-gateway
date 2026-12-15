package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/MissionSquad/ai-security-gateway/internal/batcher"
	"github.com/MissionSquad/ai-security-gateway/internal/callbacks"
	"github.com/MissionSquad/ai-security-gateway/internal/config"
	"github.com/MissionSquad/ai-security-gateway/internal/filter"
	"github.com/MissionSquad/ai-security-gateway/internal/missionsquad"
	"github.com/MissionSquad/ai-security-gateway/internal/otlp"
	"github.com/MissionSquad/ai-security-gateway/internal/paired"
	"github.com/MissionSquad/ai-security-gateway/internal/sampler"
	"github.com/MissionSquad/ai-security-gateway/internal/store"
)

func loadRules(db *sql.DB, engine *filter.Engine) error {
	rows, err := db.Query("SELECT service_name,yaml_config FROM service_configs WHERE status='ACTIVE'")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name, raw string
		if err := rows.Scan(&name, &raw); err != nil {
			return err
		}
		rule, err := engine.CompileAndValidate(raw)
		if err != nil {
			return fmt.Errorf("compile stored rule for %q: %w", name, err)
		}
		if rule.ServiceName != name {
			return fmt.Errorf("stored rule service mismatch for %q", name)
		}
		engine.Install(rule)
	}
	return rows.Err()
}

func server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
}

func run(ctx context.Context) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()
	engine, err := filter.New()
	if err != nil {
		return err
	}
	if err := loadRules(db, engine); err != nil {
		return err
	}
	internal, err := net.Listen("tcp", cfg.OTLPAddr)
	if err != nil {
		return err
	}
	defer internal.Close()
	if cfg.EdgeURL != "" {
		return serve(ctx, cfg, db, engine, internal, nil)
	}
	external, err := net.Listen("tcp", cfg.CallbackAddr)
	if err != nil {
		return err
	}
	defer external.Close()

	return serve(ctx, cfg, db, engine, internal, external)
}

func serve(ctx context.Context, cfg config.Config, db *sql.DB, engine *filter.Engine, internal, external net.Listener) error {
	var err error
	metrics := &otlp.Metrics{}
	edge, err := paired.Open(ctx, cfg, db, engine, metrics)
	if err != nil {
		return err
	}
	var samples *sampler.Sampler
	var batches *batcher.Batcher
	if edge != nil {
		batches = batcher.New(edge.Batch)
	} else {
		client := missionsquad.New(cfg, db)
		samples = sampler.New(db, client.StartLearningWorkflow, cfg.SampleMaxEvents, cfg.SampleWindow)
		batches = batcher.New(client.TriggerTriageWebhook)
	}
	events := make(chan otlp.Event, 1024)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for event := range events {
			rule := engine.Lookup(event.ServiceName)
			if edge != nil {
				event = paired.Sanitize(event)
				edge.Observe(event, rule != nil)
			}
			if rule == nil {
				if samples != nil {
					samples.Add(event)
				}
				continue
			}
			fields, err := rule.Evaluate(event)
			if err != nil {
				slog.Warn("event evaluation failed", "service", event.ServiceName, "error", err)
				continue
			}
			if edge != nil {
				edge.Evaluated(event.ServiceName, fields == nil)
				if fields == nil {
					continue
				}
				fields = paired.Project(fields)
				if len(fields) == 0 {
					continue
				}
			}
			if fields != nil {
				batches.Add(event.ServiceName, fields, rule.BatchSize, rule.Window)
			}
		}
	}()
	var gate sync.RWMutex
	var dropped atomic.Uint64

	closed := false
	ingest := server(otlp.NewReceiverWithMetrics(func(event otlp.Event) bool {
		gate.RLock()
		defer gate.RUnlock()
		if closed {
			return false
		}
		select {
		case events <- event:
			return true
		default:
			count := dropped.Add(1)
			if count&(count-1) == 0 {
				slog.Warn("ingest queue full", "dropped_events", count)
			}
			return false
		}
	}, metrics))
	var callback *http.Server
	serveErr := make(chan error, 3)
	go func() { serveErr <- ingest.Serve(internal) }()
	if edge == nil {
		callback = server(callbacks.New(db, engine, cfg.TriageCallbackSecret))
		go func() { serveErr <- callback.Serve(external) }()
		slog.Info("gateway listening", "otlp", internal.Addr().String(), "callbacks", external.Addr().String())
	} else {
		workers, stop := context.WithCancel(ctx)
		var group sync.WaitGroup
		for _, start := range []func(context.Context) error{edge.Run, edge.Send} {
			group.Go(func() { serveErr <- start(workers) })
		}
		defer func() { stop(); group.Wait() }()
		slog.Info("paired gateway listening", "otlp", internal.Addr().String())
	}
	select {
	case <-ctx.Done():
	case err = <-serveErr:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	ingestErr := ingest.Shutdown(shutdown)
	if ingestErr != nil {
		ingest.Close()
	}
	gate.Lock()
	closed = true
	close(events)
	gate.Unlock()
	<-drained
	slog.Info("ingest totals", "metrics", metrics.Snapshot())
	if edge != nil {
		edge.Close()
	} else {
		samples.Close()
	}
	batchErr := batches.FlushAll(shutdown)
	if callback == nil {
		return errors.Join(err, ingestErr, batchErr)
	}
	callbackErr := callback.Shutdown(shutdown)
	if callbackErr != nil {
		callback.Close()
	}
	return errors.Join(err, ingestErr, batchErr, callbackErr)
}

func main() {
	preview := flag.Bool("preview", false, "accept OTLP and report first service/signal pairs without credentials or forwarding")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	start := run
	if *preview {
		start = runPreview
	}
	if err := start(ctx); err != nil {
		slog.Error("gateway stopped", "error", err)
		os.Exit(1)
	}
}
