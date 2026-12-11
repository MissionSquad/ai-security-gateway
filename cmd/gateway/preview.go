package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/MissionSquad/ai-security-gateway/internal/otlp"
)

// runPreview deliberately bypasses production configuration and dependencies.
func runPreview(ctx context.Context) error {
	addr, ok := os.LookupEnv("OTLP_LISTEN_ADDR")
	if !ok {
		addr = ":4318"
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	return servePreview(ctx, listener, slog.Default())
}

func servePreview(ctx context.Context, listener net.Listener, logger *slog.Logger) error {
	type serviceSignal struct{ service, signal string }
	var mu sync.Mutex
	seen := make(map[serviceSignal]bool)
	ingest := server(otlp.NewReceiver(func(event otlp.Event) bool {
		key := serviceSignal{event.ServiceName, event.SignalType}
		mu.Lock()
		defer mu.Unlock()
		if !seen[key] {
			seen[key] = true
			logger.Info("preview telemetry received", "service", key.service, "signal", key.signal)
		}
		return true
	}))
	serveErr := make(chan error, 1)
	go func() { serveErr <- ingest.Serve(listener) }()
	logger.Info("gateway preview listening", "otlp", listener.Addr().String())
	var err error
	select {
	case <-ctx.Done():
	case err = <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownErr := ingest.Shutdown(shutdown)
	if shutdownErr != nil {
		_ = ingest.Close()
	}
	return errors.Join(err, shutdownErr)
}
