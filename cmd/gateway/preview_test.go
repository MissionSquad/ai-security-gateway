package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPreviewReceivesTelemetryWithoutCredentials(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- servePreview(ctx, listener, logger) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("preview shutdown timed out")
		}
		logs := output.String()
		if strings.Count(logs, `"service":"example","signal":"log"`) != 1 || strings.Count(logs, `"service":"example","signal":"trace"`) != 1 {
			t.Errorf("missing or duplicate service/signal records: %s", logs)
		}
		if strings.Contains(logs, "PRIVATE") {
			t.Error("preview exposed event contents")
		}
	}()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
	for _, request := range []struct {
		path, body string
		status     int
	}{
		{"/v1/logs", `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"example"}},{"key":"secret","value":{"stringValue":"PRIVATE-resource"}}]},"scopeLogs":[{"logRecords":[{"body":{"stringValue":"PRIVATE-body"},"attributes":[{"key":"token","value":{"stringValue":"PRIVATE-attribute"}}]},{"body":{"stringValue":"PRIVATE-duplicate"}}]}]}]}`, 200},
		{"/v1/traces", `{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"example"}}]},"scopeSpans":[{"spans":[{"name":"PRIVATE-span"}]}]}]}`, 200},
		{"/v1/logs", `{"invalid":true}`, 400},
		{"/callbacks/learning", `{}`, 404},
	} {
		resp, err := client.Post("http://"+listener.Addr().String()+request.path, "application/json", strings.NewReader(request.body))
		if err != nil {
			t.Fatal(err)
		}
		_, readErr := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		if resp.StatusCode != request.status {
			t.Errorf("%s: got %d, want %d", request.path, resp.StatusCode, request.status)
		}
	}
}

func TestPreviewReturnsServerError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := servePreview(ctx, listener, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))); err == nil {
		t.Fatal("closed listener should return a server error")
	}
}

func TestPreviewDoesNotLoadProductionConfiguration(t *testing.T) {
	t.Setenv("MSQ_API_KEY", "")
	t.Setenv("PUBLIC_CALLBACK_BASE_URL", "invalid")
	t.Setenv("DB_PATH", "/nonexistent/preview.db")
	t.Setenv("OTLP_LISTEN_ADDR", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runPreview(ctx); err != nil {
		t.Fatal(err)
	}
}
