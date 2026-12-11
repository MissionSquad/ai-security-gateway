package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	OTLPAddr, CallbackAddr, DBPath                                                                                            string
	MSQBaseURL, PublicCallbackBaseURL, APIKey, LearningWorkflowID, TriageWebhookID, TriageWebhookSecret, TriageCallbackSecret string
	SampleMaxEvents                                                                                                           int
	SampleWindow                                                                                                              time.Duration
}

func setting(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

func baseURL(raw string, public bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery ||
		(u.Scheme != "https" && (public || u.Scheme != "http")) {
		return "", fmt.Errorf("invalid base URL")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	ip := net.ParseIP(host)
	if public && (host == "localhost" || strings.HasSuffix(host, ".localhost") || !strings.Contains(host, ".") && ip == nil || ip != nil && (!ip.IsGlobalUnicast() || ip.IsPrivate())) {
		return "", fmt.Errorf("callback URL requires a public host")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func positive(key, fallback string, max int) (int, error) {
	n, err := strconv.Atoi(setting(key, fallback))
	if err != nil || n < 1 || n > max {
		return 0, fmt.Errorf("%s must be between 1 and %d", key, max)
	}
	return n, nil
}

func Load() (Config, error) {
	var c Config
	for key, dest := range map[string]*string{"MSQ_API_KEY": &c.APIKey, "MSQ_LEARNING_WORKFLOW_ID": &c.LearningWorkflowID, "MSQ_TRIAGE_WEBHOOK_ID": &c.TriageWebhookID, "MSQ_TRIAGE_WEBHOOK_SECRET": &c.TriageWebhookSecret, "MSQ_TRIAGE_CALLBACK_SECRET": &c.TriageCallbackSecret, "PUBLIC_CALLBACK_BASE_URL": &c.PublicCallbackBaseURL} {
		*dest = os.Getenv(key)
		if strings.TrimSpace(*dest) == "" {
			return c, fmt.Errorf("%s is required", key)
		}
	}
	var err error
	c.PublicCallbackBaseURL, err = baseURL(c.PublicCallbackBaseURL, true)
	if err != nil {
		return c, fmt.Errorf("PUBLIC_CALLBACK_BASE_URL: %w", err)
	}
	c.MSQBaseURL, err = baseURL(setting("MSQ_BASE_URL", "https://agents.missionsquad.ai"), false)
	if err != nil {
		return c, fmt.Errorf("MSQ_BASE_URL: %w", err)
	}
	c.OTLPAddr = setting("OTLP_LISTEN_ADDR", ":4318")
	c.CallbackAddr = setting("CALLBACK_LISTEN_ADDR", ":8443")
	c.DBPath = setting("DB_PATH", "/data/gateway.db")
	c.SampleMaxEvents, err = positive("SAMPLE_MAX_EVENTS", "50", 1000000)
	if err != nil {
		return c, err
	}
	sec, err := positive("SAMPLE_MAX_WINDOW_SEC", "300", 2147483647)
	c.SampleWindow = time.Duration(sec) * time.Second
	return c, err
}
