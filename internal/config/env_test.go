package config

import "testing"

func TestLoad(t *testing.T) {
	for _, key := range []string{"MSQ_API_KEY", "MSQ_LEARNING_WORKFLOW_ID", "MSQ_TRIAGE_WEBHOOK_ID", "MSQ_TRIAGE_WEBHOOK_SECRET", "MSQ_TRIAGE_CALLBACK_SECRET"} {
		t.Setenv(key, "test")
	}
	t.Setenv("PUBLIC_CALLBACK_BASE_URL", "https://callbacks.example.com/")
	c, err := Load()
	if err != nil || c.PublicCallbackBaseURL != "https://callbacks.example.com" || c.SampleMaxEvents != 50 {
		t.Fatal(c, err)
	}
	for _, url := range []string{"http://example.com", "https://user:pass@example.com", "https://127.0.0.1", "https://localhost", "https://example.com?x=y"} {
		t.Setenv("PUBLIC_CALLBACK_BASE_URL", url)
		if _, err := Load(); err == nil {
			t.Errorf("accepted %s", url)
		}
	}
}

func TestPairingRequiresUnambiguousTLS(t *testing.T) {
	for _, key := range []string{"MSQ_API_KEY", "MSQ_BASE_URL", "MSQ_LEARNING_WORKFLOW_ID", "PUBLIC_CALLBACK_BASE_URL", "MSQ_TRIAGE_WEBHOOK_ID", "MSQ_TRIAGE_WEBHOOK_SECRET", "MSQ_TRIAGE_CALLBACK_SECRET", "CALLBACK_LISTEN_ADDR"} {
		t.Setenv(key, "")
	}
	t.Setenv("KEENSOC_GATEWAY_TOKEN", "ksg_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	for _, url := range []string{"", "http://test.keensoc.ai", "https://a:b@example.com", "https://example.com?token=a"} {
		t.Setenv("KEENSOC_API_URL", url)
		if _, err := Load(); err == nil {
			t.Fatal(url)
		}
	}
	t.Setenv("KEENSOC_API_URL", "https://test.keensoc.ai/")
	if cfg, err := Load(); err != nil || cfg.CallbackAddr != "" || cfg.EdgeURL != "https://test.keensoc.ai" {
		t.Fatal(err)
	}
	t.Setenv("MSQ_API_KEY", "other")
	if _, err := Load(); err == nil {
		t.Fatal("conflicting mode")
	}
}
