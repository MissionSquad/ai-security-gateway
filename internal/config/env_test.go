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
