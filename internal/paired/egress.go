package paired

import (
	"github.com/MissionSquad/ai-security-gateway/internal/otlp"
	"strings"
	"unicode"
)

func validName(s string) bool {
	return s != "__proto__" && s != "constructor" && s != "prototype" && len(s) <= 256 && strings.TrimSpace(s) != "" && strings.IndexFunc(s, unicode.IsControl) < 0
}

func scalar(v any) bool {
	switch value := v.(type) {
	case int, int32, int64, uint64, float64, bool:
		return true
	case string:
		return len(value) <= 128 && strings.IndexFunc(value, unicode.IsControl) < 0
	}
	return false
}

func attributes(fields map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range fields {
		switch k {
		case "http.status_code", "http.response.status_code", "client.address", "enduser.id", "user.id", "host.name", "event.type", "event.outcome", "service.name":
			if scalar(v) {
				out[k] = v
			}
		}
	}
	return out
}

// Evaluate against the same projection used for learning. A generated expression
// must not bypass the field policy by aliasing raw body or credential attributes.
func Sanitize(event otlp.Event) otlp.Event {
	event.Body = ""
	event.Attributes = attributes(event.Attributes)
	event.ResourceAttrs = attributes(event.ResourceAttrs)
	return event
}

func allowedField(k string) bool {
	switch k {
	case "status_code", "severity_number", "timestamp", "source_ip", "user_id", "host", "event_type", "outcome":
		return true
	}
	return false
}

func Project(fields map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range fields {
		if allowedField(k) && scalar(v) {
			out[k] = v
		}
	}
	return out
}
