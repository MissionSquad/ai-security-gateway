package otlp

import (
	"encoding/base64"
	"encoding/json"
	common "go.opentelemetry.io/proto/otlp/common/v1"
)

func service(a map[string]any) string {
	if s, ok := a["service.name"].(string); ok && s != "" {
		return s
	}
	return "unknown"
}
func attrs(kvs []*common.KeyValue) map[string]any {
	m := make(map[string]any, len(kvs))
	for _, kv := range kvs {
		if kv != nil {
			m[kv.Key] = value(kv.Value)
		}
	}
	return m
}
func value(v *common.AnyValue) any {
	if v == nil {
		return nil
	}
	switch x := v.Value.(type) {
	case *common.AnyValue_StringValue:
		return x.StringValue
	case *common.AnyValue_BoolValue:
		return x.BoolValue
	case *common.AnyValue_IntValue:
		return x.IntValue
	case *common.AnyValue_DoubleValue:
		return x.DoubleValue
	case *common.AnyValue_BytesValue:
		return base64.StdEncoding.EncodeToString(x.BytesValue)
	case *common.AnyValue_ArrayValue:
		a := make([]any, 0, len(x.ArrayValue.GetValues()))
		for _, v := range x.ArrayValue.GetValues() {
			a = append(a, value(v))
		}
		return a
	case *common.AnyValue_KvlistValue:
		return attrs(x.KvlistValue.GetValues())
	default:
		return nil
	}
}

func body(v *common.AnyValue) string {
	x := value(v)
	if x == nil {
		return ""
	}
	if s, ok := x.(string); ok {
		return s
	}
	b, _ := json.Marshal(x)
	return string(b)
}
