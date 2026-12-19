// Package filter validates, compiles, and atomically installs service rules.
package filter

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/parser"
	"github.com/MissionSquad/keensoc/internal/otlp"
	"gopkg.in/yaml.v3"
)

type Engine struct {
	env   *cel.Env
	mu    sync.RWMutex
	rules map[string]*CompiledServiceRule
}
type CompiledServiceRule struct {
	ServiceName        string
	BatchSize          int
	Window             time.Duration
	includes, excludes []cel.Program
	fields             map[string]cel.Program
}

// hasIndex extends CEL's has macro to support optional map entries such as
// has(attributes["request.id"]). Ordinary field selection retains CEL semantics.
func hasIndex(eh parser.ExprHelper, target ast.Expr, args []ast.Expr) (ast.Expr, *common.Error) {
	arg := args[0]
	if arg.Kind() == ast.CallKind {
		call := arg.AsCall()
		if call.FunctionName() == operators.Index && len(call.Args()) == 2 {
			return eh.NewCall(operators.In, call.Args()[1], call.Args()[0]), nil
		}
	}
	if arg.Kind() == ast.SelectKind {
		s := arg.AsSelect()
		return eh.NewPresenceTest(s.Operand(), s.FieldName()), nil
	}
	return nil, eh.NewError(arg.ID(), "has requires a field selection or map index")
}

func New() (*Engine, error) {
	env, err := cel.NewEnv(cel.Variable("signal_type", cel.StringType), cel.Variable("service_name", cel.StringType), cel.Variable("time_unix_nano", cel.IntType), cel.Variable("severity_number", cel.IntType), cel.Variable("body", cel.StringType), cel.Variable("attributes", cel.MapType(cel.StringType, cel.DynType)), cel.Variable("resource_attrs", cel.MapType(cel.StringType, cel.DynType)), cel.Macros(parser.NewGlobalMacro("has", 1, hasIndex)))
	if err != nil {
		return nil, err
	}
	return &Engine{env: env, rules: map[string]*CompiledServiceRule{}}, nil
}
func (e *Engine) CompileAndValidate(src string) (*CompiledServiceRule, error) {
	var c config
	dec := yaml.NewDecoder(strings.NewReader(src))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("rule must contain exactly one YAML document")
	}
	if c.Version != "1.0" {
		return nil, fmt.Errorf("version must be 1.0")
	}
	if strings.TrimSpace(c.ServiceName) == "" {
		return nil, fmt.Errorf("service_name is required")
	}
	r := &CompiledServiceRule{ServiceName: c.ServiceName, BatchSize: 25, Window: 15 * time.Second, fields: map[string]cel.Program{}}
	if c.Routing.Size != nil {
		if *c.Routing.Size <= 0 || *c.Routing.Size > 10000 {
			return nil, fmt.Errorf("max_batch_size must be between 1 and 10000")
		}
		r.BatchSize = *c.Routing.Size
	}
	if c.Routing.Window != nil {
		if *c.Routing.Window <= 0 || int64(*c.Routing.Window) > math.MaxInt64/int64(time.Second) {
			return nil, fmt.Errorf("batch_window_seconds must be positive")
		}
		r.Window = time.Duration(*c.Routing.Window) * time.Second
	}
	compile := func(src string, boolean bool) (cel.Program, error) {
		a, issues := e.env.Compile(src)
		if issues.Err() != nil {
			return nil, issues.Err()
		}
		if boolean && a.OutputType() != cel.BoolType {
			return nil, fmt.Errorf("condition must return bool")
		}
		return e.env.Program(a, cel.CostLimit(10000))
	}
	for i, src := range c.Filtering.Include {
		p, err := compile(src, true)
		if err != nil {
			return nil, fmt.Errorf("filtering.include_conditions[%d]: invalid CEL expression or result type", i)
		}
		r.includes = append(r.includes, p)
	}
	for i, src := range c.Filtering.Exclude {
		p, err := compile(src, true)
		if err != nil {
			return nil, fmt.Errorf("filtering.exclude_conditions[%d]: invalid CEL expression or result type", i)
		}
		r.excludes = append(r.excludes, p)
	}
	for name, src := range c.Extraction.Fields {
		if name == "" {
			return nil, fmt.Errorf("field name is empty")
		}
		p, err := compile(src, false)
		if err != nil {
			return nil, fmt.Errorf("extraction.fields.%s: invalid CEL expression", name)
		}
		r.fields[name] = p
	}
	return r, nil
}
func (e *Engine) Install(r *CompiledServiceRule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules[r.ServiceName] = r
}
func (e *Engine) Lookup(name string) *CompiledServiceRule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.rules[name]
}
func (r *CompiledServiceRule) Evaluate(ev otlp.Event) (map[string]any, error) {
	result, _, err := r.evaluate(ev, false)
	return result, err
}

// EvaluateDetailed shares the production evaluator and supplies safe condition attribution.
func (r *CompiledServiceRule) EvaluateDetailed(ev otlp.Event) (result map[string]any, reason string, failure error) {
	return r.evaluate(ev, true)
}
func (r *CompiledServiceRule) evaluate(ev otlp.Event, explain bool) (result map[string]any, reason string, failure error) {
	vars := map[string]any{"signal_type": ev.SignalType, "service_name": ev.ServiceName, "time_unix_nano": ev.TimestampNano, "severity_number": ev.SeverityNumber, "body": ev.Body, "attributes": ev.Attributes, "resource_attrs": ev.ResourceAttrs}
	matches := func(p cel.Program) (bool, error) {
		v, _, err := p.Eval(vars)
		if err != nil {
			return false, err
		}
		b, ok := v.Value().(bool)
		if !ok {
			return false, fmt.Errorf("condition returned non-boolean")
		}
		return b, nil
	}
	for i, p := range r.excludes {
		b, err := matches(p)
		if err != nil {
			return nil, fmt.Sprintf("filtering.exclude_conditions[%d]: evaluation failed", i), err
		}
		if b {
			if explain {
				reason = fmt.Sprintf("exclude_conditions[%d]", i)
			}
			return nil, reason, nil
		}
	}
	included := false
	for i, p := range r.includes {
		b, err := matches(p)
		if err != nil {
			return nil, fmt.Sprintf("filtering.include_conditions[%d]: evaluation failed", i), err
		}
		if b {
			included = true
			if explain {
				reason = fmt.Sprintf("include_conditions[%d]", i)
			}
			break
		}
	}
	if !included {
		return nil, "No include matched", nil
	}
	result = map[string]any{}
	for name, p := range r.fields {
		v, _, err := p.Eval(vars)
		if err != nil {
			return nil, "extraction.fields." + name + ": evaluation failed", fmt.Errorf("extract %s: %w", name, err)
		}
		native, err := jsonValue(v)
		if err != nil {
			return nil, "extraction.fields." + name + ": evaluation failed", fmt.Errorf("extract %s: %w", name, err)
		}
		result[name] = native
	}
	return result, reason, nil
}

// jsonValue converts CEL containers recursively without rounding integer nanoseconds.
func jsonValue(v ref.Val) (any, error) {
	if v == types.NullValue {
		return nil, nil
	}
	if m, ok := v.(traits.Mapper); ok {
		out := map[string]any{}
		it := m.Iterator()
		for it.HasNext() == types.True {
			k := it.Next()
			key, ok := k.Value().(string)
			if !ok {
				return nil, fmt.Errorf("JSON object keys must be strings")
			}
			value, err := jsonValue(m.Get(k))
			if err != nil {
				return nil, err
			}
			out[key] = value
		}
		return out, nil
	}
	if l, ok := v.(traits.Lister); ok {
		out := make([]any, 0)
		for i := types.Int(0); i < l.Size().(types.Int); i++ {
			value, err := jsonValue(l.Get(i))
			if err != nil {
				return nil, err
			}
			out = append(out, value)
		}
		return out, nil
	}
	value := v.Value()
	if _, err := json.Marshal(value); err != nil {
		return nil, err
	}
	return value, nil
}

// HasField checks whether a rule can emit at least one permitted output.
func (r *CompiledServiceRule) HasField(allowed func(string) bool) bool {
	for name := range r.fields {
		if allowed(name) {
			return true
		}
	}
	return false
}
