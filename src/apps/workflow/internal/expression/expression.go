package expression

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/logger"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/models"
)

var exprPattern = regexp.MustCompile(`\$\{\{\s*(.+?)\s*\}\}`)
var toJSONPattern = regexp.MustCompile(`^toJSON\((.+)\)$`)

// Context holds runtime state for expression evaluation. Thread-safe.
type Context struct {
	mu           sync.RWMutex
	Steps        map[string]map[string]any // key: "jobName.stepName" (scoped)
	Jobs         map[string]map[string]any
	JobStatuses  map[string]string
	finallySteps map[string]bool // steps in finally section (excluded from success()/failure())
	messageSteps map[string]bool // message steps, for the plain-text outputs miss check
	WfName       string
	WfRunID      string
	Inputs       map[string]string
	Env          map[string]string
	// Strict fails unresolved value substitution instead of embedding it; set before the run starts.
	Strict bool
}

func NewContext() *Context {
	return &Context{
		Steps:        make(map[string]map[string]any),
		Jobs:         make(map[string]map[string]any),
		JobStatuses:  make(map[string]string),
		finallySteps: make(map[string]bool),
		messageSteps: make(map[string]bool),
		Inputs:       make(map[string]string),
		Env:          make(map[string]string),
	}
}

// MarkFinallyStep marks a step as belonging to the finally section.
// Such steps are excluded from success()/failure() evaluation.
func (c *Context) MarkFinallyStep(jobName, stepName string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finallySteps[jobName+"."+stepName] = true
}

// MarkMessageStep records a message step, so a later outputs.<key> reference to
// one that completed without outputs (plain-text reply) fails with a clear error.
func (c *Context) MarkMessageStep(jobName, stepName string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.messageSteps[jobName+"."+stepName] = true
}

// MarkContinueOnError flags a failure tolerated by continue-on-error:
// steps.<name>.status keeps the raw outcome, but success()/failure() treat
// the step as non-failed (GitHub Actions conclusion semantics).
func (c *Context) MarkContinueOnError(jobName, stepName string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.Steps[jobName+"."+stepName]; ok {
		s["continue_on_error"] = true
	}
}

// SetStepResult stores a step result scoped by job name.
// Within YAML expressions, `steps.<name>` resolves against the caller-supplied jobName.
// Cross-job references use `jobs.<job>.steps.<step>`.
func (c *Context) SetStepResult(jobName, stepName, stdout string, exitCode int, status, response string,
	outputs map[string]string) {
	key := jobName + "." + stepName
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Steps[key] = map[string]any{
		"stdout":    strings.TrimSpace(stdout),
		"exit_code": exitCode,
		"status":    status,
		"response":  response,
		"outputs":   outputs,
	}
}

func (c *Context) SetJobResult(name string, steps map[string]map[string]any, status string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Jobs[name] = map[string]any{"steps": steps, "status": status}
	c.JobStatuses[name] = status
}

func (c *Context) SetJobStatusForJob(jobName, status string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.JobStatuses[jobName] = status
}

func (c *Context) resolveForJob(path, jobName string) (any, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.resolveUnsafe(path, jobName)
}

func (c *Context) resolveUnsafe(path, jobName string) (any, bool) {
	parts := strings.Split(path, ".")
	if len(parts) == 0 {
		return nil, false
	}

	switch parts[0] {
	case "steps":
		if len(parts) >= 3 {
			key := jobName + "." + parts[1]
			s, ok := c.Steps[key]
			if !ok {
				return nil, false
			}
			if parts[2] == "outputs" && len(parts) >= 4 {
				if outs, ok := s["outputs"].(map[string]string); ok {
					if v, ok := outs[parts[3]]; ok {
						return v, true
					}
				}
				return nil, false
			}
			v, ok := s[parts[2]]
			if !ok {
				return nil, false
			}
			return v, true
		}
	case "jobs":
		if len(parts) >= 3 {
			j, ok := c.Jobs[parts[1]]
			if !ok {
				return nil, false
			}
			if parts[2] == "status" {
				return j["status"], true
			}
			if parts[2] == "steps" && len(parts) >= 5 {
				stepsMap, ok := j["steps"].(map[string]map[string]any)
				if !ok {
					return nil, false
				}
				step, ok := stepsMap[parts[3]]
				if !ok {
					return nil, false
				}
				if parts[4] == "outputs" && len(parts) >= 6 {
					if outs, ok := step["outputs"].(map[string]string); ok {
						if v, ok := outs[parts[5]]; ok {
							return v, true
						}
					}
					return nil, false
				}
				v, ok := step[parts[4]]
				if !ok {
					return nil, false
				}
				return v, true
			}
			return nil, false
		}
	case "job":
		if len(parts) == 2 && parts[1] == "status" {
			if status, ok := c.JobStatuses[jobName]; ok {
				return status, true
			}
			return "", true
		}
	case "workflow":
		if len(parts) == 2 {
			switch parts[1] {
			case "name":
				return c.WfName, true
			case "run_id":
				return c.WfRunID, true
			}
		}
	case "inputs":
		if len(parts) == 2 {
			return c.Inputs[parts[1]], true
		}
	case "env":
		if len(parts) == 2 {
			return c.Env[parts[1]], true
		}
	}
	return nil, false
}

// SnapshotJobSteps returns a deep copy of steps belonging to the given job,
// with the job prefix stripped from keys (e.g., "build.compile" → "compile").
// Used for SetJobResult so cross-job references resolve by step name only.
func (c *Context) SnapshotJobSteps(jobName string) map[string]map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	prefix := jobName + "."
	out := make(map[string]map[string]any)
	for k, v := range c.Steps {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		stepName := strings.TrimPrefix(k, prefix)
		cp := make(map[string]any, len(v))
		for kk, vv := range v {
			if outs, ok := vv.(map[string]string); ok {
				outsCopy := make(map[string]string, len(outs))
				for ok2, ov := range outs {
					outsCopy[ok2] = ov
				}
				cp[kk] = outsCopy
			} else {
				cp[kk] = vv
			}
		}
		out[stepName] = cp
	}
	return out
}

// Substitute replaces each ${{ expr }} with its value; unresolved ones warn
// and stay literal (see SubstituteForJobChecked).
func Substitute(template string, ctx *Context) string {
	s, _ := SubstituteForJobChecked(template, ctx, "")
	return s
}

func SubstituteForJob(template string, ctx *Context, jobName string) string {
	s, _ := SubstituteForJobChecked(template, ctx, jobName)
	return s
}

// SubstituteForJobChecked returns an error on the first unresolved expression
// when ctx.Strict; condition (if:) operands always stay lenient.
func SubstituteForJobChecked(template string, ctx *Context, jobName string) (string, error) {
	s, _, err := substituteChecked(template, ctx, jobName)
	return s, err
}

// SubstituteValue substitutes a value field (env, workdir, docker_image, with-inputs,
// workflow_call outputs); like the command paths, a message-outputs miss fails even
// in lenient mode.
func SubstituteValue(template string, ctx *Context, jobName string) (string, error) {
	s, miss, err := substituteChecked(template, ctx, jobName)
	if err == nil && miss != "" {
		return "", errors.New(miss)
	}
	return s, err
}

func substituteChecked(template string, ctx *Context, jobName string) (string, string, error) {
	var strictErr error
	miss := ""
	out := exprPattern.ReplaceAllStringFunc(template, func(match string) string {
		inner := exprPattern.FindStringSubmatch(match)
		if len(inner) < 2 {
			return match
		}
		expr := strings.TrimSpace(inner[1])
		resolved, ok := resolveExpr(expr, match, ctx, jobName)
		if !ok {
			if ctx.Strict {
				if strictErr == nil {
					strictErr = fmt.Errorf("unresolved expression %s", match)
				}
			} else if msg := messageOutputMiss(match, expr, ctx, jobName); msg != "" {
				if miss == "" {
					miss = msg
				}
			} else if msg := stepOutputMiss(match, expr, ctx, jobName); msg != "" {
				if miss == "" {
					miss = msg
				}
			} else {
				logger.Warn("expression: unresolved " + match + " embedded literally")
			}
			return match
		}
		return resolved
	})
	if strictErr != nil {
		return "", "", strictErr
	}
	return out, miss, nil
}

// SubstituteCommandText substitutes shell=false command text; like
// SubstituteForCommand it fails on a message-outputs miss.
func SubstituteCommandText(template string, ctx *Context, jobName string) (string, error) {
	s, miss, err := substituteChecked(template, ctx, jobName)
	if err == nil && miss != "" {
		return "", errors.New(miss)
	}
	return s, err
}

// SubstituteForCommand rewrites every ${{ expr }} in a shell command into a
// $WF_E<N> environment reference and returns the bindings for those variables.
// Values then reach the shell only through the environment, so input like
// "a; rm -rf /" can never inject shell syntax into the command text.
// An expression inside a single-quoted span is the exception — the shell never
// expands variables there — so it is substituted textually with single quotes
// escaped (see emitExpr). Commands the quote scanner cannot model (comments,
// heredocs, ANSI-C quoting) lose that exception (quoteScannerUnsafe).
func SubstituteForCommand(template string, ctx *Context, jobName string) (string, map[string]string, error) {
	unsafeQuotes := quoteScannerUnsafe(template)
	if unsafeQuotes {
		logger.Warn("expression: command contains '#', '<<' or $' quoting; " +
			"single-quote inline substitution disabled, values bind to $WF_E")
	}
	bindings := make(map[string]string)
	byExpr := make(map[string]string)
	nextRef := 0
	var buildErr error
	emitExpr := func(match, exprText string, inSingle bool) string {
		resolved, ok := resolveExpr(exprText, match, ctx, jobName)
		if !ok {
			if ctx.Strict {
				if buildErr == nil {
					buildErr = fmt.Errorf("unresolved expression %s", match)
				}
			} else if msg := messageOutputMiss(match, exprText, ctx, jobName); msg != "" {
				if buildErr == nil {
					buildErr = errors.New(msg)
				}
			} else if msg := stepOutputMiss(match, exprText, ctx, jobName); msg != "" {
				if buildErr == nil {
					buildErr = errors.New(msg)
				}
			} else {
				logger.Warn("expression: unresolved " + match + " embedded literally")
			}
			return match
		}
		if inSingle && !unsafeQuotes {
			return strings.ReplaceAll(resolved, "'", `'\''`)
		}
		if ref, seen := byExpr[exprText]; seen {
			return ref
		}
		for hasWFERef(template, nextRef) {
			nextRef++
		}
		ref := fmt.Sprintf("$WF_E%d", nextRef)
		nextRef++
		byExpr[exprText] = ref
		bindings[ref[1:]] = resolved
		return ref
	}
	const exprOpen, exprClose = "${{", "}}"
	var b strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(template); {
		if strings.HasPrefix(template[i:], exprOpen) {
			if rel := strings.Index(template[i:], exprClose); rel >= len(exprOpen) {
				match := template[i : i+rel+len(exprClose)]
				if exprText := strings.TrimSpace(template[i+len(exprOpen) : i+rel]); exprText != "" {
					b.WriteString(emitExpr(match, exprText, inSingle))
					i += len(match)
					continue
				}
			}
		}
		switch template[i] {
		case '\\':
			b.WriteByte(template[i])
			if !inSingle && i+1 < len(template) {
				b.WriteByte(template[i+1])
				i += 2
				continue
			}
			i++
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
			b.WriteByte(template[i])
			i++
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
			b.WriteByte(template[i])
			i++
		default:
			b.WriteByte(template[i])
			i++
		}
	}
	if buildErr != nil {
		return "", nil, buildErr
	}
	out := b.String()
	if len(bindings) == 0 {
		return out, nil, nil
	}
	return out, bindings, nil
}

func quoteScannerUnsafe(template string) bool {
	return strings.Contains(template, "#") ||
		strings.Contains(template, "<<") ||
		strings.Contains(template, "$'")
}

func hasWFERef(template string, n int) bool {
	ref := fmt.Sprintf("$WF_E%d", n)
	for from := 0; ; {
		idx := strings.Index(template[from:], ref)
		if idx < 0 {
			return false
		}
		from += idx + len(ref)
		if from == len(template) || !isWordByte(template[from]) {
			return true
		}
	}
}

func isWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// SubstituteMessagePayload substitutes ${{ expr }} into a message-step payload.
// A JSON payload substitutes with JSON-escaped values; any other payload
// substitutes textually (SubstituteValue).
func SubstituteMessagePayload(template string, ctx *Context, jobName string) (string, error) {
	if !json.Valid([]byte(template)) {
		return SubstituteValue(template, ctx, jobName)
	}

	var strictErr error
	miss := ""
	const exprOpen, exprClose = "${{", "}}"
	var b strings.Builder
	inString := false
	for i := 0; i < len(template); {
		if strings.HasPrefix(template[i:], exprOpen) {
			if rel := strings.Index(template[i:], exprClose); rel >= len(exprOpen) {
				match := template[i : i+rel+len(exprClose)]
				if exprText := strings.TrimSpace(template[i+len(exprOpen) : i+rel]); exprText != "" {
					resolved, ok := resolveExpr(exprText, match, ctx, jobName)
					if !ok {
						if ctx.Strict {
							if strictErr == nil {
								strictErr = fmt.Errorf("unresolved expression %s", match)
							}
						} else if msg := messageOutputMiss(match, exprText, ctx, jobName); msg != "" {
							if miss == "" {
								miss = msg
							}
						} else if msg := stepOutputMiss(match, exprText, ctx, jobName); msg != "" {
							if miss == "" {
								miss = msg
							}
						} else {
							logger.Warn("expression: unresolved " + match + " embedded literally")
						}
						b.WriteString(match)
					} else if inString {
						b.WriteString(jsonEscapeStringContent(resolved))
					} else {
						b.WriteString(resolved)
					}
					i += len(match)
					continue
				}
			}
		}
		switch template[i] {
		case '\\':
			b.WriteByte(template[i])
			if inString && i+1 < len(template) {
				b.WriteByte(template[i+1])
				i += 2
				continue
			}
			i++
		case '"':
			inString = !inString
			b.WriteByte(template[i])
			i++
		default:
			b.WriteByte(template[i])
			i++
		}
	}
	if strictErr != nil {
		return "", strictErr
	}
	if miss != "" {
		return "", errors.New(miss)
	}
	return b.String(), nil
}

func jsonEscapeStringContent(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return s
	}
	out := strings.TrimSuffix(b.String(), "\n")
	return out[1 : len(out)-1]
}

func messageOutputMiss(match, expr string, ctx *Context, jobName string) string {
	path := expr
	if m := toJSONPattern.FindStringSubmatch(expr); m != nil {
		path = strings.TrimSpace(m[1])
	}
	parts := strings.Split(path, ".")
	var stepKey, stepID string
	switch {
	case parts[0] == "steps" && len(parts) == 4 && parts[2] == "outputs":
		stepKey, stepID = jobName+"."+parts[1], parts[1]
	case parts[0] == "jobs" && len(parts) == 6 && parts[2] == "steps" && parts[4] == "outputs":
		stepKey, stepID = parts[1]+"."+parts[3], parts[3]
	default:
		return ""
	}
	ctx.mu.RLock()
	defer ctx.mu.RUnlock()
	if !ctx.messageSteps[stepKey] {
		return ""
	}
	s, ok := ctx.Steps[stepKey]
	if !ok {
		return ""
	}
	if status, _ := s["status"].(string); status != models.StatusSuccess {
		return fmt.Sprintf("unresolved expression %s: message step %q did not succeed "+
			"(status %q); it produced no outputs", match, stepID, status)
	}
	if outs, ok := s["outputs"].(map[string]string); ok && len(outs) > 0 {
		return ""
	}
	return fmt.Sprintf("unresolved expression %s: message step %q produced no answer "+
		"(plain-text responders expose stdout)", match, stepID)
}

func stepOutputMiss(match, expr string, ctx *Context, jobName string) string {
	path := expr
	if m := toJSONPattern.FindStringSubmatch(expr); m != nil {
		path = strings.TrimSpace(m[1])
	}
	parts := strings.Split(path, ".")
	var stepKey, stepID, key string
	crossJob := false
	switch {
	case parts[0] == "steps" && len(parts) == 4 && parts[2] == "outputs":
		stepKey, stepID, key = jobName+"."+parts[1], parts[1], parts[3]
	case parts[0] == "jobs" && len(parts) == 6 && parts[2] == "steps" && parts[4] == "outputs":
		stepKey, stepID, key = parts[1]+"."+parts[3], parts[3], parts[5]
		crossJob = true
	default:
		return ""
	}
	ctx.mu.RLock()
	defer ctx.mu.RUnlock()
	if ctx.messageSteps[stepKey] {
		return ""
	}
	var step map[string]any
	if s, ok := ctx.Steps[stepKey]; ok {
		step = s
	} else if crossJob {
		if j, ok := ctx.Jobs[parts[1]]; ok {
			steps, _ := j["steps"].(map[string]map[string]any)
			step, _ = steps[parts[3]]
		}
	}
	if step == nil {
		return ""
	}
	if status, _ := step["status"].(string); status != models.StatusSuccess {
		return fmt.Sprintf("unresolved expression %s: step %q did not succeed "+
			"(status %q); it produced no outputs", match, stepID, status)
	}
	outs, _ := step["outputs"].(map[string]string)
	if _, ok := outs[key]; ok {
		return ""
	}
	if len(outs) == 0 {
		return fmt.Sprintf("unresolved expression %s: step %q produced no output %q "+
			"(it produced no outputs)", match, stepID, key)
	}
	produced := make([]string, 0, len(outs))
	for name := range outs {
		produced = append(produced, name)
	}
	sort.Strings(produced)
	return fmt.Sprintf("unresolved expression %s: step %q produced no output %q "+
		"(it produced: %s)", match, stepID, key, strings.Join(produced, ", "))
}

func resolveExpr(expr, orig string, ctx *Context, jobName string) (string, bool) {
	if m := toJSONPattern.FindStringSubmatch(expr); m != nil {
		val, ok := ctx.resolveForJob(strings.TrimSpace(m[1]), jobName)
		if !ok {
			return "", false
		}
		if enc, err := json.Marshal(val); err == nil {
			return string(enc), true
		}
		return orig, true
	}
	val, ok := ctx.resolveForJob(expr, jobName)
	if !ok {
		return "", false
	}
	return fmt.Sprintf("%v", val), true
}

func substituteExpr(expr string, ctx *Context, jobName, orig string) string {
	resolved, ok := resolveExpr(expr, orig, ctx, jobName)
	if !ok {
		logger.Warn("expression: unresolved " + orig + " in condition treated as empty")
		return ""
	}
	return resolved
}

// EvalConditionForJob evaluates a job/step condition. An error means the
// condition is malformed (for example unbalanced parentheses) and must be
// reported, never silently treated as false.
func EvalConditionForJob(expr string, ctx *Context, jobName string) (bool, error) {
	return evalCondition(expr, ctx, jobName, nil)
}

type statusFuncs struct {
	success func() bool
	failure func() bool
}

func EvalConditionForJobWithStatus(expr string, ctx *Context, jobName string, successFn, failureFn func() bool) (bool, error) {
	return evalCondition(expr, ctx, jobName, &statusFuncs{success: successFn, failure: failureFn})
}

func evalCondition(expr string, ctx *Context, jobName string, status *statusFuncs) (bool, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true, nil
	}

	if strings.Contains(expr, "${{") {
		expr = exprPattern.ReplaceAllStringFunc(expr, func(match string) string {
			if inner := exprPattern.FindStringSubmatch(match); len(inner) == 2 {
				return strings.TrimSpace(inner[1])
			}
			return match
		})
		expr = strings.TrimSpace(expr)
		if expr == "" {
			return true, nil
		}
	}

	if err := checkBalancedParens(expr); err != nil {
		return false, err
	}
	if err := checkClosedLiterals(expr); err != nil {
		return false, err
	}
	original := expr
	for {
		inner, unwrapped := unwrapParens(expr)
		if !unwrapped {
			break
		}
		expr = strings.TrimSpace(inner)
		if expr == "" {
			return false, fmt.Errorf("empty parentheses in condition %q", original)
		}
	}

	switch expr {
	case "always()":
		return true, nil
	case "success()":
		if status != nil && status.success != nil {
			return status.success(), nil
		}
		return allStepsSucceeded(ctx, jobName), nil
	case "failure()":
		if status != nil && status.failure != nil {
			return status.failure(), nil
		}
		return !allStepsSucceeded(ctx, jobName), nil
	}

	if parts := splitTopLevel(expr, "||"); len(parts) > 1 {
		for _, part := range parts {
			if strings.TrimSpace(part) == "" {
				return false, fmt.Errorf("dangling '||' in condition %q", expr)
			}
		}
		for _, part := range parts {
			met, err := evalCondition(strings.TrimSpace(part), ctx, jobName, status)
			if err != nil {
				return false, err
			}
			if met {
				return true, nil
			}
		}
		return false, nil
	}
	if parts := splitTopLevel(expr, "&&"); len(parts) > 1 {
		for _, part := range parts {
			if strings.TrimSpace(part) == "" {
				return false, fmt.Errorf("dangling '&&' in condition %q", expr)
			}
		}
		for _, part := range parts {
			met, err := evalCondition(strings.TrimSpace(part), ctx, jobName, status)
			if err != nil {
				return false, err
			}
			if !met {
				return false, nil
			}
		}
		return true, nil
	}
	if strings.HasPrefix(expr, "!") {
		met, err := evalCondition(strings.TrimSpace(strings.TrimPrefix(expr, "!")), ctx, jobName, status)
		if err != nil {
			return false, err
		}
		return !met, nil
	}

	return evalComparison(expr, ctx, jobName), nil
}

func substituteInline(expr string, ctx *Context, jobName string) string {
	return exprPattern.ReplaceAllStringFunc(expr, func(match string) string {
		inner := exprPattern.FindStringSubmatch(match)
		if len(inner) < 2 {
			return match
		}
		return substituteExpr(strings.TrimSpace(inner[1]), ctx, jobName, match)
	})
}

func allStepsSucceeded(ctx *Context, jobName string) bool {
	ctx.mu.RLock()
	defer ctx.mu.RUnlock()
	prefix := jobName + "."
	for key, s := range ctx.Steps {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		if ctx.finallySteps[key] {
			continue
		}
		if s["status"] == "failure" && s["continue_on_error"] != true {
			return false
		}
	}
	return true
}

type cmpOp struct {
	sym string
	fn  func(a, b float64) bool
}

var cmpOps = []cmpOp{
	{">=", func(a, b float64) bool { return a >= b }},
	{"<=", func(a, b float64) bool { return a <= b }},
	{"!=", func(a, b float64) bool { return a != b }},
	{"==", func(a, b float64) bool { return a == b }},
	{">", func(a, b float64) bool { return a > b }},
	{"<", func(a, b float64) bool { return a < b }},
}

type conditionScanner struct {
	inSingle   bool
	inDouble   bool
	tmpl       int
	parenDepth int
	negParens  bool
}

func (cs *conditionScanner) step(s string, i int) (int, bool) {
	if cs.tmpl == 0 && !cs.inSingle && !cs.inDouble && strings.HasPrefix(s[i:], "${{") {
		cs.tmpl++
		return i + 3, false
	}
	if cs.tmpl > 0 && strings.HasPrefix(s[i:], "}}") {
		cs.tmpl--
		return i + 2, false
	}
	if cs.tmpl > 0 {
		return i + 1, false
	}
	if cs.tmpl == 0 && (cs.inSingle || cs.inDouble) && s[i] == '\\' && i+1 < len(s) {
		return i + 2, false
	}
	switch c := s[i]; c {
	case '\'':
		if !cs.inDouble {
			cs.inSingle = !cs.inSingle
		}
	case '"':
		if !cs.inSingle {
			cs.inDouble = !cs.inDouble
		}
	case '(':
		if !cs.inSingle && !cs.inDouble {
			cs.parenDepth++
		}
	case ')':
		if !cs.inSingle && !cs.inDouble {
			cs.parenDepth--
			if cs.parenDepth < 0 {
				cs.negParens = true
			}
		}
	}
	return i + 1, !cs.inSingle && !cs.inDouble && cs.parenDepth == 0
}

func splitTopLevel(s, sep string) []string {
	var parts []string
	var buf strings.Builder
	var scanner conditionScanner
	for i := 0; i < len(s); {
		next, topLevel := scanner.step(s, i)
		if topLevel && strings.HasPrefix(s[i:], sep) {
			parts = append(parts, buf.String())
			buf.Reset()
			i += len(sep)
			continue
		}
		buf.WriteString(s[i:next])
		i = next
	}
	parts = append(parts, buf.String())
	return parts
}

func indexTopLevel(s, sym string) int {
	var scanner conditionScanner
	for i := 0; i < len(s); {
		next, topLevel := scanner.step(s, i)
		if topLevel && strings.HasPrefix(s[i:], sym) {
			return i
		}
		i = next
	}
	return -1
}

func indexOutsideQuotes(s, sym string) int {
	var scanner conditionScanner
	for i := 0; i < len(s); {
		inSpan := scanner.tmpl > 0
		next, _ := scanner.step(s, i)
		if !inSpan && !scanner.inSingle && !scanner.inDouble && strings.HasPrefix(s[i:], sym) {
			return i
		}
		i = next
	}
	return -1
}

func checkBalancedParens(s string) error {
	var scanner conditionScanner
	for i := 0; i < len(s); {
		next, _ := scanner.step(s, i)
		i = next
	}
	if scanner.negParens {
		return fmt.Errorf("unbalanced ')' in condition %q", s)
	}
	if scanner.parenDepth > 0 {
		return fmt.Errorf("missing %d closing ')' in condition %q", scanner.parenDepth, s)
	}
	return nil
}

func checkClosedLiterals(s string) error {
	var scanner conditionScanner
	for i := 0; i < len(s); {
		next, _ := scanner.step(s, i)
		i = next
	}
	if scanner.inSingle || scanner.inDouble {
		return fmt.Errorf("unterminated quoted string in condition %q", s)
	}
	if scanner.tmpl > 0 {
		return fmt.Errorf("unterminated ${{ in condition %q", s)
	}
	return nil
}

func unwrapParens(s string) (string, bool) {
	if !strings.HasPrefix(s, "(") {
		return s, false
	}
	var scanner conditionScanner
	for i := 0; i < len(s); {
		next, _ := scanner.step(s, i)
		if scanner.parenDepth == 0 {
			if s[next-1] == ')' && next == len(s) {
				return s[1 : next-1], true
			}
			return s, false
		}
		i = next
	}
	return s, false
}

// HasStatusFunction reports whether the condition references one of the status
// functions always()/success()/failure() outside quoted operands and ${{ }}
// blocks, so literal text like `== 'success()'` does not count. Author
// grouping parentheses do not hide the call.
// A wrapped condition unwraps like evalCondition, else skipJob drops an always-true wrapped job.
func HasStatusFunction(condition string) bool {
	if strings.Contains(condition, "${{") {
		condition = exprPattern.ReplaceAllStringFunc(condition, func(match string) string {
			if inner := exprPattern.FindStringSubmatch(match); len(inner) == 2 {
				return strings.TrimSpace(inner[1])
			}
			return match
		})
	}
	for _, fn := range []string{"always()", "success()", "failure()"} {
		if indexOutsideQuotes(condition, fn) >= 0 {
			return true
		}
	}
	return false
}

var numberLiteralPattern = regexp.MustCompile(`^-?\d+(?:\.\d+)?$`)

// ValidateCondition applies the runtime condition lexer at load time: every operand must
// be a quoted literal, number, boolean, status function, toJSON(path), or a checkRef-
// accepted reference, surfacing author mistakes as load errors, not silent verdicts.
func ValidateCondition(cond string, checkRef func(path string) error) error {
	if strings.Contains(cond, "${{") {
		cond = exprPattern.ReplaceAllStringFunc(cond, func(match string) string {
			if inner := exprPattern.FindStringSubmatch(match); len(inner) == 2 {
				return strings.TrimSpace(inner[1])
			}
			return match
		})
	}
	return validateConditionExpr(strings.TrimSpace(cond), checkRef, false)
}

func validateConditionExpr(expr string, checkRef func(path string) error, nested bool) error {
	if expr == "" {
		if nested {
			return fmt.Errorf("empty operand in condition")
		}
		return nil
	}
	if indexOutsideQuotes(expr, "===") >= 0 {
		return fmt.Errorf("invalid condition %q: use '==' instead of '==='", expr)
	}
	orig := expr
	for {
		inner, unwrapped := unwrapParens(expr)
		if !unwrapped {
			break
		}
		expr = strings.TrimSpace(inner)
		if expr == "" {
			return fmt.Errorf("empty parentheses in condition %q", orig)
		}
	}
	if parts := splitTopLevel(expr, "||"); len(parts) > 1 {
		return validateConditionParts(parts, "||", expr, checkRef)
	}
	if parts := splitTopLevel(expr, "&&"); len(parts) > 1 {
		return validateConditionParts(parts, "&&", expr, checkRef)
	}
	if strings.HasPrefix(expr, "!") {
		return validateConditionExpr(strings.TrimSpace(strings.TrimPrefix(expr, "!")), checkRef, true)
	}
	for _, op := range cmpOps {
		idx := indexTopLevel(expr, op.sym)
		if idx < 0 {
			continue
		}
		left := strings.TrimSpace(expr[:idx])
		right := strings.TrimSpace(expr[idx+len(op.sym):])
		if left == "" || right == "" {
			return fmt.Errorf("invalid condition %q: empty operand beside '%s'", expr, op.sym)
		}
		if err := validateConditionScalar(left, checkRef); err != nil {
			return err
		}
		return validateConditionScalar(right, checkRef)
	}
	return validateConditionScalar(expr, checkRef)
}

func validateConditionParts(parts []string, op, expr string, checkRef func(path string) error) error {
	for _, part := range parts {
		if strings.TrimSpace(part) == "" {
			return fmt.Errorf("dangling '%s' in condition %q", op, expr)
		}
		if err := validateConditionExpr(strings.TrimSpace(part), checkRef, true); err != nil {
			return err
		}
	}
	return nil
}

func validateConditionScalar(op string, checkRef func(path string) error) error {
	op = strings.TrimSpace(op)
	for {
		inner, unwrapped := unwrapParens(op)
		if !unwrapped {
			break
		}
		op = strings.TrimSpace(inner)
	}
	if op == "" {
		return fmt.Errorf("empty operand in condition")
	}
	if len(op) >= 2 && (op[0] == '\'' && op[len(op)-1] == '\'' || op[0] == '"' && op[len(op)-1] == '"') {
		return nil
	}
	switch op {
	case "true", "false", "success()", "failure()", "always()":
		return nil
	}
	if numberLiteralPattern.MatchString(op) {
		return nil
	}
	if m := toJSONPattern.FindStringSubmatch(op); m != nil {
		return checkRef(strings.TrimSpace(m[1]))
	}
	if strings.HasSuffix(op, "()") && !strings.ContainsAny(op, " \t") {
		return fmt.Errorf("unknown function %q in condition (supported: success(), failure(), always())", op)
	}
	return checkRef(op)
}

func evalComparison(expr string, ctx *Context, jobName string) bool {
	for _, op := range cmpOps {
		idx := indexTopLevel(expr, op.sym)
		if idx < 0 {
			continue
		}
		left := strings.TrimSpace(expr[:idx])
		right := strings.TrimSpace(expr[idx+len(op.sym):])
		lv := coerce(left, ctx, jobName)
		rv := coerce(right, ctx, jobName)

		lf, lok := toFloat(lv)
		rf, rok := toFloat(rv)
		if lok && rok {
			return op.fn(lf, rf)
		}
		ls := fmt.Sprintf("%v", lv)
		rs := fmt.Sprintf("%v", rv)
		switch op.sym {
		case "==":
			return ls == rs
		case "!=":
			return ls != rs
		}
		return false
	}
	return truthy(coerce(expr, ctx, jobName))
}

func truthy(v any) bool {
	switch n := v.(type) {
	case bool:
		return n
	case int:
		return n != 0
	case float64:
		return n != 0
	case string:
		return n != "" && !strings.EqualFold(n, "false")
	}
	return v != nil
}

func coerce(token string, ctx *Context, jobName string) any {
	token = strings.TrimSpace(token)
	if strings.Contains(token, "${{") {
		token = strings.TrimSpace(substituteInline(token, ctx, jobName))
	}
	for {
		inner, unwrapped := unwrapParens(token)
		if !unwrapped {
			break
		}
		token = strings.TrimSpace(inner)
		if token == "" {
			return token
		}
	}
	if (strings.HasPrefix(token, `"`) && strings.HasSuffix(token, `"`)) ||
		(strings.HasPrefix(token, `'`) && strings.HasSuffix(token, `'`)) {
		return token[1 : len(token)-1]
	}
	if token == "true" {
		return true
	}
	if token == "false" {
		return false
	}
	if i, err := strconv.Atoi(token); err == nil {
		return i
	}
	if f, err := strconv.ParseFloat(token, 64); err == nil {
		return f
	}
	if val, ok := ctx.resolveForJob(token, jobName); ok {
		return val
	}
	if isContextPath(token) {
		logger.Warn("expression: unresolved " + token + " in condition treated as empty")
		return ""
	}
	return token
}

func isContextPath(token string) bool {
	for _, root := range []string{"steps", "jobs", "job", "workflow", "inputs", "env"} {
		if strings.HasPrefix(token, root+".") {
			return true
		}
	}
	return false
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case float64:
		return n, true
	case string:
		f, err := strconv.ParseFloat(n, 64)
		return f, err == nil
	}
	return 0, false
}
