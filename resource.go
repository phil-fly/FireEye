package fireeye

import (
	"errors"
	"math"
	"strings"
	"time"

	"github.com/dlclark/regexp2"
)

// Phase 3: independent resource protection. The budget is orthogonal to
// detection semantics: every outcome that the budget influences is reported
// through matchExecution and surfaced on DetectionResult.Incomplete /
// TimeoutCount, so a budget-truncated run can never be counted as a
// confirmed miss (task-book 5.4/5.6).

// errBudgetExhausted marks the internal "skip" outcome of a regex condition
// that was not started because the budget could no longer cover its
// configured MatchTimeout. It never escapes to callers: at the call sites it
// only updates the execution counters and flags the result incomplete.
var errBudgetExhausted = errors.New("detection budget exhausted before regex start")

// matchExecution is the request-local execution context of one
// matchTree/matchAll call (task-book 5.4). It is created at the matchTree
// entry, owned by a single request, and never shared across requests.
type matchExecution struct {
	// deadline is computed from the monotonic clock (time.Now bases its
	// wall reading on the monotonic clock in Go, so time.Since/time.Until
	// are immune to wall-clock adjustments).
	deadline time.Time
	budgeted bool

	// now is an optional clock override for deterministic tests; nil means
	// time.Now. Production executions never set it.
	now func() time.Time

	completedRegexCount int64 // regex executions that ran to completion (match or no-match)
	skippedRegexCount   int64 // regex conditions not started because the budget could not cover their MatchTimeout
	timeoutRegexCount   int64 // regex executions classified as match-timeout (single-regex timeout)
	otherErrorCount     int64 // regex executions that failed with a non-timeout error

	// metrics is set by engine-driven executions (matchTree/matchAll) so
	// that EVERY regexp2 match — including the verifyOK full-rule re-check —
	// is accounted once in the engine counters (review round-3 P2-2). It is
	// nil for standalone/non-engine calls, which then skip accounting.
	metrics *prefilterMetrics

	incomplete bool // true when any regex condition ended unknown
}

func newMatchExecution(budget time.Duration) *matchExecution {
	if budget <= 0 {
		return &matchExecution{}
	}
	return &matchExecution{budgeted: true, deadline: time.Now().Add(budget)}
}

func (ex *matchExecution) nowFunc() time.Time {
	if ex != nil && ex.now != nil {
		return ex.now()
	}
	return time.Now()
}

// remaining returns the remaining budget; MaxInt64 when unbudgeted or nil.
func (ex *matchExecution) remaining() time.Duration {
	if ex == nil || !ex.budgeted {
		return time.Duration(math.MaxInt64)
	}
	return ex.deadline.Sub(ex.nowFunc())
}

// exhausted reports whether the deadline has passed. A nil execution is
// unbudgeted and never exhausted.
func (ex *matchExecution) exhausted() bool {
	return ex != nil && ex.budgeted && !ex.deadline.IsZero() && ex.nowFunc().After(ex.deadline)
}

func (ex *matchExecution) markIncomplete() {
	if ex != nil {
		ex.incomplete = true
	}
}

// isMatchTimeoutError classifies a regexp2 match error. regexp2 v1.11.4
// returns an untyped fmt.Errorf("match timeout after ...") (there is no
// exported sentinel), so the classification pins the message prefix and is
// regression-tested against the real runner.
func isMatchTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	return strings.HasPrefix(err.Error(), "match timeout after ")
}

// matchRegexBudgeted executes one regex condition under the budget.
//
// Soft-budget contract (task-book 5.1/5.2): a regex whose own MatchTimeout
// exceeds the remaining budget is never started; the condition stays unknown
// (skippedRegexCount++ and the result is marked incomplete). Therefore every
// regex that does start has MatchTimeout <= remaining-at-start, which bounds
// the total deadline overshoot by the MatchTimeout of the last started regex
// (100ms with the engine's default configuration) plus at most one
// acScanDeadlineCheckInterval chunk of AC scan processing per scan
// (review round-2 P1-4: the automaton polls the deadline periodically).
// Shared regexp2 instances are never mutated (task-book 5.3): their runner
// cache makes copying unsafe, so no per-call timeout clamping is attempted.
func (tm *Engine) matchRegexBudgeted(ex *matchExecution, re *regexp2.Regexp, value string) (bool, error) {
	if ex != nil {
		if ex.exhausted() || re.MatchTimeout > ex.remaining() {
			ex.skippedRegexCount++
			ex.markIncomplete()
			return false, errBudgetExhausted
		}
	}
	// Exactly ONE accounting per regexp2 entry, scoped to the engine that
	// owns this call (review round-3 P2-1: the previous code added twice
	// whenever ex != nil, which is the normal engine path). The verifyOK
	// full-rule re-check records its own entry via ex.metrics, so the
	// counters cover ALL regexp2 work, not just this indexed path.
	tm.pfMetrics.regexExecutedCount.Add(1)
	start := time.Now()
	matched, err := re.MatchString(value)
	tm.pfMetrics.regexExecutedNanos.Add(int64(time.Since(start)))
	if ex != nil {
		if err != nil {
			if isMatchTimeoutError(err) {
				ex.timeoutRegexCount++
				ex.markIncomplete()
			} else {
				ex.otherErrorCount++
				ex.markIncomplete()
			}
			return matched, err
		}
		ex.completedRegexCount++
	}
	return matched, nil
}
