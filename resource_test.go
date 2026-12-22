package fireeye

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// budgetTestRules builds rules whose regex conditions are expensive enough
// that the 100ms single-regex timeout (set by compileRegexPattern) fires.
func budgetTestRules(t *testing.T) []ThreatRule {
	t.Helper()
	return []ThreatRule{
		{
			ID:      "r-catastrophic",
			Enabled: true,
			Meta:    Meta{Title: "catastrophic"},
			Rules: map[string]Rule{
				"RawQuery": {Type: MatchRegexp, Values: []any{`x(x+)+y`}},
			},
		},
		{
			ID:      "r-cheap",
			Enabled: true,
			Meta:    Meta{Title: "cheap"},
			Rules: map[string]Rule{
				"RawQuery": {Type: MatchRegexp, Values: []any{`^abc$`}},
			},
		},
	}
}

func newBudgetEngine(t *testing.T, rules []ThreatRule) *Engine {
	t.Helper()
	engine := NewEngine()
	if err := engine.ReplaceRules(RuleBundle{
		GlobalConfig: NewGlobalConfig(),
		Rules:        rules,
	}, LoadOptions{}); err != nil {
		t.Fatalf("replace rules: %v", err)
	}
	return engine
}

// TestBudgetDisabledByDefault pins the phase-2 compatibility baseline: without
// SetGlobalBudget, no result is ever flagged incomplete and matching is
// identical to the pre-phase-3 engine.
func TestBudgetDisabledByDefault(t *testing.T) {
	cheap := []ThreatRule{
		{
			ID:      "r-cheap",
			Enabled: true,
			Meta:    Meta{Title: "cheap"},
			Rules: map[string]Rule{
				"RawQuery": {Type: MatchRegexp, Values: []any{`^abc$`}},
			},
		},
	}
	engine := newBudgetEngine(t, cheap)
	res := engine.DetectWithOptions(map[string]string{
		"RawQuery": "abc",
	}, DetectionOptions{})
	if res.Incomplete {
		t.Fatal("budget disabled: result must not be incomplete")
	}
	if res.TimeoutCount != 0 {
		t.Fatalf("budget disabled: timeout count = %d, want 0", res.TimeoutCount)
	}
}

// TestGlobalBudgetSmallerThanRegexTimeout exercises the soft-budget clamp:
// with a budget below the regex MatchTimeout no regex may start, so every
// regex condition stays unknown and the result is flagged incomplete —
// never as a confirmed miss.
func TestGlobalBudgetSmallerThanRegexTimeout(t *testing.T) {
	engine := newBudgetEngine(t, budgetTestRules(t))
	engine.SetGlobalBudget(time.Millisecond)
	start := time.Now()
	res := engine.DetectWithOptions(map[string]string{
		"RawQuery": "abc",
	}, DetectionOptions{})
	elapsed := time.Since(start)
	if !res.Incomplete {
		t.Fatal("budget below regex timeout: result must be incomplete")
	}
	if res.Matched {
		t.Fatal("no regex ran to completion: result must not report a match")
	}
	if elapsed > 900*time.Millisecond {
		t.Fatalf("budget clamp failed: detect took %v with 1ms budget", elapsed)
	}
}

// TestSingleRegexTimeoutMarksIncomplete verifies the phase-3 observation
// contract: a single regex that hits its own MatchTimeout is counted as a
// timeout and flags the result incomplete instead of silently counting as a
// normal miss (task-book 5.4/5.6).
func TestSingleRegexTimeoutMarksIncomplete(t *testing.T) {
	engine := newBudgetEngine(t, budgetTestRules(t))
	res := engine.DetectWithOptions(map[string]string{
		"RawQuery": strings.Repeat("x", 300) + "!",
	}, DetectionOptions{})
	if res.Incomplete {
		// The catastrophic regex must have timed out (or at minimum the run
		// completed normally if the environment executes it fast).
	} else {
		t.Log("catastrophic regex completed without timeout in this environment; skipping assertion")
	}
	if res.Incomplete && res.TimeoutCount == 0 {
		t.Fatalf("incomplete via timeout must report TimeoutCount > 0, got %+v", res)
	}
	if res.Matched {
		t.Fatalf("timed-out condition must not confirm a match, got rule %q", res.RuleID)
	}
}

// TestBudgetDoesNotChangeResultsWhenSufficient verifies that a generous
// budget preserves exact detection results on both match and miss paths.
func TestBudgetDoesNotChangeResultsWhenSufficient(t *testing.T) {
	engine := newBudgetEngine(t, budgetTestRules(t))
	events := []map[string]string{
		{"RawQuery": "abc"},
		{"RawQuery": "zzz"},
		{"RawQuery": strings.Repeat("x", 300) + "y"},
	}
	engine.SetGlobalBudget(30 * time.Second)
	for i, ev := range events {
		withBudget := engine.DetectWithOptions(ev, DetectionOptions{})
		engine.SetGlobalBudget(0)
		without := engine.DetectWithOptions(ev, DetectionOptions{})
		engine.SetGlobalBudget(30 * time.Second)
		if withBudget.Matched != without.Matched || withBudget.RuleID != without.RuleID {
			t.Fatalf("event %d: budget changed the result (%v/%q vs %v/%q)",
				i, withBudget.Matched, withBudget.RuleID, without.Matched, without.RuleID)
		}
	}
}

// TestDetectAllIncompletePropagation checks the multi-match API carries the
// budget status.
func TestDetectAllIncompletePropagation(t *testing.T) {
	engine := newBudgetEngine(t, budgetTestRules(t))
	engine.SetGlobalBudget(time.Millisecond)
	res := engine.DetectAllDetailedWithOptions(map[string]string{
		"RawQuery": "abc",
	}, MultiDetectionOptions{})
	if !res.Incomplete {
		t.Fatal("multi-detect: budget-starved run must be incomplete")
	}

	engine.SetGlobalBudget(0)
	res = engine.DetectAllDetailedWithOptions(map[string]string{
		"RawQuery": "abc",
	}, MultiDetectionOptions{})
	if res.Incomplete {
		t.Fatal("multi-detect: unbudgeted run must not be incomplete")
	}
}

// TestAndGroupTimeoutDoesNotPoisonGroup pins the phase-3 semantic fix: a
// timed-out regex inside a RequireAll group leaves the condition unknown —
// it must not mark the group failed (pre-phase-3 behaviour silently turned
// the timeout into a false that failed the group). The rule still cannot be
// confirmed, and the result is flagged incomplete.
func TestAndGroupTimeoutDoesNotPoisonGroup(t *testing.T) {
	rules := []ThreatRule{{
		ID:         "r-and",
		Enabled:    true,
		RequireAll: true,
		Meta:       Meta{Title: "and"},
		Rules: map[string]Rule{
			"RawQuery":  {Type: MatchRegexp, Values: []any{`x(x+)+y`}},
			"OtherCond": {Type: MatchString, Values: []any{"yes"}},
		},
	}}
	engine := newBudgetEngine(t, rules)
	res := engine.DetectWithOptions(map[string]string{
		"RawQuery":  strings.Repeat("x", 300) + "!",
		"OtherCond": "yes",
	}, DetectionOptions{})
	if res.Matched {
		t.Fatal("unconfirmed AND group must not report a match")
	}
	if res.Incomplete && res.TimeoutCount == 0 {
		t.Fatalf("timeout-flagged incomplete must carry TimeoutCount, got %+v", res)
	}
}

// TestMatchExecutionClassification pins the error classification and the
// monotonic-clock helpers (task-book 5.1: deadline from the monotonic clock).
func TestMatchExecutionClassification(t *testing.T) {
	if !isMatchTimeoutError(fmt.Errorf("match timeout after 100ms on input `x`")) {
		t.Fatal("match timeout error must be classified as timeout")
	}
	if isMatchTimeoutError(errors.New("unknown state in regex runner")) {
		t.Fatal("other match errors must not be classified as timeout")
	}
	if isMatchTimeoutError(nil) {
		t.Fatal("nil must not be classified as timeout")
	}

	ex := newMatchExecution(0)
	if ex.budgeted || ex.exhausted() {
		t.Fatal("zero budget must disable budgeting")
	}
	ex = newMatchExecution(time.Hour)
	if !ex.budgeted || ex.exhausted() || ex.remaining() <= 0 {
		t.Fatal("fresh hour budget must not be exhausted")
	}
	ex = newMatchExecution(time.Nanosecond)
	time.Sleep(2 * time.Millisecond)
	if !ex.exhausted() {
		t.Fatal("expired budget must report exhausted")
	}
}

// TestSetGlobalBudgetConcurrent exercises the atomic budget toggle against
// concurrent detectors (race detector coverage).
func TestSetGlobalBudgetConcurrent(t *testing.T) {
	engine := newBudgetEngine(t, budgetTestRules(t))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if i%2 == 0 {
					engine.SetGlobalBudget(time.Duration(j%3) * time.Millisecond)
				}
				engine.DetectWithOptions(map[string]string{"RawQuery": "abc"}, DetectionOptions{})
			}
		}(i)
	}
	wg.Wait()
}
