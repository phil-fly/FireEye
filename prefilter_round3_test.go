package fireeye

import (
	"strings"
	"testing"
	"time"

	"github.com/phil-fly/FireEye/acextract"
)

// Regression suite for FireEye PR #2 review round 3 (head 7a6315e):
// the cache-key budget window, guaranteed direct-path re-verification,
// unbounded preprocessing, and the regex accounting / R_t defects.

// --- round-3 P1-1: cache-key hashing must be outside the detection budget ----

// TestCacheKeyHashNotChargedToBudget pins the root cause of the CI Run #17
// failure: generateCacheKey (SHA256 over the event) can take tens of ms on a
// large field. It must be computed BEFORE the matchExecution budget starts,
// so a slow machine cannot spend the whole detection budget on hashing and
// drop the guaranteed exact-value candidate that was already determined.
func TestCacheKeyHashNotChargedToBudget(t *testing.T) {
	// A 1ms budget that the 64MB SHA256 cannot fit into on ANY machine
	// (measured ~40ms even on fast hardware), yet ample for the trivial
	// exact-value lookup. If hashing were inside the window, the guaranteed
	// candidate would be lost — the exact CI Run #17 failure. This asserts
	// the structural fix (cache key computed before the budget starts) with
	// a deterministic precondition, not a machine-speed-dependent one.
	big := strings.Repeat("abcdefghij", 6400000) // 64 MB
	engine := newBudgetEngine(t, p1Rules())
	engine.SetPrimaryFields([]string{"Method", "RawQuery"})
	engine.SetGlobalBudget(time.Millisecond)

	keyStart := time.Now()
	_ = generateCacheKey(map[string]string{"Method": "GET", "RawQuery": big}, false)
	keyCost := time.Since(keyStart)
	if keyCost <= time.Millisecond {
		t.Fatalf("unexpected: 64MB cache-key hash finished in %v (<= 1ms budget); precondition broken", keyCost)
	}

	res, rule := engine.DetectDetailed(map[string]string{
		"Method":   "GET", // guaranteed exact-value hit
		"RawQuery": big,   // huge field whose hash alone exceeds the budget
	})
	if !res.Matched || rule.ID != "r-guaranteed" {
		t.Fatalf("P1-1: guaranteed hit dropped after expensive cache-key hashing (keyCost=%v): matched=%v rule=%s",
			keyCost, res.Matched, rule.ID)
	}
	if !res.Incomplete {
		t.Fatal("P1-1: the truncated run must stay flagged incomplete")
	}
}

// TestExactHitsCollectedBeforeACScan is the structural guarantee behind P1-1:
// exact-value candidates for ALL fields are collected in phase A before any
// budget-consuming phase-B work (AC scan / regex / scan rules). Round-4 P1-3
// made phase-A bucket traversals budget-bounded too, so racing a wall-clock
// deadline against phase A is inherently flaky under loaded race CI. Inject a
// deterministic clock instead: it stays before the deadline for exactly the
// number of exhausted() checks phase A performs, then jumps past the deadline
// at phase-B entry. No wall-clock assumption and no large input allocation.
// (An earlier version set deadline=-1h on an UNBUDGETED execution, where
// exhausted() is always false — a vacuous precondition round-4 review caught.)
func TestExactHitsCollectedBeforeACScan(t *testing.T) {
	engine := newBudgetEngine(t, p1Rules())
	engine.SetPrimaryFields([]string{"Method", "RawQuery"})
	state := engine.stateSnapshot()

	methodExact := state.ruleTree.fieldNodes["Method"].valueNodes["GET"]
	if methodExact == nil {
		t.Fatal("precondition: Method=GET exact bucket must exist")
	}
	// Phase A calls ex.exhausted() once per primary field (outer loop), once
	// per sourceField (inner loop), once per exact-bucket rule, and once per
	// default-bucket rule.
	phaseAChecks := len(state.primaryFields)*2 + len(methodExact.prioritizedRules) + len(state.ruleTree.defaultRulePairs)

	t0 := time.Unix(1_700_000_000, 0)
	clockCalls := 0
	ex := &matchExecution{
		budgeted: true,
		deadline: t0.Add(100 * time.Millisecond),
		metrics:  &engine.pfMetrics,
		now: func() time.Time {
			clockCalls++
			if clockCalls <= phaseAChecks {
				return t0
			}
			return t0.Add(time.Second) // past deadline at phase-B entry
		},
	}

	candidates := engine.collectDirectCandidates(map[string]string{
		"Method":   "GET",
		"RawQuery": "no-indexed-literal",
	}, state.ruleTree, state.primaryFields, false, ex)
	callsAfterCollect := clockCalls

	if !ex.budgeted || !ex.exhausted() || !ex.incomplete {
		t.Fatalf("precondition: phase-B entry must be exhausted; budgeted=%v exhausted=%v incomplete=%v",
			ex.budgeted, ex.exhausted(), ex.incomplete)
	}
	if callsAfterCollect != phaseAChecks+1 || engine.pfMetrics.acScanNanos.Load() != 0 {
		t.Fatalf("phase-B work started before budget expiry: clockCalls=%d want=%d acScanNanos=%d",
			callsAfterCollect, phaseAChecks+1, engine.pfMetrics.acScanNanos.Load())
	}
	found := false
	for _, c := range candidates {
		if c.ruleID == "r-guaranteed" && c.guaranteed {
			found = true
		}
	}
	if !found {
		t.Fatal("P1-1: phase-A exact hits were not collected before the budget-consuming AC scan")
	}
}

// --- round-3 P1-2: no re-verification of guaranteed regex candidates --------

// TestGuaranteedRegexNotReVerified pins the direct-path fix: an AC-confirmed
// guaranteed regex candidate is returned directly. With the unified regex
// accounting the engine must enter regexp2 EXACTLY ONCE for it — a second
// matchEx would re-enter regexp2 and (under a tight remaining budget) could
// flip a confirmed hit into triUnknown.
func TestGuaranteedRegexNotReVerified(t *testing.T) {
	rules := []ThreatRule{
		{ID: "r-guaranteed-regex", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Query": {Type: MatchRegexp, Values: []any{`(?i)unionselectprobe`}},
		}}}},
	}
	engine := newBudgetEngine(t, rules)
	engine.SetPrimaryFields([]string{"Query"})

	state := engine.stateSnapshot()
	fn := state.ruleTree.fieldNodes["Query"]
	if state.ruleTree.groupedConditions || fn == nil || len(fn.regexRules) == 0 || !fn.regexRules[0].guaranteed {
		t.Fatal("precondition: single-condition OR regex must be a guaranteed direct-path candidate")
	}

	before := engine.PrefilterStats().RegexExecutedCount
	res, rule := engine.DetectDetailed(map[string]string{"Query": "unionselectprobe"})
	after := engine.PrefilterStats().RegexExecutedCount

	if !res.Matched || rule.ID != "r-guaranteed-regex" {
		t.Fatalf("P1-2: guaranteed regex hit lost: matched=%v rule=%s", res.Matched, rule.ID)
	}
	if delta := after - before; delta != 1 {
		t.Fatalf("P1-2: guaranteed regex entered regexp2 %d times, want exactly 1 (no re-verification)", delta)
	}
}

// TestGuaranteedRegexSurvivesTightRemainingBudget constructs the exact
// review scenario: a regex that succeeds once, then a later field consumes
// enough budget that a SECOND verification would be budget-refused. The
// guaranteed hit must still be confirmed even though the run is incomplete.
func TestGuaranteedRegexSurvivesTightRemainingBudget(t *testing.T) {
	rules := []ThreatRule{
		{ID: "r-guaranteed-regex", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Method": {Type: MatchRegexp, Values: []any{`(?i)unionselectprobe`}},
		}}}},
		// Gives RawQuery an AC index so its huge value is actually scanned.
		{ID: "r-scan", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)someliteraltoken`}},
		}}}},
	}
	engine := newBudgetEngine(t, rules)
	engine.SetPrimaryFields([]string{"Method", "RawQuery"})
	// Budget must exceed MatchTimeout (100ms) so the FIRST regex is allowed
	// to start; the following 64MB AC scan then burns the remaining budget.
	engine.SetGlobalBudget(150 * time.Millisecond)

	res, rule := engine.DetectDetailed(map[string]string{
		"Method":   "unionselectprobe",                    // guaranteed regex hit
		"RawQuery": strings.Repeat("abcdefghij", 6400000), // scan burns the budget
	})
	if !res.Matched || rule.ID != "r-guaranteed-regex" {
		t.Fatalf("P1-2: confirmed regex hit dropped under tight remaining budget: matched=%v rule=%s", res.Matched, rule.ID)
	}
	if !res.Incomplete {
		t.Fatal("P1-2: the truncated run must still be flagged incomplete")
	}
}

// --- round-3 P1-3: all preprocessing must be interruptible ------------------

// TestValidUTF8BoundedStopsAtDeadline pins that UTF-8 validation no longer
// forces a full linear pass on a huge field after the deadline has passed.
func TestValidUTF8BoundedStopsAtDeadline(t *testing.T) {
	big := strings.Repeat("a", 8*1024*1024)
	stop := func() bool { return true }
	valid, completed := validUTF8Bounded(big, stop)
	if completed {
		t.Fatal("P1-3: UTF-8 validation ignored the stop callback")
	}
	if valid {
		t.Fatal("P1-3: aborted validation must not report a determined result")
	}
	// Unbounded path still validates correctly.
	if ok, done := validUTF8Bounded("hello\xff", nil); !done || ok {
		t.Fatalf("P1-3: invalid UTF-8 must be detected, got valid=%v completed=%v", ok, done)
	}
	if ok, done := validUTF8Bounded("hello世界", nil); !done || !ok {
		t.Fatalf("P1-3: valid UTF-8 must pass, got valid=%v completed=%v", ok, done)
	}
}

// TestLowerInputBoundedMatchesLowerInput pins soundness of the interruptible
// lowering: on completion it must be byte-for-byte identical to LowerInput
// for ASCII, multi-byte, length-growing and length-shrinking inputs.
func TestLowerInputBoundedMatchesLowerInput(t *testing.T) {
	for _, s := range []string{
		"GET /index.html",
		"Ⱥ",           // Ⱥ -> ⱥ (grows 2->3 bytes)
		"\u0130",      // İ -> i (shrinks 2->1)
		"İSTANBUL",    // shrink + ASCII
		"unionSELECT", // mixed
		"世界ABC",       // multi-byte + ASCII
	} {
		want := acextract.LowerInput(s)
		got, completed := acextract.LowerInputBounded(s, func() bool { return false })
		if !completed || got != want {
			t.Fatalf("P1-3: LowerInputBounded(%q) = %q/%v, want %q/true", s, got, completed, want)
		}
	}
	// A huge ASCII field must be interruptible mid-lowering.
	big := strings.Repeat("A", 8*1024*1024)
	if _, completed := acextract.LowerInputBounded(big, func() bool { return true }); completed {
		t.Fatal("P1-3: lowering ignored the stop callback")
	}
}

// --- round-3 P2-1: exactly-once regex accounting ---------------------------

// TestRegexExecutedCountExactlyOnce pins that a single regexp2 entry is
// counted ONCE (the previous code added twice whenever ex != nil). The
// guaranteed-regex test above also relies on this invariant.
func TestRegexExecutedCountExactlyOnce(t *testing.T) {
	rules := []ThreatRule{
		{ID: "r-one", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Query": {Type: MatchRegexp, Values: []any{`exactliteral`}},
		}}}},
	}
	engine := newBudgetEngine(t, rules)
	engine.SetPrimaryFields([]string{"Query"})

	// Count before any regexp2 work.
	before := engine.PrefilterStats().RegexExecutedCount
	res := engine.Detect(map[string]string{"Query": "exactliteral"})
	after := engine.PrefilterStats().RegexExecutedCount
	if !res.Matched {
		t.Fatal("precondition: regex should match")
	}
	if delta := after - before; delta != 1 {
		t.Fatalf("P2-1: one regexp2 entry counted %d times, want 1", delta)
	}
}

// --- round-3 P2-2: R_t must use cumulative deltas ---------------------------

// TestPrefilterStatsCumulativeDelta pins the measurement contract behind the
// corrected R_t: PrefilterStats returns engine-lifetime cumulative values, so
// a before/after difference (not a sum of per-event snapshots) is the correct
// per-workload cost.
func TestPrefilterStatsCumulativeDelta(t *testing.T) {
	rules := []ThreatRule{
		{ID: "r-lit", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Query": {Type: MatchRegexp, Values: []any{`(?i)unionselectprobe`}},
		}}}},
	}
	engine := newBudgetEngine(t, rules)
	engine.SetPrimaryFields([]string{"Query"})

	events := []map[string]string{
		{"Query": "unionselectprobe"},
		{"Query": "zzz-no-match"},
	}

	before := engine.PrefilterStats()
	for _, ev := range events {
		engine.ResetMatchCache()
		engine.Detect(ev)
	}
	after := engine.PrefilterStats()

	if after.RegexExecutedNanos < before.RegexExecutedNanos {
		t.Fatal("P2-2: cumulative regex nanos went backwards")
	}
	// The difference must be small and non-negative; summing cumulative
	// snapshots would inflate it by a multiple.
	delta := after.RegexExecutedNanos - before.RegexExecutedNanos
	if delta < 0 || delta > time.Second.Nanoseconds() {
		t.Fatalf("P2-2: implausible regex-nanos delta %d", delta)
	}
	// Executed count is cumulative too: after >= before, and the delta is
	// bounded by the number of regexp2 entries (2 events, <= 1 each here).
	if after.RegexExecutedCount < before.RegexExecutedCount {
		t.Fatal("P2-2: cumulative regex count went backwards")
	}
	if got := after.RegexExecutedCount - before.RegexExecutedCount; got < 0 || got > 2 {
		t.Fatalf("P2-2: regex count delta %d out of range [0,2]", got)
	}
}
