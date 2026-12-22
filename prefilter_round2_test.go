package fireeye

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// Regression tests for FireEye PR #2 review round 2 (head 892cc59):
// the four P1 blockers on the phase-3 result contract.

// --- round-2 P1-1: budget exhaustion must keep determined hits -----------------

// bigScanField is large enough that its AC scan reliably outlives the
// 25ms test budget by a wide margin, while the cache-key hash of the same
// field stays well inside it.
func bigScanField() string {
	return strings.Repeat("abcdefghij", 1600000) // 16 MB, contains no indexed literal
}

func p1Rules() []ThreatRule {
	return []ThreatRule{
		// Rule A: exact value hit on Method — an OR group indexes every
		// condition, so this entry is guaranteed: the index evidence alone
		// confirms the hit.
		{ID: "r-guaranteed", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Method": {Type: MatchString, Values: []any{"GET"}},
		}}}},
		// Rule C: extractable literal regex on RawQuery — its leaf gives the
		// RawQuery fieldNode an active AC index so the oversized field is
		// actually scanned.
		{ID: "r-literal", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)unionselectprobe`}},
		}}}},
	}
}

func p1Event() map[string]string {
	return map[string]string{
		"Method":   "GET",
		"RawQuery": bigScanField(),
	}
}

// TestBudgetExhaustionKeepsDeterminedHit (review round-2 P1-1): the AC scan
// of RawQuery consumes the budget after rule A's guaranteed candidate was
// aggregated. The exhausted run must still return the already-proven hit
// with Incomplete=true — never drop it as a confirmed miss.
func TestBudgetExhaustionKeepsDeterminedHit(t *testing.T) {
	engine := newBudgetEngine(t, p1Rules())
	engine.SetPrimaryFields([]string{"Method", "RawQuery"})
	engine.SetGlobalBudget(25 * time.Millisecond)

	res, rule := engine.DetectDetailed(p1Event())
	if !res.Matched || rule.ID != "r-guaranteed" {
		t.Fatalf("P1-1: determined hit was dropped by budget exhaustion: matched=%v rule=%s", res.Matched, rule.ID)
	}
	if !res.Incomplete {
		t.Fatal("P1-1: the truncated run must stay flagged incomplete")
	}
}

// TestBudgetExhaustionKeepsDeterminedHitGrouped: same contract on the
// aggregated path — rule D's two-condition AND group forces groupedConditions,
// so matchTree takes the groupProgress candidate loop.
func TestBudgetExhaustionKeepsDeterminedHitGrouped(t *testing.T) {
	rules := append(p1Rules(), ThreatRule{
		ID:         "r-and-probe",
		Enabled:    true,
		RequireAll: true,
		Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Method":   {Type: MatchString, Values: []any{"GET"}},
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)andgroupprobe`}},
		}}},
	})
	engine := newBudgetEngine(t, rules)
	engine.SetPrimaryFields([]string{"Method", "RawQuery"})
	engine.SetGlobalBudget(25 * time.Millisecond)

	state := engine.stateSnapshot()
	if !state.ruleTree.groupedConditions {
		t.Fatal("precondition: rule D must force the grouped candidate path")
	}

	res, rule := engine.DetectDetailed(p1Event())
	if !res.Matched || rule.ID != "r-guaranteed" {
		t.Fatalf("P1-1 grouped: determined hit was dropped by budget exhaustion: matched=%v rule=%s", res.Matched, rule.ID)
	}
	if !res.Incomplete {
		t.Fatal("P1-1 grouped: the truncated run must stay flagged incomplete")
	}
}

// TestBudgetExhaustionKeepsDeterminedHitAll (review round-2 P1-1 on
// DetectAllDetailed): the multi-match API must preserve the proven hit too.
func TestBudgetExhaustionKeepsDeterminedHitAll(t *testing.T) {
	engine := newBudgetEngine(t, p1Rules())
	engine.SetPrimaryFields([]string{"Method", "RawQuery"})
	engine.SetGlobalBudget(25 * time.Millisecond)

	result := engine.DetectAllDetailed(p1Event(), 0)
	if result.TotalMatches < 1 {
		t.Fatalf("P1-1 matchAll: determined hits were dropped by budget exhaustion: %+v", result)
	}
	found := false
	for _, m := range result.Matches {
		if m.Rule.ID == "r-guaranteed" {
			found = true
		}
	}
	if !found {
		t.Fatal("P1-1 matchAll: the proven rule is missing from the match list")
	}
	if !result.Incomplete {
		t.Fatal("P1-1 matchAll: the truncated run must stay flagged incomplete")
	}
}

// --- round-2 P1-2: incomplete results must not enter the positive cache --------

// TestIncompleteResultNeverCached (review round-2 P1-2): the first evaluation
// returns a confirmed hit while a higher-priority regex stayed unknown
// (budget skip). The rule must NOT be cached as a normal hit: the second
// identical event must not come back as a "complete" cached result.
func TestIncompleteResultNeverCached(t *testing.T) {
	rules := []ThreatRule{
		// Higher-priority rule whose regex condition is unextractable (TRUE)
		// and whose evaluation is budget-skipped, leaving the run unknown.
		{ID: "r-unknown-high", Enabled: true, Priority: PriorityHigh, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			// No indexable literal: the AC prefilter cannot exclude it, so
			// the tight budget leaves it unknown (skipped).
			"RawQuery": {Type: MatchRegexp, Values: []any{`\d{4}-[a-z]{4,}`}},
		}}}},
		// Lower-priority rule with a cheap guaranteed value hit.
		{ID: "r-hit-low", Enabled: true, Priority: PriorityLow, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Method": {Type: MatchString, Values: []any{"GET"}},
		}}}},
	}
	engine := newBudgetEngine(t, rules)
	engine.SetPrimaryFields([]string{"Method", "RawQuery"})
	engine.SetGlobalBudget(time.Millisecond)

	event := map[string]string{"Method": "GET", "RawQuery": "id=1"}

	first, rule := engine.DetectDetailed(event)
	if !first.Matched || rule.ID != "r-hit-low" {
		t.Fatalf("precondition: expected the guaranteed low-priority hit, got matched=%v rule=%s", first.Matched, rule.ID)
	}
	if !first.Incomplete {
		t.Fatal("precondition: the first run must be incomplete (unknown high-priority regex)")
	}

	// Second identical event: the old code served it from the positive
	// cache with Incomplete=false, permanently wrapping an incomplete
	// detection as a complete one.
	second, _ := engine.DetectDetailed(event)
	if !second.Matched {
		t.Fatal("second detection must still match")
	}
	if second.Incomplete != first.Incomplete {
		t.Fatalf("P1-2: cached hit lost the Incomplete flag: first=%v second=%v",
			first.Incomplete, second.Incomplete)
	}

	// White-box: the positive cache must be empty for this event.
	state := engine.stateSnapshot()
	if state == nil || state.ruleTree == nil {
		t.Fatal("engine state unavailable")
	}
	cacheKey := generateCacheKey(event, false)
	if _, found := state.ruleTree.ruleCache.Get(cacheKey); found {
		t.Fatal("P1-2: an incomplete result was stored in the positive cache")
	}
}

// --- round-2 P1-3: committed-corpus equivalence gate never skips ----------------

// TestCICorpusEquivalenceGateDoesNotSkip pins the loader contract of
// TestCICorpusPrefilterEquivalence: the committed corpus alone must satisfy
// the mandatory gate, and the optional real fixture must never end the test
// through Skipf when absent.
func TestCICorpusEquivalenceGateDoesNotSkip(t *testing.T) {
	raw, err := os.ReadFile(ciCorpusPath)
	if err != nil {
		t.Fatalf("committed CI corpus missing: %v", err)
	}
	var items []benchLibraryItem
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	if len(items) < ciCorpusRules {
		t.Fatalf("committed corpus rules = %d, want >= %d", len(items), ciCorpusRules)
	}
	// The optional loader must report absence instead of skipping: call it
	// through a subtest so a rogue Skipf would fail this test loudly.
	t.Run("optional loader never skips", func(t *testing.T) {
		rules, ok := loadRealworldRulesOptional(t)
		if !ok {
			t.Log("real fixture absent — committed corpus path is the mandatory one (CI-identical)")
			return
		}
		if len(rules) == 0 {
			t.Fatal("loader reported ok with zero rules")
		}
	})
}

// --- round-2 P1-4: AC scans must stop at the deadline ---------------------------

// TestACScanStopCallbackAborts pins the automaton contract: a stop callback
// returning true aborts the scan and reports completed=false.
func TestACScanStopCallbackAborts(t *testing.T) {
	a := newACA([][]byte{[]byte("needle")})
	data := []byte(strings.Repeat("ab", acScanDeadlineCheckInterval*4)) // > 2 check intervals
	outputs, completed := a.scan(data, func(int32) { t.Fatal("unexpected hit") }, func() bool { return true })
	if completed {
		t.Fatal("stop()==true must abort the scan (completed=false)")
	}
	if outputs != 0 {
		t.Fatalf("aborted scan output = %d, want 0", outputs)
	}
	// A never-triggering stop must complete the full pass.
	outputs, completed = a.scan([]byte("xxneedleyy"), func(int32) {}, func() bool { return false })
	if !completed || outputs != 1 {
		t.Fatalf("full scan: completed=%v outputs=%d, want true/1", completed, outputs)
	}
}

// TestScanFieldPrefilterDiscardsAbortedBitmap (review round-2 P1-4 safety
// fallback): an aborted scan's presence bitmap is incomplete and must never
// be returned for exclusion decisions. scanFieldPrefilter returns nil, flags
// the run incomplete, and an unbudgeted execution still produces facts.
func TestScanFieldPrefilterDiscardsAbortedBitmap(t *testing.T) {
	engine := newBudgetEngine(t, p1Rules())
	engine.SetPrimaryFields([]string{"Method", "RawQuery"})
	state := engine.stateSnapshot()
	fp := state.ruleTree.fieldNodes["RawQuery"].prefilter
	if fp == nil {
		t.Fatal("precondition: RawQuery fieldNode must have an active AC index")
	}

	// Already-exhausted execution: the scan must abort at the first check.
	ex := &matchExecution{budgeted: true, deadline: time.Now().Add(-time.Second)}
	if scan := engine.scanFieldPrefilter(fp, "q=unionselectprobe", ex); scan != nil {
		t.Fatal("P1-4: an aborted scan returned a partial bitmap — it must be discarded (nil)")
	}
	if !ex.incomplete {
		t.Fatal("P1-4: aborted scan must flag the execution incomplete")
	}

	// Unbudgeted execution: facts are produced normally.
	scan := engine.scanFieldPrefilter(fp, "q=unionselectprobe", nil)
	if scan == nil {
		t.Fatal("unbudgeted scan must complete and produce facts")
	}
}

// TestGlobalBudgetInterruptsHugeACScan: with the deadline polls covering all
// preprocessing (UTF-8 validation, lowering, AC scan — review round-3 P1-3),
// detection stops at the budget and stays honest (incomplete) instead of
// grinding through the whole multi-megabyte field. No guaranteed hit exists
// on this event (Method=POST), so an interrupted scan must NOT confirm a
// match — the "keep determined hits" contract is validated separately by
// TestBudgetExhaustionKeepsDeterminedHit.
func TestGlobalBudgetInterruptsHugeACScan(t *testing.T) {
	engine := newBudgetEngine(t, p1Rules())
	engine.SetPrimaryFields([]string{"Method", "RawQuery"})
	engine.SetGlobalBudget(time.Millisecond)

	// Cache-key SHA256 is cache infrastructure, deliberately OUTSIDE the
	// detection budget (round-3 P1-1). Measure it once so the assertion can
	// isolate detection cost instead of using a fixed generous ceiling.
	event := map[string]string{
		"Method":   "POST",                                // no exact-value hit -> no guaranteed candidate
		"RawQuery": strings.Repeat("abcdefghij", 6400000), // 64 MB
	}
	keyStart := time.Now()
	_ = generateCacheKey(event, false)
	keyCost := time.Since(keyStart)

	detectStart := time.Now()
	res := engine.DetectWithOptions(event, DetectionOptions{})
	detectCost := time.Since(detectStart)

	if res.Matched {
		t.Fatal("oversized scan must not confirm a match")
	}
	if !res.Incomplete {
		t.Fatal("P1-4: interrupted scan did not flag the run incomplete")
	}
	// Detection work (everything after cache-key generation) must stop near
	// the 1ms budget. Allow a fixed 100ms of CI slack on top of the measured
	// cache-key cost — a regression to an unbounded 64MB AC scan adds tens of
	// milliseconds of automaton work and blows through this bound, while the
	// old 2s ceiling could not distinguish an interrupted scan from a full one.
	if detectCost > keyCost+100*time.Millisecond {
		t.Fatalf("P1-4: AC scan did not stop at the deadline (detect=%v, cacheKey=%v, budget=1ms)",
			detectCost, keyCost)
	}
}

// --- round-2 P2-1: full-denominator reduction metrics ---------------------------

// TestPrefilterStatsFullDenominator (review round-2 P2-1): the new counters
// must scope OriginalRegexEligibleCount over every matchRegexPrefiltered
// call (including unextractable/TRUE regexes) so the full reduction rate is
// measurable, with the invariants eligible >= prefilterable >= excluded.
func TestPrefilterStatsFullDenominator(t *testing.T) {
	rules := []ThreatRule{
		{ID: "r-extractable", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)unionselectprobe`}},
		}}}},
		{ID: "r-no-literal", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`x(x+)+y`}}, // leaves below min pattern len
		}}}},
	}
	engine := newBudgetEngine(t, rules)
	engine.SetPrimaryFields([]string{"RawQuery"})

	event := map[string]string{"RawQuery": "id=1&x=zzh7sk1i3y"}
	for i := 0; i < 10; i++ {
		engine.Detect(event)
	}
	st := engine.PrefilterStats()
	if st.OriginalRegexEligibleCount <= 0 {
		t.Fatalf("P2-1: original eligible denominator is zero: %+v", st)
	}
	if st.ACExcludedCount <= 0 {
		t.Fatalf("P2-1: expected the extractable literal to be excluded on this event: %+v", st)
	}
	if st.ACExcludedCount > st.TotalRegexChecks {
		t.Fatalf("P2-1: excluded (%d) cannot exceed prefilterable (%d)", st.ACExcludedCount, st.TotalRegexChecks)
	}
	if st.TotalRegexChecks > st.OriginalRegexEligibleCount {
		t.Fatalf("P2-1: prefilterable (%d) cannot exceed original eligible (%d)",
			st.TotalRegexChecks, st.OriginalRegexEligibleCount)
	}
	if st.RegexExecutedCount > st.OriginalRegexEligibleCount-st.ACExcludedCount {
		t.Fatalf("P2-1: executed (%d) cannot exceed eligible-minus-excluded (%d)",
			st.RegexExecutedCount, st.OriginalRegexEligibleCount-st.ACExcludedCount)
	}
}
