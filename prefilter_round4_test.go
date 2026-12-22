package fireeye

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/phil-fly/FireEye/acextract"
)

// Regression suite for FireEye PR #2 review round 4 (head 3f630a5):
// whole-input copies before the first deadline check (P1-1), regex-node
// traversal after the budget is gone (P1-2), and unbounded candidate
// pre-collection (P1-3).

// --- round-4 P1-1: no whole-input copy before the deadline check -----------

// TestLowerInputBoundedAbortAllocBounded pins that folding a huge field does
// NOT copy/allocate it before the first stop check. The previous
// []byte(input) copy and make([]rune, 0, len(input)) pre-allocation happened
// up front; with a 64MB input an immediate abort still allocated ~64MB. The
// streaming implementation allocates about one 4KiB chunk before aborting.
func TestLowerInputBoundedAbortAllocBounded(t *testing.T) {
	big := strings.Repeat("A", 64*1024*1024) // 64 MB ASCII
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, completed := acextract.LowerInputBounded(big, func() bool { return true })
	runtime.ReadMemStats(&after)
	if completed {
		t.Fatal("P1-1: stop()==true must abort lowering")
	}
	alloc := after.TotalAlloc - before.TotalAlloc
	// One 4KiB chunk plus amortised growth and test overhead. A whole-input
	// copy would be >=64MB, so 2MB is a decisive discriminator.
	if alloc > 2<<20 {
		t.Fatalf("P1-1: aborted 64MB fold allocated %d bytes; whole-input copy still present", alloc)
	}
}

// TestLowerInputBoundedNonASCIIAbortAllocBounded is the rune-path counterpart:
// a huge non-ASCII field must not pre-allocate len(input) runes (4 bytes each)
// before the deadline check.
func TestLowerInputBoundedNonASCIIAbortAllocBounded(t *testing.T) {
	// '世' is 3 bytes in UTF-8; pre-allocating one rune per byte would be
	// ~256MB for this input.
	big := strings.Repeat("世", 16*1024*1024) // 48 MB
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, completed := acextract.LowerInputBounded(big, func() bool { return true })
	runtime.ReadMemStats(&after)
	if completed {
		t.Fatal("P1-1: stop()==true must abort lowering (non-ASCII)")
	}
	alloc := after.TotalAlloc - before.TotalAlloc
	if alloc > 2<<20 {
		t.Fatalf("P1-1: aborted 48MB rune-fold allocated %d bytes; len(input) rune pre-allocation still present", alloc)
	}
}

// TestACScanAbortAllocBounded pins the automaton contract after the signature
// change to string: scanning must read by index with no []byte copy of the
// field, so an immediate abort on a huge input allocates only constant memory.
func TestACScanAbortAllocBounded(t *testing.T) {
	a := newACA([][]byte{[]byte("needle")})
	big := strings.Repeat("ab", 32*1024*1024) // 64 MB
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, completed := a.scan(big, func(int32) {}, func() bool { return true })
	runtime.ReadMemStats(&after)
	if completed {
		t.Fatal("P1-1: stop()==true must abort the AC scan")
	}
	alloc := after.TotalAlloc - before.TotalAlloc
	if alloc > 2<<20 {
		t.Fatalf("P1-1: aborted 64MB AC scan allocated %d bytes; []byte(input) copy still present", alloc)
	}
}

// --- round-4 P1-2: regex-node traversal stops at the deadline --------------

// noLiteralRules builds N rules whose regex has no extractable literal, so
// fieldNode.prefilter stays nil and the old code walked every regexRules
// entry one by one, receiving errBudgetExhausted from each.
func noLiteralRules(n int) []ThreatRule {
	rules := make([]ThreatRule, n)
	for i := range rules {
		rules[i] = ThreatRule{
			ID:      fmt.Sprintf("r-noliteral-%d", i),
			Enabled: true,
			Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
				"Query": {Type: MatchRegexp, Values: []any{`[a-z]+`}},
			}}},
		}
	}
	return rules
}

// TestRegexTraversalStopsAtDeadline: with an already-expired budget the direct
// path must not start ANY regex, nor walk the whole regexRules slice. The
// previous loop called matchRegexBudgeted per node (each returning
// errBudgetExhausted), making work proportional to the rule count.
func TestRegexTraversalStopsAtDeadline(t *testing.T) {
	const ruleCount = 200
	engine := newBudgetEngine(t, noLiteralRules(ruleCount))
	engine.SetPrimaryFields([]string{"Query"})
	engine.SetGlobalBudget(time.Nanosecond) // expires before the first check

	state := engine.stateSnapshot()
	fn := state.ruleTree.fieldNodes["Query"]
	if fn == nil || len(fn.regexRules) < ruleCount {
		t.Fatalf("precondition: want >=%d indexed regex rules, got %d", ruleCount, len(fn.regexRules))
	}
	if fn.prefilter != nil {
		t.Fatal("precondition: [a-z]+ must be unextractable (no AC index)")
	}

	before := engine.PrefilterStats().RegexExecutedCount
	ex := newMatchExecution(engine.GlobalBudget())
	ex.metrics = &engine.pfMetrics
	candidates := engine.collectDirectCandidates(
		map[string]string{"Query": strings.Repeat("a", 4096)},
		state.ruleTree, state.primaryFields, false, ex,
	)
	after := engine.PrefilterStats().RegexExecutedCount

	if !ex.incomplete {
		t.Fatal("P1-2: truncated regex traversal must flag incomplete")
	}
	if len(candidates) != 0 {
		t.Fatalf("P1-2: %d candidates returned from an expired-budget run", len(candidates))
	}
	if delta := after - before; delta != 0 {
		t.Fatalf("P1-2: %d regexes were started after the deadline; traversal-level break missing", delta)
	}
}

// TestGroupedRegexTraversalStopsAtDeadline is the grouped-path counterpart.
// An AND group with an indexed exact condition and an unextractable regex
// forces evaluatePendingRegex to walk the regexRules slice; the deadline must
// stop that walk before any regex is started.
func TestGroupedRegexTraversalStopsAtDeadline(t *testing.T) {
	const ruleCount = 200
	rules := make([]ThreatRule, ruleCount)
	for i := range rules {
		rules[i] = ThreatRule{
			ID:      fmt.Sprintf("r-grouped-%d", i),
			Enabled: true,
			Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
				"Query": {Type: MatchRegexp, Values: []any{`[a-z]+`}},
				"Path":  {Type: MatchString, Values: []any{"/hit"}},
			}}},
		}
	}
	engine := newBudgetEngine(t, rules)
	engine.SetPrimaryFields([]string{"Query", "Path"})
	engine.SetGlobalBudget(time.Nanosecond)

	state := engine.stateSnapshot()
	if !state.ruleTree.groupedConditions {
		t.Fatal("precondition: multi-condition AND group must enable the grouped path")
	}
	fn := state.ruleTree.fieldNodes["Query"]
	if fn == nil || len(fn.regexRules) < ruleCount || fn.prefilter != nil {
		t.Fatalf("precondition: want >=%d unextractable regex rules, got %d", ruleCount, len(fn.regexRules))
	}

	before := engine.PrefilterStats().RegexExecutedCount
	ex := newMatchExecution(engine.GlobalBudget())
	ex.metrics = &engine.pfMetrics
	entries := engine.collectIndexedEntriesWithSensitivity(
		map[string]string{"Query": strings.Repeat("a", 4096), "Path": "/hit"},
		state.ruleTree, state.primaryFields, false, ex,
	)
	aggregates := aggregateFreeCandidates(entries)
	engine.evaluatePendingRegex(
		map[string]string{"Query": strings.Repeat("a", 4096), "Path": "/hit"},
		state.ruleTree, state.primaryFields, aggregates, ex,
	)
	after := engine.PrefilterStats().RegexExecutedCount

	if !ex.incomplete {
		t.Fatal("P1-2: truncated grouped traversal must flag incomplete")
	}
	if delta := after - before; delta != 0 {
		t.Fatalf("P1-2: %d regexes started after the deadline on the grouped path", delta)
	}
}

// --- round-4 P1-3: candidate pre-collection is budget-bounded --------------

// TestExactBucketBudgetBounded: a single exact-value bucket can hold many
// rules. With an expired budget Phase A must stop appending instead of
// walking the whole bucket; already-collected entries stay valid and the run
// is flagged incomplete.
func TestExactBucketBudgetBounded(t *testing.T) {
	const ruleCount = 500
	rules := make([]ThreatRule, ruleCount)
	for i := range rules {
		rules[i] = ThreatRule{
			ID:      fmt.Sprintf("r-exact-%d", i),
			Enabled: true,
			Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
				"Method": {Type: MatchString, Values: []any{"GET"}},
			}}},
		}
	}
	engine := newBudgetEngine(t, rules)
	engine.SetPrimaryFields([]string{"Method"})
	engine.SetGlobalBudget(time.Nanosecond)

	state := engine.stateSnapshot()
	ex := newMatchExecution(engine.GlobalBudget())
	candidates := engine.collectDirectCandidates(
		map[string]string{"Method": "GET"}, state.ruleTree, state.primaryFields, false, ex,
	)
	if !ex.incomplete {
		t.Fatal("P1-3: truncated candidate pre-collection must flag incomplete")
	}
	if len(candidates) >= ruleCount {
		t.Fatalf("P1-3: Phase A appended all %d exact-bucket entries past the deadline", len(candidates))
	}
}

// TestDefaultBucketBudgetBounded is the grouped-path counterpart: the final
// defaultRulePairs append must also stop at the deadline instead of appending
// an unbounded number of entries.
func TestDefaultBucketBudgetBounded(t *testing.T) {
	const ruleCount = 500
	rules := make([]ThreatRule, ruleCount)
	for i := range rules {
		// A negated exists on a non-primary field cannot be indexed, so the
		// rule lands in the default bucket.
		rules[i] = ThreatRule{
			ID:      fmt.Sprintf("r-default-%d", i),
			Enabled: true,
			Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
				"AbsentField": {Type: MatchExists, Negate: true},
			}}},
		}
	}
	engine := newBudgetEngine(t, rules)
	engine.SetPrimaryFields([]string{"Method"})
	engine.SetGlobalBudget(time.Nanosecond)

	state := engine.stateSnapshot()
	if len(state.ruleTree.defaultRulePairs) < ruleCount {
		t.Fatalf("precondition: want >=%d default entries, got %d",
			ruleCount, len(state.ruleTree.defaultRulePairs))
	}
	ex := newMatchExecution(engine.GlobalBudget())
	entries := engine.collectIndexedEntriesWithSensitivity(
		map[string]string{"Method": "GET"}, state.ruleTree, state.primaryFields, false, ex,
	)
	if !ex.incomplete {
		t.Fatal("P1-3: truncated default-bucket append must flag incomplete")
	}
	if len(entries) >= ruleCount {
		t.Fatalf("P1-3: all %d default-bucket entries appended past the deadline", len(entries))
	}
}
