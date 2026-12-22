package fireeye

import (
	"strings"
	"testing"
	"time"

	"github.com/phil-fly/FireEye/acextract"
)

// --- P0-1: folded length gate -------------------------------------------------

// TestFoldedLowerLengthChanges pins ToLower UTF-8 byte-length changes: the
// folded scan gate must use the lowered length, never the raw length.
// U+023A Ⱥ (2 bytes) lowers to U+2C65 ⱥ (3 bytes); U+0130 İ (2 bytes)
// lowers to 'i' (1 byte).
func TestFoldedLowerLengthChanges(t *testing.T) {
	if got := acextract.LowerInput("Ⱥ"); got != "ⱥ" {
		t.Fatalf("ToLower(Ⱥ) = %q, want ⱥ", got)
	}
	if len("Ⱥ") != 2 || len(acextract.LowerInput("Ⱥ")) != 3 {
		t.Fatalf("expected raw=2 lowered=3 bytes, got %d/%d", len("Ⱥ"), len(acextract.LowerInput("Ⱥ")))
	}
	if got := acextract.LowerInput("\u0130"); got != "i" {
		t.Fatalf("ToLower(İ) = %q, want i", got)
	}
}

// TestPrefilterFoldedLengthGateRegression is the P0-1 leak regression:
// pattern (?i)Ⱥ must match input Ⱥ under regexp2, and the AC prefilter must
// not exclude it through a raw-length precheck (raw 2 bytes < lowered
// pattern 3 bytes was the old bug).
func TestPrefilterFoldedLengthGateRegression(t *testing.T) {
	rules := []ThreatRule{
		{ID: "r-fold-len", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)Ⱥ`}},
		}}}},
	}
	engineOff, engineOn := twoEngines(t, rules, "RawQuery")

	event := map[string]string{"RawQuery": "Ⱥ"}
	resOff, _ := engineOff.DetectDetailed(event)
	resOn, _ := engineOn.DetectDetailed(event)
	if !resOff.Matched {
		t.Fatal("regexp2 must match (?i)Ⱥ against Ⱥ for this regression to be meaningful")
	}
	if !resOn.Matched {
		t.Fatal("P0-1 regression: folded length gate wrongly excluded a matching regex")
	}
	// Shrinking side: U+0130 lowers to 1-byte 'i'; a lowered 1-byte pattern
	// is below prefilterMinPatternLen so it stays unindexed (always TRUE).
	rules2 := []ThreatRule{
		{ID: "r-fold-shrink", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)İ`}},
		}}}},
	}
	off2, on2 := twoEngines(t, rules2, "RawQuery")
	ev2 := map[string]string{"RawQuery": "x\u0130y"}
	rOff, _ := off2.DetectDetailed(ev2)
	rOn, _ := on2.DetectDetailed(ev2)
	if rOff.Matched != rOn.Matched {
		t.Fatalf("İ-fold equivalence broken: off=%v on=%v", rOff.Matched, rOn.Matched)
	}
}

// --- P0-2: literal identity collision -----------------------------------------

// TestPrefilterLiteralKeyNoCollision is the P0-2 leak regression: one rule's
// case-sensitive literal `\x00fold:abc` and another rule's folded (?i)abc
// literal must be distinct identities. The old "\x00fold:"-prefixed string
// keys collided, so the folded rule referenced the raw rule's AC pattern and
// was wrongly excluded on input "abc".
func TestPrefilterLiteralKeyNoCollision(t *testing.T) {
	rules := []ThreatRule{
		{ID: "r-raw-nul", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{"\x00fold:abc"}},
		}}}},
		{ID: "r-folded", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)abc`}},
		}}}},
	}
	engineOff, engineOn := twoEngines(t, rules, "RawQuery")

	event := map[string]string{"RawQuery": "abc"}
	resOff, ruleOff := engineOff.DetectDetailed(event)
	resOn, ruleOn := engineOn.DetectDetailed(event)
	if !resOff.Matched || ruleOff.ID != "r-folded" {
		t.Fatalf("baseline: expected r-folded to match, got off=%v(%s)", resOff.Matched, ruleOff.ID)
	}
	if !resOn.Matched || ruleOn.ID != "r-folded" {
		t.Fatalf("P0-2 regression: folded rule excluded by key collision, got on=%v(%s)",
			resOn.Matched, ruleOn.ID)
	}
}

// --- P0-3: negate + unknown must not confirm a hit -----------------------------

// TestNegateRegexTimeoutNeverConfirmsHit (review P0-3): a Negate=true regex
// that times out must leave the condition unknown. The rule must NOT be
// reported as a match (the old code inverted the timeout's false into a
// confirmed negation hit).
func TestNegateRegexTimeoutNeverConfirmsHit(t *testing.T) {
	rules := []ThreatRule{
		{ID: "r-negate-re", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`x(x+)+y`}, Negate: true},
		}}}},
	}
	engine := newBudgetEngine(t, rules)
	res := engine.DetectWithOptions(map[string]string{
		"RawQuery": strings.Repeat("x", 300) + "!",
	}, DetectionOptions{})
	if res.Matched {
		t.Fatal("P0-3: timed-out negated regex was inverted into a confirmed hit")
	}
	if !res.Incomplete || res.TimeoutCount == 0 {
		t.Fatalf("timeout must surface as incomplete/timeout: %+v", res)
	}
}

// TestNegateRegexBudgetSkipNeverConfirmsHit: a budget-skipped negated regex
// must also stay unconfirmed (skipped, not timed out — the counters must
// distinguish, review P1-7).
func TestNegateRegexBudgetSkipNeverConfirmsHit(t *testing.T) {
	rules := []ThreatRule{
		{ID: "r-negate-re", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`x(x+)+y`}, Negate: true},
		}}}},
	}
	engine := newBudgetEngine(t, rules)
	engine.SetGlobalBudget(time.Millisecond)
	res := engine.DetectWithOptions(map[string]string{
		"RawQuery": strings.Repeat("x", 300) + "!",
	}, DetectionOptions{})
	if res.Matched {
		t.Fatal("P0-3: budget-skipped negated regex was inverted into a confirmed hit")
	}
	if !res.Incomplete {
		t.Fatal("budget skip must flag the result incomplete")
	}
	if res.SkippedRegexCount == 0 {
		t.Fatalf("budget skip must be counted as skipped, not timeout: %+v", res)
	}
	if res.TimeoutCount != 0 {
		t.Fatalf("TimeoutCount must only count real run-timeouts, got %d", res.TimeoutCount)
	}
}

// TestNegateRegexUnknownInsideANDGroup: with RequireAll, an unknown negated
// regex leaves the whole rule unconfirmed and the result incomplete.
func TestNegateRegexUnknownInsideANDGroup(t *testing.T) {
	rules := []ThreatRule{
		{ID: "r-and-negate", Enabled: true, RequireAll: true, Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Method":   {Type: MatchString, Values: []any{"GET"}},
			"RawQuery": {Type: MatchRegexp, Values: []any{`x(x+)+y`}, Negate: true},
		}}}},
	}
	engine := newBudgetEngine(t, rules)
	res := engine.DetectWithOptions(map[string]string{
		"Method":   "GET",
		"RawQuery": strings.Repeat("x", 300) + "!",
	}, DetectionOptions{})
	if res.Matched {
		t.Fatal("P0-3: AND group with unknown negated regex was confirmed as a hit")
	}
	if !res.Incomplete {
		t.Fatal("unknown AND condition must flag incomplete")
	}
}

// --- P1-4: extractor resource limits -------------------------------------------

// TestExtractorRejectsHugeQuantifierAllocation: `a{100000000}` must relax
// soundly (TRUE / fallback) without a huge allocation during rule loading.
func TestExtractorRejectsHugeQuantifierAllocation(t *testing.T) {
	start := time.Now()
	res := acextract.Extract(`a{100000000}`)
	if time.Since(start) > time.Second {
		t.Fatal("huge quantifier extraction took too long: allocation guard missing")
	}
	// Sound outcomes: relaxed TRUE (no_literal) or an explicit fallback. It
	// must never materialise a 100M-rune literal.
	if res.Fallback != acextract.FallbackNone && res.Fallback != acextract.FallbackNoLiteral &&
		res.Fallback != acextract.FallbackASTTooLarge {
		t.Fatalf("unexpected fallback %q", res.Fallback)
	}
	for _, leaf := range res.Leaves {
		if len(leaf.Text) > 128 {
			t.Fatalf("extracted oversized literal of %d runes", len(leaf.Text))
		}
	}
}

// TestExtractorNodeBudget: pathological trees must hit the syntax-node
// budget and fall back instead of building unbounded ASTs. A long single
// string literal falls back via maxLiteralRunes; nested groups exercise the
// walk budget itself.
func TestExtractorNodeBudget(t *testing.T) {
	wide := `(?:` + strings.Repeat(`a|`, 4000) + `b)`
	res := acextract.Extract(wide) // parser collapses to a huge char set -> TRUE
	if res.Fallback != acextract.FallbackNone && res.Fallback != acextract.FallbackNoLiteral &&
		res.Fallback != acextract.FallbackASTTooLarge {
		t.Fatalf("wide alternation: unexpected fallback %q", res.Fallback)
	}
	long := strings.Repeat(`a`, 10000) // single KMulti node: literal length limit
	if res := acextract.Extract(long); res.Fallback != acextract.FallbackASTTooLarge {
		t.Fatalf("long concat: want ast_too_large, got %q", res.Fallback)
	}
	nested := strings.Repeat(`(?:a)`, 5000) // 10k+ syntax nodes: walk budget
	if res := acextract.Extract(nested); res.Fallback != acextract.FallbackASTTooLarge {
		t.Fatalf("nested groups: want ast_too_large (node budget), got %q", res.Fallback)
	}
}

// --- P1-5: budget covers AC scan and field processing --------------------------

// TestGlobalBudgetCoversACScan: a budget far below the cost of scanning a
// multi-megabyte field must surface as Incomplete — never as a confident
// normal miss (review P1-5).
func TestGlobalBudgetCoversACScan(t *testing.T) {
	rules := []ThreatRule{
		{ID: "r-scan", Enabled: true, Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)needle-in-the-stack`}},
		}}}},
	}
	engine := newBudgetEngine(t, rules)
	engine.SetGlobalBudget(time.Microsecond)
	big := strings.Repeat("abcdefghij", 200000) // 2 MB
	res := engine.DetectWithOptions(map[string]string{"RawQuery": big}, DetectionOptions{})
	if res.Matched {
		t.Fatal("oversized scan must not confirm a match under a starved budget")
	}
	if !res.Incomplete {
		t.Fatal("P1-5: budget consumed by AC scan did not flag the run incomplete")
	}
}

// --- helpers -------------------------------------------------------------------

// twoEngines builds two fresh engines with identical rules (cache-isolated
// measurement per review 三.2).
func twoEngines(t *testing.T, rules []ThreatRule, primaryFields ...string) (*Engine, *Engine) {
	t.Helper()
	build := func() *Engine {
		engine := NewEngine()
		engine.SetPrimaryFields(primaryFields)
		if err := engine.ReplaceRules(RuleBundle{
			GlobalConfig: NewGlobalConfig(),
			Rules:        rules,
		}, LoadOptions{}); err != nil {
			t.Fatalf("replace rules: %v", err)
		}
		return engine
	}
	return build(), build()
}
