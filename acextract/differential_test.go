package acextract

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dlclark/regexp2"
)

// classifyErr mirrors the engine contract: only err == nil && matched counts
// as a hit. regexp2 v1.11.4 returns an *untyped* fmt.Errorf("match timeout
// after %v ...") for timeouts — there is no ErrTimeout or
// ErrBacktrackingStackLimit in v1.11.4 (the latter is a v2 feature). The
// error ledger therefore distinguishes: normal / timeout / other.
type errClass int

const (
	errClassNormal errClass = iota
	errClassTimeout
	errClassOther
)

func classifyErr(err error) errClass {
	if err == nil {
		return errClassNormal
	}
	if strings.HasPrefix(err.Error(), "match timeout after") {
		return errClassTimeout
	}
	return errClassOther
}

// compileLikeEngine compiles exactly like FireEye rule.go compileRegexPattern.
func compileLikeEngine(t testing.TB, pattern string) *regexp2.Regexp {
	t.Helper()
	re, err := regexp2.Compile(pattern, regexp2.RE2)
	if err != nil {
		return nil
	}
	re.MatchTimeout = 100 * time.Millisecond
	return re
}

// differentialProbe holds one (pattern, AST) pair under test.
type differentialProbe struct {
	pattern string
	result  Result
}

// forwardGate asserts: whenever Evaluate(AST, input) == false on valid-UTF-8
// input, the original regex must not match. Any violation is a soundness
// counterexample and fails the phase-1 gate.
func checkForwardGate(t testing.TB, probes []differentialProbe, inputs []string, record *ledger) {
	t.Helper()
	for _, probe := range probes {
		if probe.result.Fallback != FallbackNone {
			continue // not prefilterable: original path always taken
		}
		re := compileLikeEngine(t, probe.pattern)
		if re == nil {
			continue
		}
		for _, input := range inputs {
			matched, err := re.MatchString(input)
			cond := Evaluate(probe.result.AST, input)
			record.record(probe.pattern, input, cond, matched, err)
			if !cond && matched && err == nil {
				t.Fatalf("FORWARD GATE VIOLATION (soundness counterexample)\n  pattern=%q\n  input=%q (valid_utf8=%v)\n  AST literals=%v\n  regex matched although necessary condition failed",
					probe.pattern, input, utf8.ValidString(input), probe.result.Literals)
			}
		}
	}
}

// ledger records the differential statistics: forward coverage (AST=false
// cases actually skipped), reverse surplus (AST=true but no match), and the
// error-class distribution. Reverse gate: AST=true must NOT be treated as a
// match — we only count.
type ledger struct {
	probes           int
	astFalse         int
	astFalseNoMatch  int
	astTrue          int
	astTrueNoMatch   int
	matched          int
	errNormal        int
	errTimeout       int
	errOther         int
	counterexamples  []string
}

func (l *ledger) record(pattern, input string, cond, matched bool, err error) {
	l.probes++
	switch classifyErr(err) {
	case errClassNormal:
		l.errNormal++
	case errClassTimeout:
		l.errTimeout++
	case errClassOther:
		l.errOther++
	}
	if !cond {
		l.astFalse++
		if !matched || err != nil {
			l.astFalseNoMatch++
		} else {
			l.counterexamples = append(l.counterexamples, fmt.Sprintf("pattern=%q input=%q", pattern, input))
		}
	} else {
		l.astTrue++
		if !matched || err != nil {
			l.astTrueNoMatch++
		}
	}
	if matched && err == nil {
		l.matched++
	}
}

// adversarialInputs builds the mandated differential input corpus.
func adversarialInputs() []string {
	inputs := []string{
		// order-swapped literals: abc.*def conditions hold as sets but the
		// regex cannot match
		"def......abc",
		"abc",
		"def",
		"abcabc",
		"abcdef",
		"abcdefabcdef",
		// repeats and intervals
		strings.Repeat("a", 300),
		strings.Repeat("ab", 150),
		"a",
		"",
		" ",
		// invalid UTF-8 and U+FFFD (blocker item 2)
		string([]byte{0xff}),
		string([]byte{'a', 0xff, 'b', 'c', 'd'}),
		string([]byte{0xc3, 0x28}), // broken 2-byte sequence
		"\uFFFDabc\uFFFDefg",
		// unicode: combining vs precomposed must not be normalized
		"e\u0301abc",    // decomposed e-acute
		"\u00e9abc",     // precomposed e-acute
		"ＡＢＣdef",       // fullwidth A-C (case folding trap)
		"İstanbul abc",  // dotted capital I: ToLower(İ)=='i'
		"ſonnetz abc",   // latin long s: ToLower(ſ)=='ſ' — must NOT fold to s
		"ABCK\u212Aabc", // Kelvin sign: ToLower(U+212A)=='k'
		"abc\u0130def",  // İ mid-literal
		"ＩＢＭ",           // fullwidth IBM
		"ÍBmÇ",          // accented letters under (?i)
		"abc\u212Adef",  // Kelvin mid-literal
		// high-entropy noise
		"q8wZ9Er2Tt1vLp0xKm3nB7cVd4Fg6hJ5kYlUiOaPsDfGhHjKlZeRx CtWv NbMc Q",
		// long literal-ish payloads
		strings.Repeat("SELECT UNION DROP --", 20),
		"../../../../../etc/passwd%00",
		"<script>alert(1)</script>",
		// large AC-output stress: many overlapping candidate hits
		strings.Repeat("abcdefgh", 60),
	}
	return inputs
}

// builtinTrickyPatterns are hand-picked constructs exercising every node
// class of the extractor rule table.
func builtinTrickyPatterns() []string {
	return []string{
		"abc",
		"abc.*def",
		"abc.{1,10}def",
		"^abc",
		"abc$",
		"^abc$",
		"\\bdef\\b",
		"(?:abc|xyz)pqr",
		"(?:abc|x*)",
		"(?:abc)*def",
		"(?:abc)+def",
		"(?:abc){2,3}def",
		"(?:abc){0}def",
		"a{3}b{2}c{1,}",
		"a{0,3}b+c?",
		"[A-Z]{3}\\d{2,}[a-z]+",
		"(?i)SELECT.*UNION",
		"ab(?i)cd",
		"(?s)abc.*def",
		"(?m)^abc",
		"(?x) abc # comment \n def",
		"\\uFFFD",
		"\uFFFD+",
		"(?=abc)def",
		"(?!abc)def",
		"(?<=abc)def",
		"(?<!abc)def",
		"a(?>bc|bd)c",
		"\\w+@\\w+\\.com",
		"https?://[^\\s]+",
		"(?:union|select|insert).{0,40}(?:from|into|table)",
		"%27|%22|%2527|--|;",
		"\\.\\./|\\.\\.\\\\",
		"\\x27|\\x22",
		"(a)(b)?(c)*",
		"((a)|(b))+c",
		"a[b-c]{2,}d?",
		"[^abc]{5,10}",
		"(?:\\d{1,3}\\.){3}\\d{1,3}",
		"",
		"a|",
		"|a",
		"()",
		"()?",
		"(a|)",
		"(?:a|b|)",
		"[",
		"\\",
		"a{2,1}", // invalid interval
		"*x",
		"(?<name>ab)c", // named group
		"\\p{L}+abc",
		"\\Q.*+[]\\Eabc",
		"x(?:[a-z]{3}|[0-9]{3})y",
	}
}

// randomPattern generates a random regex over a small alphabet, using the
// same construct set as the rule table. Deterministic seed for
// reproducibility (counterexamples must be replayable).
func randomPattern(rng *rand.Rand, depth int) string {
	leaf := func() string {
		switch rng.Intn(8) {
		case 0:
			return "a"
		case 1:
			return "b"
		case 2:
			return "c"
		case 3:
			return "d"
		case 4:
			return "[ab-c]"
		case 5:
			return "[ace]"
		case 6:
			return "Ab"
		default:
			return "."
		}
	}
	if depth <= 0 {
		return leaf()
	}
	// (?i) prefix applied to a whole random subpattern exercises folded
	// leaves in every construct combination.
	if rng.Intn(10) == 0 {
		return "(?i)" + randomPattern(rng, depth)
	}
	switch rng.Intn(12) {
	case 0, 1, 2:
		return leaf()
	case 3:
		return randomPattern(rng, depth-1) + randomPattern(rng, depth-1)
	case 4:
		return "(?:" + randomPattern(rng, depth-1) + "|" + randomPattern(rng, depth-1) + ")"
	case 5:
		return randomPattern(rng, depth-1) + "*"
	case 6:
		return randomPattern(rng, depth-1) + "+"
	case 7:
		return randomPattern(rng, depth-1) + "?"
	case 8:
		return "(?:" + randomPattern(rng, depth-1) + ")" + "{1,3}"
	case 9:
		return "(?=" + randomPattern(rng, depth-1) + ")"
	case 10:
		return "(?!" + randomPattern(rng, depth-1) + ")"
	default:
		return "(?:" + randomPattern(rng, depth-1) + ")*"
	}
}

func randomInputs(rng *rand.Rand, n int) []string {
	inputs := make([]string, 0, n)
	alphabets := []string{"abcd", "abcd.", "abcdef", "\uFFFDab\xffcd"}
	for i := 0; i < n; i++ {
		alpha := alphabets[rng.Intn(len(alphabets))]
		length := rng.Intn(24)
		var b strings.Builder
		for j := 0; j < length; j++ {
			b.WriteByte(alpha[rng.Intn(len(alpha))])
		}
		inputs = append(inputs, b.String())
	}
	return inputs
}

// TestDifferentialRandomPatterns is the property-based forward gate: for
// random patterns and random inputs, AST=false must imply regex non-match.
func TestDifferentialRandomPatterns(t *testing.T) {
	rng := rand.New(rand.NewSource(20261222))
	record := &ledger{}
	var probes []differentialProbe
	compiled := 0
	for i := 0; i < 8000; i++ {
		pattern := randomPattern(rng, 3)
		res := Extract(pattern)
		if res.Fallback != FallbackNone {
			continue
		}
		if compileLikeEngine(t, pattern) == nil {
			// Extraction succeeded but production compile fails: the pattern
			// would never be indexed as a regexNode. Still a mismatch worth
			// flagging loudly.
			t.Fatalf("extractor accepted pattern that production compile rejects: %q", pattern)
		}
		compiled++
		probes = append(probes, differentialProbe{pattern: pattern, result: res})
	}
	inputs := append(adversarialInputs(), randomInputs(rng, 30)...)
	checkForwardGate(t, probes, inputs, record)

	t.Logf("probes=%d compiled-extractable=%d checks=%d ast_false=%d (all non-match=%d) ast_true=%d no_match=%d matched=%d errNormal=%d errTimeout=%d errOther=%d",
		len(probes), compiled, record.probes, record.astFalse, record.astFalseNoMatch, record.astTrue, record.astTrueNoMatch, record.matched, record.errNormal, record.errTimeout, record.errOther)
	if record.astFalse == 0 {
		t.Fatal("differential corpus exercised no AST=false cases; coverage insufficient")
	}
	if record.counterexamples != nil {
		t.Fatalf("counterexamples: %v", record.counterexamples)
	}
}

// TestDifferentialTrickyPatterns runs the hand-picked construct corpus.
func TestDifferentialTrickyPatterns(t *testing.T) {
	record := &ledger{}
	var probes []differentialProbe
	for _, pattern := range builtinTrickyPatterns() {
		res := Extract(pattern)
		if res.Fallback != FallbackNone {
			continue
		}
		probes = append(probes, differentialProbe{pattern: pattern, result: res})
	}
	inputs := adversarialInputs()
	checkForwardGate(t, probes, inputs, record)
	t.Logf("probes=%d checks=%d ast_false=%d ast_true=%d matched=%d errNormal=%d errTimeout=%d errOther=%d",
		len(probes), record.probes, record.astFalse, record.astTrue, record.matched, record.errNormal, record.errTimeout, record.errOther)
}

// TestTimeoutSemantics verifies the original single-regex 100ms timeout is
// real and that its error classification is stable — the phase-1/2 baseline
// (3.6: verify the 100ms timeout actually works).
func TestTimeoutSemantics(t *testing.T) {
	re := compileLikeEngine(t, `x(x+)+y`) // catastrophic backtracking (not collapsed by the parser peephole optimizer)
	if re == nil {
		t.Fatal("pathological pattern failed to compile")
	}
	input := strings.Repeat("x", 300) + "!"
	start := time.Now()
	matched, err := re.MatchString(input)
	elapsed := time.Since(start)
	if matched {
		t.Fatal("pathological pattern must not match")
	}
	if classifyErr(err) != errClassTimeout {
		t.Fatalf("expected timeout error, got %v (class=other)", err)
	}
	if elapsed < 50*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("timeout did not bound the match sanely: elapsed=%v err=%v", elapsed, err)
	}
	t.Logf("100ms timeout verified: elapsed=%v err=%v", elapsed, err)
}

// TestUnindexedLiteralIsTrue encodes blocker item 3 at AST level: a literal
// leaf dropped from the AC index (too long, over budget, build failure) must
// evaluate as TRUE — "possibly present" — never FALSE. Phase-2 uses this by
// replacing unindexed leaves with True() before evaluation; here we pin the
// algebra.
func TestUnindexedLiteralIsTrue(t *testing.T) {
	// AND(abc, def): drop 'def' from the index -> AND(abc, TRUE) -> abc.
	ast := Simplify(And(Literal([]rune("abc")), True()))
	if Evaluate(ast, "zzz") != false {
		t.Fatal("abc required: input without abc must be excluded")
	}
	if Evaluate(ast, "xxabcxx") != true {
		t.Fatal("abc present: must not exclude")
	}
	// OR branch: dropping a literal must NOT delete the branch
	// (OR(abc, TRUE) -> TRUE, i.e. cannot prefilter at all).
	ast2 := Simplify(Or(Literal([]rune("abc")), True()))
	if Evaluate(ast2, "nothing here") != true {
		t.Fatal("OR with unindexed branch must never exclude")
	}
}

// TestRealRuleCorpusDifferential runs the forward gate over every extractable
// regex of the real 2303-rule fixture (skips when the fixture is absent so
// CI stays green; run locally for the phase-1 review).
func TestRealRuleCorpusDifferential(t *testing.T) {
	fixture := "/tmp/fe-rules-2303.json"
	patterns, err := loadFixtureRegexPatterns(fixture)
	if err != nil {
		t.Skipf("fixture not available: %v", err)
	}
	record := &ledger{}
	var probes []differentialProbe
	var compileRejects int
	for _, pattern := range patterns {
		if compileLikeEngine(t, pattern) == nil {
			compileRejects++
			continue
		}
		res := Extract(pattern)
		if res.Fallback != FallbackNone {
			continue
		}
		probes = append(probes, differentialProbe{pattern: pattern, result: res})
	}
	inputs := adversarialInputs()
	checkForwardGate(t, probes, inputs, record)
	t.Logf("fixture patterns=%d compile_rejects=%d extractable=%d checks=%d ast_false=%d ast_true=%d matched=%d errTimeout=%d",
		len(patterns), compileRejects, len(probes), record.probes, record.astFalse, record.astTrue, record.matched, record.errTimeout)
	if record.counterexamples != nil {
		t.Fatalf("counterexamples against real corpus: %v", record.counterexamples)
	}
}
