package acextract

import (
	"strings"
	"testing"

	"github.com/phil-fly/FireEye/acextract/regexsyntax"
)

// extractOK is a helper asserting a pattern extracts with the expected
// literal set.
func extractOK(t *testing.T, pattern string, wantLiterals ...string) Result {
	t.Helper()
	res := Extract(pattern)
	if res.Fallback != FallbackNone {
		t.Fatalf("Extract(%q): unexpected fallback %q (bad=%v)", pattern, res.Fallback, res.UnsupportedKinds)
	}
	if len(res.Literals) != len(wantLiterals) {
		t.Fatalf("Extract(%q): literals = %v, want %v", pattern, res.Literals, wantLiterals)
	}
	got := map[string]bool{}
	for _, l := range res.Literals {
		got[l] = true
	}
	for _, w := range wantLiterals {
		if !got[w] {
			t.Fatalf("Extract(%q): missing literal %q (got %v)", pattern, w, got)
		}
	}
	return res
}

func TestExtractSimpleLiterals(t *testing.T) {
	extractOK(t, "abc", "abc")
	extractOK(t, `abc.*def`, "abc", "def")
	extractOK(t, `abc[0-9]+def`, "abc", "def")
	extractOK(t, `/wp-admin/admin-post\.php`, "/wp-admin/admin-post.php")
}

func TestExtractMergeAdjacentLiterals(t *testing.T) {
	// Concatenation of adjacent literal leaves merges into one longer
	// literal (contiguity is implied by concat).
	extractOK(t, "abc(?:)def", "abcdef")
	extractOK(t, `(?:abc)(?:def)`, "abcdef")
}

func TestExtractQuantifierNecessity(t *testing.T) {
	// Minimum repeat count decides necessity; greediness must not.
	// NOTE: adjacent literal leaves in a concat merge into one longer
	// literal (contiguity is implied), so "a"+ / a{3} merge with the
	// following literal — a stronger but equally sound constraint.
	extractOK(t, `a*bc`, "bc")   // a* min 0 -> no constraint
	extractOK(t, `a?bc`, "bc")   // min 0
	extractOK(t, `a{0,5}bc`, "bc") // min 0
	extractOK(t, `a+bc`, "abc")  // a+ -> "a", merged with "bc"
	extractOK(t, `a{3}bc`, "aaabc")
	extractOK(t, `a{2,}bc`, "aabc")
	extractOK(t, `a+?bc`, "abc") // lazy: min 1 unchanged
	extractOK(t, `x{2,4}?y`, "xxy")
}

func TestExtractLoopGroupMin(t *testing.T) {
	extractOK(t, `(?:abc){2,}`, "abc")
	extractOK(t, `(?:abc)*def`, "def")
	extractOK(t, `(?:abc|xyz)+`, "abc", "xyz")
	// group loop min 0 with TRUE child: whole thing TRUE -> no literal
	res := Extract(`(?:\d+)*xyz`)
	if res.Fallback != FallbackNoLiteral {
		// \d+ is a set -> TRUE, so OR-child TRUE, loop min 0 -> TRUE; xyz
		// still present in concat... AND(TRUE, xyz) -> xyz. So this must
		// extract xyz, not be no_literal.
		if res.Fallback != FallbackNone || len(res.Literals) != 1 || res.Literals[0] != "xyz" {
			t.Fatalf(`(?:\d+)*xyz: got fallback=%q literals=%v`, res.Fallback, res.Literals)
		}
	}
}

func TestExtractTrueSemantics(t *testing.T) {
	// OR(x, TRUE) must collapse to TRUE: the regex cannot be excluded.
	res := Extract(`(?:abc|x*)`)
	if res.Fallback != FallbackNoLiteral || res.AST.Op != OpTrue {
		t.Fatalf(`(?:abc|x*): want TRUE/no_literal, got fallback=%q ast=%v`, res.Fallback, res.AST)
	}
	// AND(abc, TRUE) simplifies to abc.
	extractOK(t, `(?:abc)x*`, "abc")
	// Zero-width only / negative assertions: stay TRUE.
	for _, p := range []string{`^$`, `(?!abc)`, `y?`, ``} {
		res := Extract(p)
		if res.Fallback != FallbackNoLiteral || res.AST.Op != OpTrue {
			t.Fatalf("%q: want TRUE/no_literal, got fallback=%q ast=%v", p, res.Fallback, res.AST)
		}
	}
}

func TestExtractLookaheadNecessity(t *testing.T) {
	// A necessarily-executed positive lookaround contributes its asserted
	// subpattern's literal constraints (sound: the whole regex matched
	// implies the assertion held).
	extractOK(t, `(?=abc)`, "abc")
	extractOK(t, `(?=abc)def`, "abc", "def")
	extractOK(t, `x(?=abc)y`, "x", "abc", "y")
	extractOK(t, `(?=.*action=)`, "action=")
	// The multi-lookahead conjunctive shape used heavily by the rule corpus.
	extractOK(t, `(?=.*(?:^|[?&])a=b(?:&|$))(?=.*(?:^|[?&])c=d(?:&|$)).*`, "a=b", "c=d")
	// Lookaround literals are presence constraints: they must NOT merge with
	// adjacent positional literals into contiguity claims.
	resMerge := Extract(`(?=abc)(?=def)ghi`)
	if resMerge.Fallback != FallbackNone {
		t.Fatalf("unexpected fallback %q", resMerge.Fallback)
	}
	for _, l := range resMerge.Literals {
		if l == "abcdefghi" {
			t.Fatalf(`(?=abc)(?=def)ghi must not claim contiguous "abcdefghi", literals=%v`, resMerge.Literals)
		}
	}
	// A lookaround inside a min-0 loop may never run: no constraint.
	res := Extract(`(?=abc)*def`)
	if res.Fallback != FallbackNone || len(res.Literals) != 1 || res.Literals[0] != "def" {
		t.Fatalf(`(?=abc)*def: want only def, got fallback=%q literals=%v`, res.Fallback, res.Literals)
	}
	// Negative lookarounds prove nothing about presence.
	res2 := Extract(`(?!abc)def`)
	if res2.Fallback != FallbackNone || len(res2.Literals) != 1 || res2.Literals[0] != "def" {
		t.Fatalf(`(?!abc)def: want only def, got %v`, res2.Literals)
	}
}

func TestExtractNoDNFExpansion(t *testing.T) {
	// NOTE: the regexp2 parser folds single-char alternations like (?:a|b)
	// into a set node carrying the RANGE a-b; per the conservative rule table
	// a real range is unextractable. Multi-char alternations survive as
	// Alternate nodes, so the no-DNF guarantee is tested on those.
	res := extractOK(t, `(?:abc|xyz)(?:pqr|uvw)(?:lmn|opq)`, "abc", "xyz", "pqr", "uvw", "lmn", "opq")
	if res.AST.Op != OpAnd {
		t.Fatalf("want top-level AND, got op=%d", res.AST.Op)
	}
	for _, k := range res.AST.Kids {
		if k.Op != OpOr {
			t.Fatalf("want OR children (no DNF), got op=%d", k.Op)
		}
	}
	if len(res.AST.Kids) != 3 {
		t.Fatalf("want 3 OR children, got %d", len(res.AST.Kids))
	}
}

func TestExtractEnumeratedCharSet(t *testing.T) {
	// A bracket class of enumerated single chars extracts as OR literals.
	extractOK(t, `[ace]def`, "a", "c", "e", "def")
	// A real range stays unextractable (conservative).
	res := Extract(`[a-c]def`)
	if res.Fallback != FallbackNone || len(res.Literals) != 1 || res.Literals[0] != "def" {
		t.Fatalf("[a-c]def: want only 'def', got fallback=%q literals=%v", res.Fallback, res.Literals)
	}
}

func TestExtractCaseInsensitiveFolded(t *testing.T) {
	// IgnoreCase literals extract as folded leaves (rune-wise ToLower on
	// both sides mirrors regexp2's parser+runner exactly).
	res := Extract(`(?i)abcdef`)
	if res.Fallback != FallbackNone {
		t.Fatalf("(?i)abcdef: unexpected fallback %q", res.Fallback)
	}
	if len(res.Leaves) != 1 || res.Leaves[0].Text != "abcdef" || !res.Leaves[0].Folded {
		t.Fatalf("(?i)abcdef: want folded leaf abcdef, got %+v", res.Leaves)
	}
	// Mixed case-sensitivity: only the (?i) part is folded.
	res2 := Extract(`ab(?i)cd`)
	if res2.Fallback != FallbackNone {
		t.Fatalf("ab(?i)cd: unexpected fallback %q", res2.Fallback)
	}
	if len(res2.Leaves) != 2 {
		t.Fatalf("ab(?i)cd: want 2 leaves, got %+v", res2.Leaves)
	}
	for _, l := range res2.Leaves {
		if l.Folded && l.Text != "cd" {
			t.Fatalf("ab(?i)cd: folded leaf must be cd, got %+v", res2.Leaves)
		}
		if !l.Folded && l.Text != "ab" {
			t.Fatalf("ab(?i)cd: sensitive leaf must be ab, got %+v", res2.Leaves)
		}
	}
	// Adjacent folded literals merge into one folded run.
	res3 := Extract(`(?i)abc(?i)def`)
	if res3.Fallback != FallbackNone || len(res3.Leaves) != 1 || res3.Leaves[0].Text != "abcdef" || !res3.Leaves[0].Folded {
		t.Fatalf("(?i)abc(?i)def: want single folded abcdef, got %+v", res3.Leaves)
	}
	// Folded leaves must NOT merge across case modes.
	res4 := Extract(`(?i)abcDEF`)
	if res4.Fallback != FallbackNone {
		t.Fatalf("(?i)abcDEF: fallback %q", res4.Fallback)
	}
	for _, l := range res4.Leaves {
		if !l.Folded {
			t.Fatalf("(?i)abcDEF: every char is under (?i), got sensitive leaf %+v", l)
		}
	}
}

func TestFoldRunesMatchesRegexp2Semantics(t *testing.T) {
	// The probe facts validated against regexp2 v1.11.4 itself:
	//   (?i)i matches İ (ToLower(İ)=='i'), (?i)s does NOT match ſ
	//   (ToLower(ſ)=='ſ'), (?i)k matches K (ToLower(U+212A)=='k').
	// FoldRunes must reproduce the same mapping.
	if FoldRunes([]rune{'İ'})[0] != 'i' {
		t.Fatal("FoldRunes(İ) must be i")
	}
	if FoldRunes([]rune{'ſ'})[0] != 'ſ' {
		t.Fatal("FoldRunes(ſ) must stay ſ")
	}
	if FoldRunes([]rune{0x212A})[0] != 'k' {
		t.Fatal("FoldRunes(Kelvin) must be k")
	}
}

func TestExtractUnsupportedAndFallback(t *testing.T) {
	// Backreference: parse may fail in RE2 mode or produce ntRef; either way
	// the pattern must fall back.
	res := Extract(`(\w+)\1`)
	if res.Fallback == FallbackNone {
		t.Fatalf(`(\w+)\1 must not prefilter; got literals %v`, res.Literals)
	}
	if res.Fallback == FallbackUnsupportedNode && len(res.UnsupportedKinds) == 0 {
		t.Fatalf("unsupported fallback must record kinds")
	}
	// Conditional expression.
	if res := Extract(`(a)(?(1)b|c)`); res.Fallback == FallbackNone {
		t.Fatalf("conditional must not prefilter")
	}
	// Parse error.
	if res := Extract(`[a-`); res.Fallback != FallbackParseError {
		t.Fatalf("broken pattern: want parse_error, got %q", res.Fallback)
	}
	// Non-UTF-8 pattern source.
	if res := Extract(string([]byte{'a', 0xff, 'b'})); res.Fallback != FallbackPatternNotUTF8 {
		t.Fatalf("non-utf8 pattern: want pattern_not_utf8, got %q", res.Fallback)
	}
	// AST too large: a literal longer than maxLiteralRunes aborts extraction.
	if res := Extract(strings.Repeat("a", 200)); res.Fallback != FallbackASTTooLarge {
		t.Fatalf("overlong literal: want ast_too_large, got %q", res.Fallback)
	}
}

func TestExtractUFFFDLiteralNeverIndexed(t *testing.T) {
	// Blocker item 2: a \uFFFD literal must never become an AC pattern.
	res := Extract("\uFFFD")
	if res.Fallback != FallbackNoLiteral || res.AST.Op != OpTrue {
		t.Fatalf("U+FFFD literal: want TRUE, got fallback=%q ast=%v", res.Fallback, res.AST)
	}
}

func TestNodeKindCounter(t *testing.T) {
	kinds := map[int32]int{}
	res := Extract(`abc.*def`, WithNodeKindCounter(func(k int32) { kinds[k]++ }))
	if res.Fallback != FallbackNone {
		t.Fatalf("unexpected fallback")
	}
	if kinds[int32(regexsyntax.KMulti)] == 0 {
		t.Fatalf("expected at least one KMulti node, kinds=%v", kinds)
	}
}

func TestSimplifyAlgebra(t *testing.T) {
	// OR(TRUE, lit) -> TRUE
	or := Simplify(Or(True(), Literal([]rune("abc"))))
	if or.Op != OpTrue {
		t.Fatalf("OR with TRUE must be TRUE")
	}
	// AND(TRUE, lit) -> lit
	and := Simplify(And(True(), Literal([]rune("abc"))))
	if and.Op != OpLiteral || string(and.Lit) != "abc" {
		t.Fatalf("AND(TRUE, lit) must simplify to lit, got %+v", and)
	}
	// AND(lit, lit) dedupes
	and2 := Simplify(And(Literal([]rune("abc")), Literal([]rune("abc"))))
	if and2.Op != OpLiteral {
		t.Fatalf("duplicate literal AND must collapse, got op=%d", and2.Op)
	}
}

func TestEvaluateUTF8Gate(t *testing.T) {
	ast := Literal([]rune("abc"))
	// Invalid UTF-8 input: literal evaluation must return TRUE (cannot
	// prove absence).
	if !Evaluate(ast, string([]byte{0xff, 'a', 'b', 'c'})) {
		t.Fatal("invalid UTF-8 input must evaluate TRUE for literal leaves")
	}
	if Evaluate(ast, "xxx") {
		t.Fatal("abc absent must evaluate false")
	}
	if !Evaluate(ast, "xxabcxx") {
		t.Fatal("abc present must evaluate true")
	}
	// The canonical blocker-2 counterexample: input=string([]byte{0xff})
	// with pattern \uFFFD. The pattern never becomes an AC pattern (see
	// TestExtractUFFFDLiteralNeverIndexed); the UTF-8 gate is defense in
	// depth for any future multi-byte literal.
}
