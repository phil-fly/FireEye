package acextract

import (
	"unicode/utf8"

	"github.com/phil-fly/FireEye/acextract/regexsyntax"
)

// FallbackReason enumerates why a regex cannot be safely prefiltered.
// Every reason is a conservative decision: the regex keeps its original
// execution path. None of them relax a constraint; they only widen coverage
// of the original path.
type FallbackReason string

const (
	FallbackNone            FallbackReason = "" // extraction succeeded
	FallbackParseError      FallbackReason = "parse_error"
	FallbackUnsupportedNode FallbackReason = "unsupported_node"
	FallbackASTTooLarge     FallbackReason = "ast_too_large"
	FallbackPatternNotUTF8  FallbackReason = "pattern_not_utf8"
	FallbackRightToLeft     FallbackReason = "right_to_left"
	FallbackNoLiteral       FallbackReason = "no_literal" // AST is TRUE; nothing to prefilter
)

// Limits guard the extractor against pathological trees/ASTs. Exceeding any
// limit aborts extraction for that pattern (fallback), it never widens the
// per-node safety rules.
const (
	maxASTDepth     = 16
	maxLiteralRunes = 128
	maxSetChars     = 16
	// maxSyntaxNodes bounds the syntax-tree walk itself (review P1-4):
	// resource limits must hold while traversing, not only after the AST is
	// built. Pathological trees fall back instead of exhausting memory.
	maxSyntaxNodes = 8192
)

// ExtractOption tunes the extractor.
type ExtractOption func(*extractor)

// WithNodeKindCounter records the syntax node-type distribution while
// walking (audit requirement 3.1: statistics over the real rule corpus).
func WithNodeKindCounter(counter func(kind int32)) ExtractOption {
	return func(x *extractor) { x.onNodeKind = counter }
}

type extractor struct {
	onNodeKind func(kind int32)
	nodes      int // syntax nodes visited so far (bounded by maxSyntaxNodes)
}

// Result is the extraction outcome for one regex pattern.
type Result struct {
	Pattern          string
	AST              *BoolExpr      // simplified; non-nil when extractable or no_literal
	Literals         []string       // deduplicated leaf texts (reporting)
	Leaves           []Leaf         // deduplicated leaves with scan mode (AC patterns)
	Fallback         FallbackReason
	UnsupportedKinds []int32        // populated for FallbackUnsupportedNode
}

// Extract parses pattern with the vendored regexp2 v1.11.4 syntax parser
// under RegexOptions RE2 — exactly the options FireEye's compileRegexPattern
// uses (rule.go: regexp2.Compile(pattern, regexp2.RE2)). Using the same
// parser source and the same mode guarantees identical syntax interpretation
// (blocker item 4: extractor and matcher must agree on escapes, quantifier
// support, and inline flags).
func Extract(pattern string, opts ...ExtractOption) Result {
	x := &extractor{}
	for _, o := range opts {
		o(x)
	}
	res := Result{Pattern: pattern}

	// The matcher matches runes; a pattern that is not valid UTF-8 must not
	// have its byte content trusted for extraction.
	if !utf8.ValidString(pattern) {
		res.Fallback = FallbackPatternNotUTF8
		return res
	}

	tree, err := regexsyntax.Parse(pattern, regexsyntax.RE2)
	if err != nil {
		res.Fallback = FallbackParseError
		return res
	}
	if tree.TreeOptions()&regexsyntax.RightToLeft != 0 {
		res.Fallback = FallbackRightToLeft
		return res
	}

	// Root is necessarily executed when the regex matches.
	ast, fb, bad := x.walkNode(tree.Root(), 0, true)
	if fb != FallbackNone {
		res.Fallback = fb
		res.UnsupportedKinds = bad
		return res
	}
	ast = Simplify(ast)
	if Depth(ast) > maxASTDepth {
		res.Fallback = FallbackASTTooLarge
		return res
	}
	if ast.Op == OpTrue {
		res.Fallback = FallbackNoLiteral
		res.AST = ast // still reported: proves "no necessary literal constraint"
		return res
	}
	res.AST = ast
	res.Leaves = Leaves(ast)
	res.Literals = Literals(ast)
	return res
}

// walkNode implements the per-node conservative extraction rules — this
// function IS the static safety proof. See the rule table in the phase-1
// report; the short form:
//
//	literal leaves        -> literal (guarded by IgnoreCase)
//	char loops/reps m>0   -> literal rune × m
//	finite char sets      -> OR of enumerated chars (ranges/categories/
//	                         negation/subtraction stay unextractable)
//	quantifiers m==0      -> TRUE (may match zero times)
//	group loops m>0       -> child constraint required
//	concat                -> AND (adjacent literals merged)
//	alternate             -> OR (any TRUE child => TRUE)
//	groups/captures       -> pass-through
//	lookaheads (Require)  -> child constraints extracted ONLY when the
//	                         assertion is necessarily executed (exec=true);
//	                         otherwise TRUE
//	negative lookarounds  -> TRUE (prove nothing about literal presence)
//	zero-width anchors    -> TRUE
//	backrefs, conditionals-> whole-regex fallback
//	unknown kinds         -> whole-regex fallback
//
// exec reports whether this node is guaranteed to execute when the whole
// regex matches:
//
//	root, concat children, alternate branch children, loop children with
//	min>0, Require children (when the assertion necessarily runs): exec=true
//	loop children with min==0: the loop body may never run — exec=false
//
// The implication chain for Require under exec=true: regex matched ⇒ concat
// reached the assertion ⇒ assertion held ⇒ the asserted subpattern matched
// (at some position) ⇒ every literal-presence constraint of the asserted
// subpattern holds. Literal-presence is position-independent, so the child's
// constraint set is a sound necessary condition of the whole regex.
func (x *extractor) walkNode(n *regexsyntax.RegexNode, depth int, exec bool) (*BoolExpr, FallbackReason, []int32) {
	if n == nil {
		return True(), FallbackNone, nil
	}
	if x.onNodeKind != nil {
		x.onNodeKind(n.Kind())
	}
	x.nodes++
	if x.nodes > maxSyntaxNodes {
		return nil, FallbackASTTooLarge, nil
	}
	if depth > maxASTDepth*8 { // syntax tree can legitimately be deeper than the AST
		return nil, FallbackASTTooLarge, nil
	}

	opts := n.NodeOptions()
	ignoreCase := opts&regexsyntax.IgnoreCase != 0

	switch regexsyntax.NodeKind(n.Kind()) {
	case regexsyntax.KOne:
		if ignoreCase {
			// IgnoreCase literal: regexp2 lowers pattern and input runes
			// with unicode.ToLower on both sides (parser.go / runner.go), so
			// the lowered literal tested against the lowered input is a
			// sound necessary condition.
			return x.foldLiteralOf([]rune{n.Rune()})
		}
		if !validLiteralRune(n.Rune()) {
			return True(), FallbackNone, nil
		}
		return Literal([]rune{n.Rune()}), FallbackNone, nil

	case regexsyntax.KMulti:
		if ignoreCase {
			return x.foldLiteralOf([]rune(n.Str()))
		}
		return x.literalOf([]rune(n.Str()))

	case regexsyntax.KOnerep:
		if n.Min() > 0 && validLiteralRune(n.Rune()) && n.Min() <= maxLiteralRunes {
			// The Min <= maxLiteralRunes guard MUST run before repRune
			// allocates (review P1-4): `a{100000000}` would otherwise
			// allocate hundreds of millions of runes during rule loading.
			// Larger minimums relax to TRUE — always sound.
			if ignoreCase {
				return x.foldLiteralOf(repRune(n.Rune(), n.Min()))
			}
			return x.literalOf(repRune(n.Rune(), n.Min()))
		}
		return True(), FallbackNone, nil

	case regexsyntax.KOneloop, regexsyntax.KOnelazy:
		if n.Min() > 0 && validLiteralRune(n.Rune()) && n.Min() <= maxLiteralRunes {
			if ignoreCase {
				return x.foldLiteralOf(repRune(n.Rune(), n.Min()))
			}
			return x.literalOf(repRune(n.Rune(), n.Min()))
		}
		return True(), FallbackNone, nil

	case regexsyntax.KNotone, regexsyntax.KNotonerep, regexsyntax.KNotoneloop, regexsyntax.KNotonelazy:
		// Negated single-char class: proves no specific literal.
		return True(), FallbackNone, nil

	case regexsyntax.KSet:
		// A set node matches one character out of its (possibly huge) class.
		// Only a plain finite enumeration of single characters can be
		// extracted (as OR of one-char literals): ranges, categories,
		// negation, subtraction and case folding all stay unextractable.
		if !ignoreCase {
			if chars := n.FiniteChars(); len(chars) > 0 && len(chars) <= maxSetChars {
				if ors, ok := setLiterals(chars); ok {
					return ors, FallbackNone, nil
				}
			}
		}
		// Character-class match proves no specific literal substring.
		return True(), FallbackNone, nil

	case regexsyntax.KSetrep, regexsyntax.KSetloop, regexsyntax.KSetlazy:
		// min >= 1 implies "at least one char of the set appears"; min == 0
		// (e.g. [ace]*) implies nothing.
		if n.Min() == 0 || ignoreCase {
			return True(), FallbackNone, nil
		}
		if chars := n.FiniteChars(); len(chars) > 0 && len(chars) <= maxSetChars {
			if ors, ok := setLiterals(chars); ok {
				return ors, FallbackNone, nil
			}
		}
		return True(), FallbackNone, nil

	case regexsyntax.KLoop, regexsyntax.KLazyloop:
		if n.Min() == 0 {
			// *, ?, {0,n}: may match zero times; neither the body's literals
			// nor its assertions are necessary conditions.
			return True(), FallbackNone, nil
		}
		kids := n.Children()
		if len(kids) != 1 {
			return nil, FallbackUnsupportedNode, []int32{n.Kind()}
		}
		child, fb, bad := x.walkNode(kids[0], depth+1, true)
		if fb != FallbackNone {
			return nil, fb, bad
		}
		// min >= 1 contiguous repetitions: the child's own necessary
		// condition must hold. Lazy/greedy does not change the minimum.
		return child, FallbackNone, nil

	case regexsyntax.KConcatenate:
		kids := n.Children()
		parts := make([]*BoolExpr, 0, len(kids))
		var pending []rune
		var pendingFolded bool
		hasPending := false
		flush := func() {
			if !hasPending {
				return
			}
			lit, fb, _ := x.literalOf(pending)
			if fb != FallbackNone {
				pending = nil
				hasPending = false
				return
			}
			if pendingFolded {
				lit = FoldLiteral(pending)
			}
			parts = append(parts, lit)
			// nil the slice: the Literal nodes share its backing array, and a
			// later append would overwrite their content.
			pending = nil
			hasPending = false
		}
		for _, k := range kids {
			sub, fb, bad := x.walkNode(k, depth+1, true)
			if fb != FallbackNone {
				return nil, fb, bad
			}
			if sub.Op == OpLiteral && (!hasPending || sub.Folded == pendingFolded) {
				// Merge only adjacent literals with the SAME case mode: the
				// merge asserts contiguity in the respective scan input
				// (original for case-sensitive, lowered for folded), and
				// contiguity in the lowered input follows from contiguity in
				// the original when every char of the merged run is folded.
				pending = append(pending, sub.Lit...)
				pendingFolded = sub.Folded
				hasPending = true
				continue
			}
			flush()
			parts = append(parts, sub)
		}
		flush()
		return And(parts...), FallbackNone, nil

	case regexsyntax.KAlternate:
		kids := n.Children()
		ors := make([]*BoolExpr, 0, len(kids))
		for _, k := range kids {
			// Exactly one branch is taken when the regex matches, and the
			// taken branch must match — so each branch's constraints are
			// conditional facts whose disjunction is still necessary.
			sub, fb, bad := x.walkNode(k, depth+1, exec)
			if fb != FallbackNone {
				return nil, fb, bad
			}
			if sub.Op == OpTrue {
				// This branch cannot be excluded by literals: the whole OR
				// can never exclude an input.
				return True(), FallbackNone, nil
			}
			ors = append(ors, sub)
		}
		return Or(ors...), FallbackNone, nil

	case regexsyntax.KCapture, regexsyntax.KGroup, regexsyntax.KGreedy:
		kids := n.Children()
		if len(kids) == 0 {
			return True(), FallbackNone, nil
		}
		if len(kids) != 1 {
			return nil, FallbackUnsupportedNode, []int32{n.Kind()}
		}
		return x.walkNode(kids[0], depth+1, exec)

	case regexsyntax.KRequire:
		// Positive lookaround. Extractable only when necessarily executed;
		// the asserted subpattern must then have matched, so its literal
		// constraints hold — as PRESENCE constraints ("appears somewhere"),
		// not positional ones. They must therefore never participate in the
		// concat literal merge, which asserts contiguity (counterexample:
		// (?=abc)(?=def)ghi on "abcZZdefQQghi" matches, but "abcdefghi" is
		// not contiguous). Wrapping in a one-kid AND node keeps the merge
		// logic from absorbing them; Simplify collapses the wrapper again.
		if !exec {
			return True(), FallbackNone, nil
		}
		kids := n.Children()
		if len(kids) != 1 {
			return nil, FallbackUnsupportedNode, []int32{n.Kind()}
		}
		child, fb, bad := x.walkNode(kids[0], depth+1, true)
		if fb != FallbackNone {
			return nil, fb, bad
		}
		if child.Op == OpLiteral {
			return &BoolExpr{Op: OpAnd, Kids: []*BoolExpr{child}}, FallbackNone, nil
		}
		return child, FallbackNone, nil

	case regexsyntax.KPrevent:
		// Negative lookaround: proves nothing about literal presence.
		return True(), FallbackNone, nil

	case regexsyntax.KBol, regexsyntax.KEol, regexsyntax.KBoundary, regexsyntax.KNonboundary,
		regexsyntax.KBeginning, regexsyntax.KStart, regexsyntax.KEndZ, regexsyntax.KEnd,
		regexsyntax.KECMABoundary, regexsyntax.KNonECMABoundary,
		regexsyntax.KNothing, regexsyntax.KEmpty:
		// Zero-width / empty: no literal constraint.
		return True(), FallbackNone, nil

	default:
		// ntRef, ntTestref, ntTestgroup and anything unknown: cannot be
		// analyzed conservatively — whole-regex fallback.
		return nil, FallbackUnsupportedNode, []int32{n.Kind()}
	}
}

func (x *extractor) literalOf(runes []rune) (*BoolExpr, FallbackReason, []int32) {
	if len(runes) == 0 {
		return True(), FallbackNone, nil
	}
	if len(runes) > maxLiteralRunes {
		return nil, FallbackASTTooLarge, nil
	}
	return Literal(runes), FallbackNone, nil
}

// foldLiteralOf builds a folded leaf from an IgnoreCase literal: lower
// rune-wise exactly like regexp2's parser does, then test against lowered
// input. Same length limits as literalOf.
func (x *extractor) foldLiteralOf(runes []rune) (*BoolExpr, FallbackReason, []int32) {
	if len(runes) == 0 {
		return True(), FallbackNone, nil
	}
	if len(runes) > maxLiteralRunes {
		return nil, FallbackASTTooLarge, nil
	}
	for _, r := range runes {
		if !validLiteralRune(r) {
			return True(), FallbackNone, nil
		}
	}
	return FoldLiteral(FoldRunes(runes)), FallbackNone, nil
}

func repRune(ch rune, m int) []rune {
	out := make([]rune, m)
	for i := range out {
		out[i] = ch
	}
	return out
}

// setLiterals builds OR(one-char literals) from an enumerated char set;
// ok=false when any char is not safely extractable as a literal.
func setLiterals(chars []rune) (*BoolExpr, bool) {
	ors := make([]*BoolExpr, 0, len(chars))
	for _, ch := range chars {
		if !validLiteralRune(ch) {
			return nil, false
		}
		ors = append(ors, Literal([]rune{ch}))
	}
	return Or(ors...), true
}

// validLiteralRune rejects runes whose regexp2 rune-matching semantics cannot
// be trusted to equal a byte-substring search. U+FFFD is excluded because in
// regexp2 the replacement rune also arises from invalid input bytes (blocker
// item 2): a \uFFFD literal must never become an AC pattern.
func validLiteralRune(ch rune) bool {
	return ch != utf8.RuneError && utf8.ValidRune(ch) && ch != 0xFFFD
}
