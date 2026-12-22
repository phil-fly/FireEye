// Package acextract implements the phase-1 lossless literal prefilter
// analysis for FireEye: a conservative necessary-condition extractor over
// regexp2 (v1.11.4, vendored syntax parser) parse trees, expressed as a
// boolean AST with TRUE semantics, plus differential-test support.
//
// Safety contract (phase-1 static proof):
//
//	Match(regex, input) == true  =>  Evaluate(AST(regex), input) == true
//
// Only Evaluate(AST, input) == false may skip the original regex. The AST is
// allowed to be strictly weaker than the regex's necessary condition (it may
// relax); it must never be stricter. Every relaxation is recorded.
package acextract

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// BoolOp is the operator of a boolean AST node.
type BoolOp int

const (
	OpTrue    BoolOp = iota // no usable constraint; always satisfied
	OpLiteral               // leaf: literal substring must appear in the input
	OpAnd                   // all children must hold
	OpOr                    // at least one child must hold
)

// BoolExpr is the necessary-condition expression for one regex. TRUE nodes
// are first-class: a branch with no safely extractable literal constraint
// contributes TRUE (never FALSE). Node/depth limits are enforced by the
// extractor; exceeding them aborts extraction (whole-regex fallback), never
// relaxes the safety judgement.
//
// A literal leaf with Folded=true carries the rune-wise unicode.ToLower of
// the original pattern literal and must be evaluated against the rune-wise
// lowered input. This mirrors regexp2 exactly: under RegexOptions.IgnoreCase
// the parser lower-cases pattern runes character by character (parser.go
// "To Lower character by character") and the runner lower-cases input runes
// with unicode.ToLower before comparing (runner.go runematch). Matching the
// original literal therefore implies the lowered input contains the lowered
// literal — a byte-substring test on both sides stays sound, with no
// restriction to ASCII.
type BoolExpr struct {
	Op     BoolOp
	Lit    []rune      // OpLiteral only; for Folded leaves already lowered
	Folded bool        // OpLiteral only: eval against lowered input/output
	Kids   []*BoolExpr // OpAnd / OpOr only
}

// True is the singleton TRUE expression.
func True() *BoolExpr { return &BoolExpr{Op: OpTrue} }

// Literal builds a case-sensitive literal leaf.
func Literal(s []rune) *BoolExpr { return &BoolExpr{Op: OpLiteral, Lit: s} }

// FoldLiteral builds an IgnoreCase literal leaf: s must already be the
// rune-wise unicode.ToLower of the original pattern text (see FoldRunes).
func FoldLiteral(s []rune) *BoolExpr { return &BoolExpr{Op: OpLiteral, Lit: s, Folded: true} }

// FoldRunes lowers a rune sequence the same way regexp2 does under
// IgnoreCase: character by character with unicode.ToLower (never ToLower on
// the whole string, which could alter surrogate pairing).
func FoldRunes(runes []rune) []rune {
	out := make([]rune, len(runes))
	for i, r := range runes {
		out[i] = unicode.ToLower(r)
	}
	return out
}

// LowerInput lowers an input string rune-wise for Folded-leaf evaluation.
func LowerInput(input string) string {
	if isAllASCII(input) {
		// Fast path: ASCII lowering is byte-wise and cannot change length.
		b := []byte(input)
		for i, c := range b {
			if c >= 'A' && c <= 'Z' {
				b[i] = c + ('a' - 'A')
			}
		}
		return string(b)
	}
	runes := []rune(input)
	return string(FoldRunes(runes))
}

// lowerInputDeadlineCheckInterval bounds the bytes processed between stop
// checks in LowerInputBounded (review round-3 P1-3): folding a multi-megabyte
// field must obey the same global budget as the AC byte scan.
const lowerInputDeadlineCheckInterval = 4096

// LowerInputBounded is LowerInput with a periodic cancellation check. It is
// byte-for-byte identical to LowerInput on completion (byte-wise ASCII fold,
// rune-wise unicode.ToLower for non-ASCII), so folded-leaf presence facts stay
// sound. If stop returns true, folding aborts and completed=false is returned;
// the caller MUST discard the result (an unfinished lowering cannot prove any
// literal absent). stop may be nil for the unconditional path.
//
// Round-4 P1-1: the previous implementation copied the whole input with
// []byte(input) and pre-allocated make([]rune, 0, len(input)) BEFORE its first
// deadline check, so a huge field paid an unbounded copy/allocation even when
// the budget had already expired. This version streams directly from the
// input string into a small incrementally-grown byte buffer. The first stop
// check happens after at most lowerInputDeadlineCheckInterval bytes, and an
// aborted fold has allocated only about one chunk regardless of field size.
func LowerInputBounded(input string, stop func() bool) (string, bool) {
	if stop == nil {
		return LowerInput(input), true
	}
	out := make([]byte, 0, lowerInputDeadlineCheckInterval)
	checked := 0
	for i := 0; i < len(input); {
		if checked >= lowerInputDeadlineCheckInterval {
			if stop() {
				return "", false
			}
			checked = 0
		}
		if c := input[i]; c < utf8.RuneSelf {
			// ASCII fold: one input byte -> one output byte, no length change.
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			out = append(out, c)
			i++
			checked++
			continue
		}
		// Non-ASCII: decode one rune, fold it, re-encode. unicode.ToLower
		// can change the UTF-8 length (Ⱥ 2->3 bytes, İ 2->1), so encode
		// into a fixed UTFMax buffer rather than assuming size is stable.
		r, size := utf8.DecodeRuneInString(input[i:])
		var enc [utf8.UTFMax]byte
		n := utf8.EncodeRune(enc[:], unicode.ToLower(r))
		out = append(out, enc[:n]...)
		i += size
		checked += size
	}
	return string(out), true
}

func isAllASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// And / Or build interior nodes; nil children are dropped.
func And(kids ...*BoolExpr) *BoolExpr { return combine(OpAnd, kids) }
func Or(kids ...*BoolExpr) *BoolExpr  { return combine(OpOr, kids) }

func combine(op BoolOp, kids []*BoolExpr) *BoolExpr {
	out := kids[:0:0]
	for _, k := range kids {
		if k != nil {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return True()
	}
	if len(out) == 1 {
		return out[0]
	}
	return &BoolExpr{Op: op, Kids: out}
}

// Simplify applies the TRUE-algebra rewrite rules:
//
//	OR(..., TRUE, ...)  -> TRUE          (regex cannot be excluded by literals)
//	AND(..., TRUE, ...) -> AND(remaining) (TRUE branch adds nothing)
//	n-ary with 1 kid    -> that kid
//	empty AND/OR        -> TRUE
//
// It also merges identical literal leaves. Simplify never turns a satisfied
// constraint into an unsatisfied one, preserving the implication contract.
func Simplify(e *BoolExpr) *BoolExpr {
	if e == nil {
		return True()
	}
	switch e.Op {
	case OpTrue, OpLiteral:
		return e
	case OpAnd, OpOr:
		kids := make([]*BoolExpr, 0, len(e.Kids))
		for _, k := range e.Kids {
			s := Simplify(k)
			if s.Op == OpTrue {
				if e.Op == OpOr {
					return True()
				}
				continue // AND: TRUE kid drops out
			}
			if s.Op == e.Op {
				// flatten nested same-op nodes
				kids = append(kids, s.Kids...)
			} else {
				kids = append(kids, s)
			}
		}
		if len(kids) == 0 {
			return True()
		}
		if e.Op == OpAnd {
			// dedupe identical literals; the folded flag is part of the
			// structured identity (review P0-2)
			seen := map[literalKey]bool{}
			uniq := kids[:0]
			for _, k := range kids {
				key := keyOfExpr(k)
				if k.Op == OpLiteral && seen[key] {
					continue
				}
				if k.Op == OpLiteral {
					seen[key] = true
				}
				uniq = append(uniq, k)
			}
			kids = uniq
		}
		if len(kids) == 1 {
			return kids[0]
		}
		return &BoolExpr{Op: e.Op, Kids: kids}
	default:
		return e
	}
}

// CountNodes returns the node count of the (already simplified) expression.
func CountNodes(e *BoolExpr) int {
	if e == nil {
		return 1
	}
	n := 1
	for _, k := range e.Kids {
		n += CountNodes(k)
	}
	return n
}

// Depth returns the maximum nesting depth.
func Depth(e *BoolExpr) int {
	if e == nil || len(e.Kids) == 0 {
		return 1
	}
	d := 0
	for _, k := range e.Kids {
		if kd := Depth(k); kd > d {
			d = kd
		}
	}
	return d + 1
}

// Evaluate checks the necessary condition against an input. The result is
// only meaningful as a "may skip the regex" signal when it returns false.
//
// UTF-8 gate: literal leaves are matched as byte substrings. The regexp2
// engine matches runes, and invalid UTF-8 bytes decode to U+FFFD, so on
// invalid-UTF-8 input a byte-substring test is NOT sound (e.g. input
// string([]byte{0xff}) decodes to U+FFFD and can match a \uFFFD literal while
// the EF BF BD byte sequence is absent). Therefore any literal evaluation on
// invalid-UTF-8 input returns TRUE (cannot prove absence). This is the
// runtime-admission contract encoded at evaluation level; the phase-2 AC
// scanner must apply the same gate before scanning.
func Evaluate(e *BoolExpr, input string) bool {
	if e == nil {
		return true
	}
	switch e.Op {
	case OpTrue:
		return true
	case OpLiteral:
		if !utf8.ValidString(input) {
			return true
		}
		if e.Folded {
			return strings.Contains(LowerInput(input), string(e.Lit))
		}
		return strings.Contains(input, string(e.Lit))
	case OpAnd:
		for _, k := range e.Kids {
			if !Evaluate(k, input) {
				return false
			}
		}
		return true
	case OpOr:
		for _, k := range e.Kids {
			if Evaluate(k, input) {
				return true
			}
		}
		return false
	default:
		// Unknown operator: fail open (never exclude).
		return true
	}
}

// Leaf is one literal constraint leaf with its scan mode.
type Leaf struct {
	Text   string // pattern text; for Folded leaves already lowered
	Folded bool   // evaluate against rune-wise lowered input
}

// literalKey is the structured identity of a literal leaf. The Folded flag
// is part of the identity; identity is NEVER derived by string concatenation
// (a raw literal could itself contain any prefix or separator byte, so
// prefix-encoded keys can collide across case modes — review P0-2).
type literalKey struct {
	Text   string
	Folded bool
}

func keyOfLeaf(l Leaf) literalKey { return literalKey{Text: l.Text, Folded: l.Folded} }

func keyOfExpr(e *BoolExpr) literalKey {
	return literalKey{Text: string(e.Lit), Folded: e.Folded}
}

// Leaves collects the literal leaves of the expression (deduplicated).
func Leaves(e *BoolExpr) []Leaf {
	seen := map[literalKey]bool{}
	var out []Leaf
	var walk func(*BoolExpr)
	walk = func(x *BoolExpr) {
		if x == nil {
			return
		}
		switch x.Op {
		case OpLiteral:
			key := keyOfExpr(x)
			if !seen[key] {
				seen[key] = true
				out = append(out, Leaf{Text: string(x.Lit), Folded: x.Folded})
			}
		case OpAnd, OpOr:
			for _, k := range x.Kids {
				walk(k)
			}
		}
	}
	walk(e)
	return out
}

// Literals collects the leaf texts (deduplicated), for reporting.
func Literals(e *BoolExpr) []string {
	leaves := Leaves(e)
	out := make([]string, 0, len(leaves))
	for _, l := range leaves {
		out = append(out, l.Text)
	}
	return out
}
