package regexsyntax

// This file is FireEye acextract analysis tooling, NOT part of the vendored
// upstream regexp2 syntax package. It exposes read-only accessors over the
// otherwise unexported parse tree so the literal extractor can walk the AST
// without modifying any vendored file.

// RegexNode is an alias exposing the vendored node type to analysis tooling.
type RegexNode = regexNode

// NodeKind aliases the vendored node type constants for extractor dispatch.
type NodeKind = nodeType

const (
	KOnerep          = ntOnerep
	KNotonerep       = ntNotonerep
	KSetrep          = ntSetrep
	KOneloop         = ntOneloop
	KNotoneloop      = ntNotoneloop
	KSetloop         = ntSetloop
	KOnelazy         = ntOnelazy
	KNotonelazy      = ntNotonelazy
	KSetlazy         = ntSetlazy
	KOne             = ntOne
	KNotone          = ntNotone
	KSet             = ntSet
	KMulti           = ntMulti
	KRef             = ntRef
	KBol             = ntBol
	KEol             = ntEol
	KBoundary        = ntBoundary
	KNonboundary     = ntNonboundary
	KBeginning       = ntBeginning
	KStart           = ntStart
	KEndZ            = ntEndZ
	KEnd             = ntEnd
	KNothing         = ntNothing
	KEmpty           = ntEmpty
	KAlternate       = ntAlternate
	KConcatenate     = ntConcatenate
	KLoop            = ntLoop
	KLazyloop        = ntLazyloop
	KCapture         = ntCapture
	KGroup           = ntGroup
	KRequire         = ntRequire
	KPrevent         = ntPrevent
	KGreedy          = ntGreedy
	KTestref         = ntTestref
	KTestgroup       = ntTestgroup
	KECMABoundary    = ntECMABoundary
	KNonECMABoundary = ntNonECMABoundary
)

// Root returns the parse tree root node.
func (t *RegexTree) Root() *RegexNode { return t.root }

// TreeOptions returns the RegexOptions the tree was parsed with.
func (t *RegexTree) TreeOptions() RegexOptions { return t.options }

// Kind returns the node type as an int32 (see vendored tree.go constants).
func (n *regexNode) Kind() int32 { return int32(n.t) }

// Children returns the node's children.
func (n *regexNode) Children() []*regexNode { return n.children }

// Str returns the node's literal rune sequence as a string (ntMulti).
func (n *regexNode) Str() string { return string(n.str) }

// Rune returns the node's single char (ntOne and friends).
func (n *regexNode) Rune() rune { return n.ch }

// Min returns the node's minimum repeat count (rep/loop nodes).
func (n *regexNode) Min() int { return n.m }

// Max returns the node's maximum repeat count (rep/loop nodes).
func (n *regexNode) Max() int { return n.n }

// NodeOptions returns the RegexOptions in effect for this node (inline flags).
func (n *regexNode) NodeOptions() RegexOptions { return n.options }

// FiniteChars returns the enumerated characters of a set node when the set is
// a plain finite list of single characters: no ranges spanning >1 rune, no
// Unicode categories, no subtraction, no negation, not "any". It returns nil
// when any of these conditions fails — the caller must then treat the set as
// unextractable (a class match proves no specific literal).
func (n *regexNode) FiniteChars() []rune {
	if n.set == nil || n.set.negate || n.set.anything || n.set.sub != nil || len(n.set.categories) != 0 {
		return nil
	}
	var out []rune
	for _, r := range n.set.ranges {
		if r.first > r.last || r.last-r.first > 0 {
			return nil // a real range: not an enumeration
		}
		out = append(out, r.first)
	}
	return out
}
