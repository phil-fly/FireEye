package fireeye

import (
	"time"
	"unicode/utf8"

	"github.com/phil-fly/FireEye/acextract"
)

// prefilter.go implements the phase-2 lossless Aho-Corasick regex prefilter.
//
// Safety contract (inherited from the phase-1 proof, acextract):
//
//	Match(regex, input) == true  =>  the regex's literal condition holds
//
// The AC automaton only ever produces presence facts for literal leaves; a
// regexNode is skipped ONLY when its condition evaluates false on those
// facts, which the phase-1 static proof plus the differential suite
// (167k+ random / 3.6k+ real-corpus checks, 0 counterexamples) establish as
// sound. Everything not provable takes the original regex path:
//
//   - unextractable regex (fallback)          -> always execute
//   - literal leaf dropped from the index      -> treated as PRESENT
//     (too long, over budget, ...) — AND drops it, OR turns TRUE
//   - invalid-UTF-8 input                      -> no AC scan, execute all
//   - AC build failure                         -> fieldNode prefilter off
//
// State semantics (task 4.5): an AC-miss is equivalent to the original regex
// returning (false, nil). The matcher code keeps its original branches, so
// groupProgress (seen/required/guaranteed/failed/counted) updates are
// byte-identical to a real non-match.
//
// Snapshot semantics (task 4.8): the AC index is built inside
// buildRuleTree before the engineState snapshot is published, is never
// mutated afterwards, and every request reads one snapshot (stateSnapshot).
// There is no separate publication step to get wrong.

const (
	// prefilterMinPatternLen keeps 1-byte patterns (e.g. "/") out of the
	// automaton: their leaf is treated as always-present instead.
	prefilterMinPatternLen = 2
	// prefilterMaxPatternLen bounds single-pattern cost; longer literals
	// still work via the always-present fallback.
	prefilterMaxPatternLen = 64
	// prefilterMaxPatterns caps automaton size per fieldNode; leaves added
	// after the cap are treated as always-present.
	prefilterMaxPatterns = 4096
)

// preCond is the compiled necessary-condition tree over leaf indices.
// A cond with op=OpTrue always passes (regex must execute).
type preCond struct {
	op   acextract.BoolOp
	leaf int32 // OpLiteral only: index into fieldScan.present
	kids []preCond
}

func condTrue() preCond { return preCond{op: acextract.OpTrue, leaf: -1} }

// compilePreCond lowers an AST to leaf IDs under the "unindexed literal is
// TRUE" rule: AND drops unusable leaves, OR with any unusable/TRUE branch
// becomes TRUE (blocker item 3). This mirrors acextract.Simplify exactly.
func compilePreCond(e *acextract.BoolExpr, leafID map[literalKey]int32) preCond {
	if e == nil {
		return condTrue()
	}
	switch e.Op {
	case acextract.OpTrue:
		return condTrue()
	case acextract.OpLiteral:
		key := leafKey(e)
		if id, ok := leafID[key]; ok {
			return preCond{op: acextract.OpLiteral, leaf: id}
		}
		// unindexed leaf: present-by-default
		return condTrue()
	case acextract.OpAnd:
		kids := make([]preCond, 0, len(e.Kids))
		for _, k := range e.Kids {
			c := compilePreCond(k, leafID)
			if c.op == acextract.OpTrue {
				continue
			}
			if c.op == acextract.OpAnd {
				kids = append(kids, c.kids...)
			} else {
				kids = append(kids, c)
			}
		}
		if len(kids) == 0 {
			return condTrue()
		}
		if len(kids) == 1 {
			return kids[0]
		}
		return preCond{op: acextract.OpAnd, leaf: -1, kids: kids}
	case acextract.OpOr:
		kids := make([]preCond, 0, len(e.Kids))
		for _, k := range e.Kids {
			c := compilePreCond(k, leafID)
			if c.op == acextract.OpTrue {
				// this branch cannot be excluded by literals
				return condTrue()
			}
			if c.op == acextract.OpOr {
				kids = append(kids, c.kids...)
			} else {
				kids = append(kids, c)
			}
		}
		if len(kids) == 0 {
			return condTrue()
		}
		if len(kids) == 1 {
			return kids[0]
		}
		return preCond{op: acextract.OpOr, leaf: -1, kids: kids}
	default:
		return condTrue()
	}
}

// literalKey is the structured identity of an indexed leaf (review P0-2):
// identity must never be built by string concatenation, because a raw
// pattern literal can itself contain the prefix or separator bytes and
// collide with a folded key of another rule.
type literalKey struct {
	Text   string
	Folded bool
}

func leafKey(e *acextract.BoolExpr) literalKey {
	return literalKey{Text: string(e.Lit), Folded: e.Folded}
}

// evalPreCond evaluates a compiled condition against per-request presence
// facts. FALSE is the only exclusion signal.
func evalPreCond(c *preCond, present []bool) bool {
	switch c.op {
	case acextract.OpTrue:
		return true
	case acextract.OpLiteral:
		return present[c.leaf]
	case acextract.OpAnd:
		for i := range c.kids {
			if !evalPreCond(&c.kids[i], present) {
				return false
			}
		}
		return true
	case acextract.OpOr:
		for i := range c.kids {
			if evalPreCond(&c.kids[i], present) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// acAutomaton is a byte-level Aho-Corasick automaton over the indexed
// patterns. Patterns are deduplicated by content at build time.
type acAutomaton struct {
	trans  []map[byte]int32
	fail   []int32
	out    [][]int32 // pattern IDs per state
	minLen int
}

func newACA(patterns [][]byte) *acAutomaton {
	a := &acAutomaton{
		trans:  []map[byte]int32{{}},
		fail:   []int32{0},
		out:    [][]int32{nil},
		minLen: int(^uint(0) >> 1), // MaxInt
	}
	seen := make(map[string]bool, len(patterns))
	for _, p := range patterns {
		if len(p) == 0 || seen[string(p)] {
			continue
		}
		seen[string(p)] = true
		if len(p) < a.minLen {
			a.minLen = len(p)
		}
		cur := int32(0)
		for _, b := range p {
			next, ok := a.trans[cur][b]
			if !ok {
				next = int32(len(a.trans))
				a.trans = append(a.trans, map[byte]int32{})
				a.fail = append(a.fail, 0)
				a.out = append(a.out, nil)
				a.trans[cur][b] = next
			}
			cur = next
		}
		a.out[cur] = append(a.out[cur], int32(len(seen))-1) // patternID by insertion order
	}
	if a.minLen == int(^uint(0)>>1) {
		a.minLen = 0
	}
	// BFS failure links; merge output chaining happens during scan by
	// walking the fail chain.
	queue := make([]int32, 0, len(a.trans))
	for _, s := range a.trans[0] {
		a.fail[s] = 0
		queue = append(queue, s)
	}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for b, next := range a.trans[cur] {
			f := a.fail[cur]
			for {
				if nf, ok := a.trans[f][byte(b)]; ok {
					a.fail[next] = nf
					break
				}
				if f == 0 {
					a.fail[next] = 0
					break
				}
				f = a.fail[f]
			}
			queue = append(queue, next)
		}
	}
	return a
}

// acScanDeadlineCheckInterval bounds how many input bytes the automaton may
// consume between deadline checks (review round-2 P1-4): a multi-megabyte
// field with a large automaton cannot pin the scan past the global budget
// by more than one such chunk of processing.
const acScanDeadlineCheckInterval = 4096

// scan feeds data through the automaton. onPattern is invoked for every
// (position, pattern) hit — the raw output count. It must not allocate.
// stop (may be nil) is consulted every acScanDeadlineCheckInterval bytes;
// when it returns true the scan aborts immediately and returns
// completed=false. An aborted scan's partial output MUST be discarded by
// the caller: absence facts derived from a partial pass are unsound and
// must never participate in exclusion decisions.
//
// Round-4 P1-1: data is a string read byte-by-byte by index; the automaton
// never copies it to []byte. The previous []byte(fieldValue)/[]byte(lowered)
// conversions at the call sites duplicated the entire field BEFORE the first
// deadline check, so cancellation could not bound that memory work.
func (a *acAutomaton) scan(data string, onPattern func(patternID int32), stop func() bool) (int64, bool) {
	var outputs int64
	cur := int32(0)
	for i := 0; i < len(data); i++ {
		if stop != nil && i%acScanDeadlineCheckInterval == 0 && stop() {
			return outputs, false
		}
		b := data[i]
		for {
			next, ok := a.trans[cur][b]
			if ok {
				cur = next
				break
			}
			if cur == 0 {
				break
			}
			cur = a.fail[cur]
		}
		for s := cur; s != 0; s = a.fail[s] {
			if pats := a.out[s]; len(pats) > 0 {
				for _, id := range pats {
					onPattern(id)
					outputs++
				}
			}
		}
	}
	return outputs, true
}

// fieldPrefilter is the per-fieldNode AC index. Built inside buildRuleTree,
// immutable once the engineState snapshot is published.
type fieldPrefilter struct {
	sensitive     *acAutomaton // patterns tested against the raw value bytes
	folded        *acAutomaton // patterns tested against rune-wise lowered bytes
	sensPatLeaves [][]int32    // patternID -> leaf IDs
	foldPatLeaves [][]int32
	leafCount     int
	conds         []*preCond // per fieldNode.regexRules index; nil = always execute
}

// buildFieldPrefilter extracts literal conditions for every regex rule of
// the fieldNode and compiles the AC index. Failure of any part degrades
// conservatively: regexes whose extraction falls back keep conds[i]=nil
// (always execute); a broken automaton disables the whole fieldNode.
func buildFieldPrefilter(rules []*regexNode, extractCache map[string]acextract.Result) *fieldPrefilter {
	if len(rules) == 0 {
		return nil
	}
	fp := &fieldPrefilter{
		leafCount: 0,
	}
	leafID := make(map[literalKey]int32)
	var sensPatterns [][]byte
	var foldPatterns [][]byte
	condCount := 0

	for _, rule := range rules {
		if rule.pattern == "" {
			fp.conds = append(fp.conds, nil)
			continue
		}
		res, cached := extractCache[rule.pattern]
		if !cached {
			res = acextract.Extract(rule.pattern)
			extractCache[rule.pattern] = res
		}
		if res.Fallback != acextract.FallbackNone || res.AST == nil {
			fp.conds = append(fp.conds, nil)
			continue
		}
		// index leaves
		for _, leaf := range res.Leaves {
			key := literalKey{Text: leaf.Text, Folded: leaf.Folded}
			if _, exists := leafID[key]; exists {
				continue
			}
			if len(leafID) >= prefilterMaxPatterns {
				break // remaining leaves stay unindexed (TRUE)
			}
			pat := []byte(leaf.Text)
			if len(pat) < prefilterMinPatternLen || len(pat) > prefilterMaxPatternLen {
				continue // leaf stays unindexed (TRUE), not an error
			}
			id := int32(fp.leafCount)
			fp.leafCount++
			leafID[key] = id
			if leaf.Folded {
				foldPatterns = append(foldPatterns, pat)
				fp.foldPatLeaves = append(fp.foldPatLeaves, []int32{id})
			} else {
				sensPatterns = append(sensPatterns, pat)
				fp.sensPatLeaves = append(fp.sensPatLeaves, []int32{id})
			}
		}
		cond := compilePreCond(res.AST, leafID)
		if cond.op == acextract.OpTrue {
			fp.conds = append(fp.conds, nil) // no constraint: always execute
		} else {
			c := cond
			fp.conds = append(fp.conds, &c)
			condCount++
		}
	}
	if condCount == 0 {
		return nil // nothing to prefilter on this fieldNode
	}
	if fp.leafCount == 0 {
		return nil // no usable patterns (all too short/long)
	}
	if len(sensPatterns) > 0 {
		fp.sensitive = newACA(sensPatterns)
	}
	if len(foldPatterns) > 0 {
		fp.folded = newACA(foldPatterns)
	}
	if fp.sensitive == nil && fp.folded == nil {
		return nil // AC build failure: fieldNode falls back to full execution
	}
	return fp
}

// validUTF8Bounded is utf8.ValidString with a periodic cancellation check
// (review round-3 P1-3). A 64MB field must not force a full linear validation
// after the budget has expired. Returns (valid, completed): completed=false
// means stop fired and the validation result is UNKNOWN — the caller must
// discard the scan and flag the run incomplete. stop may be nil.
func validUTF8Bounded(s string, stop func() bool) (bool, bool) {
	if stop == nil {
		return utf8.ValidString(s), true
	}
	checked := 0
	for i := 0; i < len(s); {
		if checked >= acScanDeadlineCheckInterval {
			if stop() {
				return false, false
			}
			checked = 0
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return false, true // genuinely invalid, validation completed
		}
		i += size
		checked += size
	}
	return true, true
}

// fieldScan holds the per-request presence facts for one (fieldNode,
// fieldValue) pair. It is request-local state and never shared.
type fieldScan struct {
	present []bool
}

// scanFieldPrefilter runs the AC automata over one field value and records
// literal presence facts. Metrics: ACOutputCount counts raw automaton
// output events; UniqueLiteralHitCount counts leaf-presence bits newly set.
// The scan never allocates per output event (facts go straight into the
// present bitmap). It returns nil when AC must be skipped entirely
// (invalid UTF-8 input) or when a scan was aborted past the budget
// deadline — in the aborted case the partial facts are discarded (they
// cannot prove absence) and the run is flagged incomplete; every regex of
// the field then takes the original path (which the budget skips).
func (tm *Engine) scanFieldPrefilter(fp *fieldPrefilter, fieldValue string, ex *matchExecution) *fieldScan {
	if fp == nil || !tm.prefilterOn.Load() {
		return nil
	}
	// One stop closure governs ALL preprocessing stages (review round-3
	// P1-3): UTF-8 validation, rune-wise lowering and the AC byte scans.
	// Previously only the automaton polled the deadline, so a huge field
	// paid for a full linear validation + a full allocation before the
	// first deadline check.
	var stop func() bool
	if ex != nil && ex.budgeted {
		stop = func() bool { return ex.exhausted() }
	}

	// Admission rule: byte-level facts are unsound on invalid UTF-8
	// (regexp2 decodes invalid bytes to U+FFFD). The validation itself is
	// now interruptible. An aborted validation means validity is UNKNOWN:
	// discard, flag incomplete, fall back to the original path.
	valid, validCompleted := validUTF8Bounded(fieldValue, stop)
	if !validCompleted {
		ex.markIncomplete()
		return nil
	}
	if !valid {
		return nil
	}
	if ex.exhausted() {
		// The deadline may have expired during validation itself.
		ex.markIncomplete()
		return nil
	}

	present := make([]bool, fp.leafCount)
	uniqueHits := int64(0)
	mark := func(leaves []int32) {
		for _, l := range leaves {
			if !present[l] {
				present[l] = true
				uniqueHits++
			}
		}
	}
	aborted := false
	// Per-automaton length gates (review P0-1): the sensitive automaton
	// scans the raw bytes, the folded automaton scans the lowered bytes —
	// and unicode.ToLower does NOT preserve UTF-8 byte length (e.g.
	// U+023A LATIN CAPITAL LETTER A WITH STROKE → U+2C65 grows 2→3 bytes;
	// U+0130 → 'i' shrinks 2→1). Gating both on the raw length could skip a
	// folded scan whose lowered input is long enough to contain the pattern
	// and wrongly prove absence. Each gate uses the length of the data that
	// automaton actually scans. A gate that skips is still sound: the
	// pattern cannot be a substring of shorter data.
	if fp.sensitive != nil && len(fieldValue) >= fp.sensitive.minLen {
		scanStart := time.Now()
		outputs, completed := fp.sensitive.scan(fieldValue, func(id int32) {
			mark(fp.sensPatLeaves[id])
		}, stop)
		tm.pfMetrics.acScanNanos.Add(int64(time.Since(scanStart)))
		tm.pfMetrics.acOutputCount.Add(outputs)
		if !completed {
			aborted = true
		}
	}
	if !aborted && fp.folded != nil {
		// Round-3 P1-3: lowering is interruptible and byte-for-byte equals
		// LowerInput on completion. An aborted lowering discards the whole
		// scan (its result cannot prove any literal absent).
		lowered, foldCompleted := acextract.LowerInputBounded(fieldValue, stop)
		if !foldCompleted {
			aborted = true
		} else if len(lowered) >= fp.folded.minLen {
			scanStart := time.Now()
			outputs, completed := fp.folded.scan(lowered, func(id int32) {
				mark(fp.foldPatLeaves[id])
			}, stop)
			tm.pfMetrics.acScanNanos.Add(int64(time.Since(scanStart)))
			tm.pfMetrics.acOutputCount.Add(outputs)
			if !completed {
				aborted = true
			}
		}
	}
	if aborted {
		// Interrupted-scan safety fallback (review round-2 P1-4): the
		// present bitmap is incomplete and must NOT be used to prove any
		// literal absent. Discard it, flag the run incomplete, and return
		// nil so every remaining regex takes the original path (where the
		// budget skips it).
		ex.markIncomplete()
		return nil
	}
	tm.pfMetrics.uniqueLiteralHitCount.Add(uniqueHits)
	return &fieldScan{present: present}
}

// matchRegexPrefiltered is the single decision point used by both
// evaluatePendingRegex and collectDirectCandidates. An AC exclusion returns
// (false, nil) — byte-identical to the original regex not matching — so all
// downstream state transitions are the original ones.
//
// Metric scopes (review round-2 P2-1): every call counts as one
// OriginalRegexEligibleCount — the original path would have executed this
// regex regardless of prefilterability. Only calls with a usable compiled
// condition count as PrefilterableRegexCount (TotalRegexChecks). Hence:
//
//	R_full    = ACExcludedCount / OriginalRegexEligibleCount   (full reduction rate)
//	C_coverage = TotalRegexChecks / OriginalRegexEligibleCount (prefilter coverage)
//	R_partial = ACExcludedCount / TotalRegexChecks             (reduction among prefilterable)
func (tm *Engine) matchRegexPrefiltered(fp *fieldPrefilter, condIdx int, scan *fieldScan, node *regexNode, fieldValue string, ex *matchExecution) (bool, error) {
	tm.pfMetrics.originalRegexEligibleCount.Add(1)
	if fp != nil && scan != nil && condIdx >= 0 && condIdx < len(fp.conds) {
		cond := fp.conds[condIdx]
		if cond != nil {
			tm.pfMetrics.totalRegexChecks.Add(1)
			if !evalPreCond(cond, scan.present) {
				tm.pfMetrics.acExcludedCount.Add(1)
				// AC exclusion is a lossless true negative, not a budget
				// skip: it does not flag the execution incomplete.
				return false, nil
			}
			tm.pfMetrics.uniqueCandidateCount.Add(1)
		}
	}
	return tm.matchRegexBudgeted(ex, node.regex, fieldValue)
}
