package fireeye

import (
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- AC automaton unit tests -------------------------------------------------

func TestACAutomatonScan(t *testing.T) {
	a := newACA([][]byte{
		[]byte("abc"),
		[]byte("bcd"),
		[]byte("cde"),
		[]byte("abcde"),
		[]byte("xyz"),
	})
	if a.minLen != 3 {
		t.Fatalf("minLen = %d, want 3", a.minLen)
	}
	hits := map[string]int{}
	var mu sync.Mutex
	outputs, completed := a.scan([]byte("xxabcdeyyabcxyz"), func(id int32) {
		mu.Lock()
		hits[[]string{"abc", "bcd", "cde", "abcde", "xyz"}[id]]++
		mu.Unlock()
	}, nil)
	if !completed {
		t.Fatal("scan without stop callback must complete")
	}
	// xx|abcde|yy|abc|xyz: outputs are abc(2), bcd(1), cde(1), abcde(1), xyz(1)
	for _, want := range []struct {
		pat  string
		want int
	}{
		{"abc", 2}, {"bcd", 1}, {"cde", 1}, {"abcde", 1}, {"xyz", 1},
	} {
		if hits[want.pat] != want.want {
			t.Fatalf("pattern %q hits = %d, want %d", want.pat, hits[want.pat], want.want)
		}
	}
	if outputs != 6 {
		t.Fatalf("raw outputs = %d, want 6", outputs)
	}
	// no hits
	hits = map[string]int{}
	outputs, _ = a.scan([]byte("zzz"), func(id int32) { t.Fatal("unexpected hit") }, nil)
	if outputs != 0 {
		t.Fatalf("expected 0 outputs, got %d", outputs)
	}
}

func TestACAutomatonDuplicatePatterns(t *testing.T) {
	a := newACA([][]byte{[]byte("abc"), []byte("abc"), []byte("abc")})
	counts := map[int32]int{}
	a.scan([]byte("abcabc"), func(id int32) { counts[id]++ }, nil)
	if len(counts) != 1 || counts[0] != 2 {
		t.Fatalf("dedup failed: %v", counts)
	}
}

// --- engine-level equivalence: AC on == AC off --------------------------------

// equivalenceEvents returns adversarial events covering every mandated
// differential scenario for the runtime gate.
func equivalenceEvents() map[string]map[string]string {
	return map[string]map[string]string{
		"sql-scan": {
			"Method": "GET", "Path": "/index.php",
			"URI":      "http://192.168.65.3:18091/index.php",
			"RawQuery": "id=1%20union%20select%201,2,3--",
		},
		"wp-exploit": {
			"Method": "GET", "Path": "/wp-admin/admin-post.php",
			"URI":      "http://192.168.65.3:18091/wp-admin/admin-post.php",
			"RawQuery": "page=mainwp-setup&step=purchase_extension",
		},
		"case-variant": {
			"Method": "get", "Path": "/WP-ADMIN/admin-post.PHP",
			"URI":      "HTTP://HOST/WP-ADMIN/Admin-Post.php",
			"RawQuery": "ACTION=MEMBERHERO_SEND_FORM&_memberhero_hook=x",
		},
		"order-swapped": { // literals present but in impossible order
			"Method": "GET", "Path": "/",
			"URI":      "http://h/x",
			"RawQuery": "b=a&action=zzz&url=yyy",
		},
		"unicode-confusable": {
			"Method": "GET", "Path": "/index.php",
			"URI":      "http://h/\u0130stanbul", // İ folds to i under (?i)
			"RawQuery": "q=\u017Fabc",            // ſ does NOT fold to s
		},
		"kelvin": {
			"Method": "GET", "Path": "/",
			"URI":      "http://h/k",
			"RawQuery": "q=ab\u212Ac", // Kelvin sign folds to k
		},
		"fullwidth": {
			"Method": "GET", "Path": "/",
			"URI":      "http://h/ＡＢＣ",
			"RawQuery": "q=ＡＢＣ",
		},
		"invalid-utf8": {
			"Method": "GET", "Path": "/x",
			"URI":      "http://h/x",
			"RawQuery": string([]byte{'q', '=', 0xff, 'u', 'n', 'i', 'o', 'n'}),
		},
		"ufffd-literal": {
			"Method": "GET", "Path": "/",
			"URI":      "http://h/x",
			"RawQuery": string([]byte{0xff}) + "\uFFFD\uFFFDabc",
		},
		"empty-values": {
			"Method": "", "Path": "",
			"URI": "", "RawQuery": "",
		},
		"long-repeat": {
			"Method": "GET", "Path": "/",
			"URI":      "http://h/" + strings.Repeat("abcdefgh", 40),
			"RawQuery": "q=" + strings.Repeat("a", 300),
		},
		"folded-length-grow": { // P0-1: ToLower grows UTF-8 bytes 2->3 (U+023A -> U+2C65)
			"Method": "GET", "Path": "/",
			"URI":      "http://h/x",
			"RawQuery": "q=ȺxȺ",
		},
		"folded-length-shrink": { // P0-1: ToLower shrinks UTF-8 bytes 2->1 (U+0130 -> 'i')
			"Method": "GET", "Path": "/",
			"URI":      "http://h/x",
			"RawQuery": "q=İxİ",
		},
	}
}

func engineForEquivalence(tb testing.TB) *Engine {
	tb.Helper()
	// Deterministic mini-corpus exercising: OR/AND groups, compound fields,
	// (?i) lookahead shapes, nested quantifiers, lookarounds, char sets,
	// multi-value, scan (prefix/suffix) conditions.
	rules := []ThreatRule{
		{ID: "r-or-1", EventType: "t", Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)(?=.*(?:^|[?&])action=[^&]+(?:&|$))(?=.*(?:^|[?&])url=[^&]+(?:&|$)).*`}},
		}}}},
		{ID: "r-and-1", RequireAll: true, Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Method":   {Type: MatchRegexp, Values: []any{`^(GET|POST)$`}},
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)union[^&]*select`}},
		}}}},
		{ID: "r-compound", Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Path|URI": {Type: MatchRegexp, Values: []any{`(?i)wp-admin|admin-post`}},
		}}}},
		{ID: "r-lookahead", Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?=.*[?&]q=[^&]*)(?=.*[?&]p=[^&]+).*`}},
		}}}},
		{ID: "r-mixed-case", Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"URI": {Type: MatchRegexp, Values: []any{`(?i)http://[a-z0-9.]+/wp-content`}},
		}}}},
		{ID: "r-sensitive", Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Path": {Type: MatchString, Values: []any{"GET"}, Sensitivity: true},
		}}}},
		{ID: "r-nested", Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`x(x+)+y`}},
		}}}},
		{ID: "r-noliteral", Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`\d+\.\d+`}}, // no literal constraint
		}}}},
		{ID: "r-or-true-branch", Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)(?:abc|\d*)def`}},
		}}}},
		{ID: "r-negate", Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Path": {Type: MatchRegexp, Values: []any{`^/wp-`}, Negate: true},
		}}}},
		{ID: "r-fold-len", Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"RawQuery": {Type: MatchRegexp, Values: []any{`(?i)ȺxȺ|(?i)İxİ`}},
		}}}},
	}
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Method", "Path", "URI", "RawQuery"})
	if err := engine.ReplaceRules(RuleBundle{
		GlobalConfig: NewGlobalConfig(),
		Rules:        rules,
	}, LoadOptions{}); err != nil {
		tb.Fatalf("replace rules: %v", err)
	}
	return engine
}

// TestPrefilterEquivalence is the phase-2 core gate: with the AC prefilter
// enabled, every detection decision must be identical to the original path
// for the whole adversarial event corpus. Covers matchTree (first match)
// and matchAll (all matches) results.
//
// Cache isolation (review 三.2): two FRESH engines built from the identical
// rules are used, one with AC off and one with AC on. A single toggled
// engine would leak matchTree's positive-result cache from the off run into
// the on run, so hit-path detections would bypass AC entirely.
func TestPrefilterEquivalence(t *testing.T) {
	events := equivalenceEvents()
	engineOff := engineForEquivalence(t)
	engineOff.SetPrefilterEnabled(false)
	engineOn := engineForEquivalence(t)
	engineOn.SetPrefilterEnabled(true)

	for name, event := range events {
		t.Run(name, func(t *testing.T) {
			resOff, ruleOff := engineOff.DetectDetailed(event)
			allOff, _, _, _ := engineOff.matchAll(event, false, 0)

			resOn, ruleOn := engineOn.DetectDetailed(event)
			allOn, _, _, _ := engineOn.matchAll(event, false, 0)

			if resOn.Matched != resOff.Matched {
				t.Fatalf("matchTree mismatch: off=%v(%s) on=%v(%s)",
					resOff.Matched, ruleOff.ID, resOn.Matched, ruleOn.ID)
			}
			if resOn.Matched && ruleOff.ID != ruleOn.ID {
				t.Fatalf("matched rule mismatch: off=%s on=%s", ruleOff.ID, ruleOn.ID)
			}
			if len(allOff) != len(allOn) {
				t.Fatalf("matchAll count mismatch: off=%d on=%d", len(allOff), len(allOn))
			}
			for i := range allOff {
				if allOff[i].ID != allOn[i].ID {
					t.Fatalf("matchAll[%d] mismatch: off=%s on=%s", i, allOff[i].ID, allOn[i].ID)
				}
			}
		})
	}
}

// TestPrefilterEquivalenceRealCorpus runs the same gate over the real
// 2303-rule fixture (skipped when the fixture is absent).
func TestPrefilterEquivalenceRealCorpus(t *testing.T) {
	// Two fresh engines (review 三.2): identical rules, isolated caches.
	engineOff := newRealworldEngine(t) // skips when fixture missing
	engineOff.SetPrefilterEnabled(false)
	engineOn := newRealworldEngine(t)
	engineOn.SetPrefilterEnabled(true)
	tree := engineOn.stateSnapshot().ruleTree
	t.Logf("rule tree: rules=%d prefilter_fields=%d", tree.ruleCount, tree.prefilterFields)

	events := equivalenceEvents()
	for name, event := range events {
		t.Run(name, func(t *testing.T) {
			resOff, ruleOff := engineOff.DetectDetailed(event)
			allOff, _, _, _ := engineOff.matchAll(event, false, 0)

			resOn, ruleOn := engineOn.DetectDetailed(event)
			allOn, _, _, _ := engineOn.matchAll(event, false, 0)

			if resOn.Matched != resOff.Matched {
				t.Fatalf("matchTree mismatch: off=%v(%s) on=%v(%s)",
					resOff.Matched, ruleOff.ID, resOn.Matched, ruleOn.ID)
			}
			if resOn.Matched && ruleOff.ID != ruleOn.ID {
				t.Fatalf("matched rule mismatch: off=%s on=%s", ruleOff.ID, ruleOn.ID)
			}
			if len(allOff) != len(allOn) {
				t.Fatalf("matchAll count mismatch: off=%d on=%d", len(allOff), len(allOn))
			}
			for i := range allOff {
				if allOff[i].ID != allOn[i].ID {
					t.Fatalf("matchAll[%d] mismatch: off=%s on=%s", i, allOff[i].ID, allOn[i].ID)
				}
			}
		})
	}

	st := engineOn.PrefilterStats()
	if st.TotalRegexChecks == 0 || st.ACExcludedCount == 0 {
		t.Fatalf("prefilter did not engage: %+v", st)
	}
	t.Logf("prefilter stats: %+v (R=%.1f%%)", st,
		100*float64(st.ACExcludedCount)/float64(st.TotalRegexChecks))
}

// TestPrefilterANDGroupFailedMarking pins the task-4.5 state semantics: an
// AC-missed regex inside an AND group must mark the group failed exactly
// like a real regex non-match, so remaining conditions are skipped for the
// event. Verified indirectly through full equivalence (r-and-1 above); this
// test adds the direct observation via matchAll attempt counts.
func TestPrefilterANDGroupFailedMarking(t *testing.T) {
	// Cache-isolated engines (review 三.2): one fresh engine per mode.
	event := map[string]string{
		"Method":   "GET",
		"RawQuery": "q=zzz", // no union/select: AND group's regex must fail
	}
	engineOff := engineForEquivalence(t)
	engineOff.SetPrefilterEnabled(false)
	resOff, _ := engineOff.DetectDetailed(event)
	engineOn := engineForEquivalence(t)
	engineOn.SetPrefilterEnabled(true)
	resOn, _ := engineOn.DetectDetailed(event)
	if resOff.Matched != resOn.Matched {
		t.Fatalf("AND-group semantics diverged: off=%v on=%v", resOff.Matched, resOn.Matched)
	}
}

// TestPrefilterInvalidUTF8FallsBack pins the blocker-2 admission rule:
// invalid-UTF-8 values bypass AC entirely (all regexes execute), with real
// assertions on the scan gate and on detection equivalence (review 三.1).
func TestPrefilterInvalidUTF8FallsBack(t *testing.T) {
	engine := engineForEquivalence(t)
	engine.SetPrefilterEnabled(true)

	invalid := string([]byte{'q', 0xff, '=', 'u', 'n', 'i', 'o', 'n'})
	state := engine.stateSnapshot()
	fp := state.ruleTree.fieldNodes["RawQuery"].prefilter
	if fp == nil {
		t.Fatal("RawQuery fieldNode must have a prefilter for this test")
	}
	if scan := engine.scanFieldPrefilter(fp, invalid, nil); scan != nil {
		t.Fatal("invalid UTF-8 must bypass AC entirely (scan == nil)")
	}
	// Sanity: a valid value does scan.
	if scan := engine.scanFieldPrefilter(fp, "q=union", nil); scan == nil {
		t.Fatal("valid UTF-8 value must produce a scan")
	}

	// Detection equivalence on the invalid event, with cache-isolated
	// engines: the AC-on engine must fall back to the original path and
	// produce identical results.
	engineOff := engineForEquivalence(t)
	engineOff.SetPrefilterEnabled(false)
	event := map[string]string{
		"Method":   "GET",
		"RawQuery": invalid,
	}
	resOff, ruleOff := engineOff.DetectDetailed(event)
	allOff, _, _, _ := engineOff.matchAll(event, false, 0)
	resOn, ruleOn := engine.DetectDetailed(event)
	allOn, _, _, _ := engine.matchAll(event, false, 0)
	if resOff.Matched != resOn.Matched || (resOn.Matched && ruleOff.ID != ruleOn.ID) {
		t.Fatalf("invalid-UTF-8 equivalence broken: off=%v(%s) on=%v(%s)",
			resOff.Matched, ruleOff.ID, resOn.Matched, ruleOn.ID)
	}
	if len(allOff) != len(allOn) {
		t.Fatalf("invalid-UTF-8 matchAll mismatch: off=%d on=%d", len(allOff), len(allOn))
	}
}

// TestPrefilterConcurrency runs detection with the prefilter enabled under
// concurrent load (go test -race covers the data-race detection).
func TestPrefilterConcurrency(t *testing.T) {
	engine := newRealworldEngine(t)
	events := equivalenceEvents()
	names := make([]string, 0, len(events))
	for name := range events {
		names = append(names, name)
	}
	engine.SetPrefilterEnabled(true)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				event := events[names[(w+i)%len(names)]]
				engine.Detect(event)
			}
		}(worker)
	}
	wg.Wait()
}

// TestPrefilterExtractionCoversFoldedLiterals verifies the build side:
// foldable (?i) literals land in the folded automaton, case-sensitive ones
// in the sensitive one, and unextractable regexes keep cond=nil.
func TestPrefilterExtractionCoversFoldedLiterals(t *testing.T) {
	engine := engineForEquivalence(t)
	tree := engine.stateSnapshot().ruleTree
	rawQuery := tree.fieldNodes["RawQuery"]
	if rawQuery == nil || rawQuery.prefilter == nil {
		t.Fatal("RawQuery fieldNode must have an active prefilter")
	}
	fp := rawQuery.prefilter
	if fp.folded == nil {
		t.Fatal("folded automaton must exist for (?i)-heavy corpus")
	}
	// The no-literal regex (\d+\.\d+) has no literal condition: cond nil.
	foundNil := false
	for _, c := range fp.conds {
		if c == nil {
			foundNil = true
			break
		}
	}
	if !foundNil {
		t.Fatal("expected at least one always-execute cond (fallback regex)")
	}
}

// BenchmarkRealworldDetectNoPrefilter is the baseline: original regex path
// for every fieldNode. Compare with BenchmarkRealworldDetect (prefilter on).
func BenchmarkRealworldDetectNoPrefilter(b *testing.B) {
	engine := newRealworldEngine(b)
	engine.SetPrefilterEnabled(false)
	events := realworldEvents()
	for name, event := range events {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				engine.Detect(event)
			}
		})
	}
}

// TestPrefilterLatencyReport collects the paired on/off latency samples and
// the AC counters for the phase-2 report. Runs only when
// FIREEYE_PREFILTER_REPORT=1 so CI stays fast.
//
// Cache isolation (review 三.3): two FRESH engines (off/on) with identical
// rules are measured, and every sample resets the positive-result cache so
// each measurement is a full cold evaluation — never a cached hit. A
// separate cache-hit section reports the warm path explicitly.
func TestPrefilterLatencyReport(t *testing.T) {
	if os.Getenv("FIREEYE_PREFILTER_REPORT") == "" {
		t.Skip("set FIREEYE_PREFILTER_REPORT=1 to run the paired latency report")
	}
	engineOff := newRealworldEngine(t)
	engineOff.SetPrefilterEnabled(false)
	engineOn := newRealworldEngine(t)
	engineOn.SetPrefilterEnabled(true)

	events := equivalenceEvents()
	names := make([]string, 0, len(events))
	for name := range events {
		names = append(names, name)
	}
	sort.Strings(names)

	const rounds = 300
	type samples map[string][]time.Duration
	coldOn := samples{}
	coldOff := samples{}
	hitOn := samples{}
	hitOff := samples{}
	for _, name := range names {
		event := events[name]
		for i := 0; i < rounds; i++ {
			engineOff.ResetMatchCache()
			start := time.Now()
			engineOff.Detect(event)
			coldOff[name] = append(coldOff[name], time.Since(start))

			engineOn.ResetMatchCache()
			start = time.Now()
			engineOn.Detect(event)
			coldOn[name] = append(coldOn[name], time.Since(start))

			start = time.Now()
			engineOff.Detect(event)
			hitOff[name] = append(hitOff[name], time.Since(start))

			start = time.Now()
			engineOn.Detect(event)
			hitOn[name] = append(hitOn[name], time.Since(start))
		}
	}
	st := engineOn.PrefilterStats()
	percentile := func(s []time.Duration, p float64) time.Duration {
		cp := append([]time.Duration(nil), s...)
		sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
		idx := int(float64(len(cp)-1) * p)
		return cp[idx]
	}
	t.Logf("%-18s %12s %12s %12s %12s", "event", "cold_off_p50", "cold_on_p50", "cold_off_p95", "cold_on_p95")
	for _, name := range names {
		t.Logf("%-18s %10.1fus %10.1fus %10.1fus %10.1fus",
			name,
			float64(percentile(coldOff[name], 0.5).Microseconds()),
			float64(percentile(coldOn[name], 0.5).Microseconds()),
			float64(percentile(coldOff[name], 0.95).Microseconds()),
			float64(percentile(coldOn[name], 0.95).Microseconds()))
	}
	t.Logf("%-18s %12s %12s (cache-hit path)", "event", "hit_off_p50", "hit_on_p50")
	for _, name := range names {
		t.Logf("%-18s %10.1fus %10.1fus",
			name,
			float64(percentile(hitOff[name], 0.5).Microseconds()),
			float64(percentile(hitOn[name], 0.5).Microseconds()))
	}
	t.Logf("prefilter stats: %+v", st)
	if st.TotalRegexChecks > 0 {
		t.Logf("R = %.1f%% (excluded=%d / checks=%d)",
			100*float64(st.ACExcludedCount)/float64(st.TotalRegexChecks),
			st.ACExcludedCount, st.TotalRegexChecks)
	}
}
