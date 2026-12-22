package fireeye

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/phil-fly/FireEye/acextract"
)

// ciCorpusPath is a committed, synthetic, deterministic rule corpus (review
// P1-6): the real 2,303-rule fixture stays local-optional (it may contain
// customer-sensitive detection logic), but CI must always run a mandatory
// on/off equivalence gate that never silently skips.
const (
	ciCorpusPath   = "testdata/ci-rules-corpus.json"
	ciCorpusRules  = 220
	ciCorpusSHA256 = "a7f7cbc93379593ce04bf6c7601a78e4dc4351a76ff1831de92dea9865673782"
)

// TestCICorpusIntegrity pins the corpus identity: rule count and SHA256 must
// match the committed fixture, so any silent modification invalidates the
// equivalence evidence.
func TestCICorpusIntegrity(t *testing.T) {
	raw, err := os.ReadFile(ciCorpusPath)
	if err != nil {
		t.Fatalf("committed CI corpus missing: %v", err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != ciCorpusSHA256 {
		t.Fatalf("CI corpus SHA256 mismatch: got %s, want %s", got, ciCorpusSHA256)
	}
	var items []benchLibraryItem
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	if len(items) != ciCorpusRules {
		t.Fatalf("CI corpus rule count = %d, want %d", len(items), ciCorpusRules)
	}
}

// TestCICorpusPrefilterEquivalence is the mandatory (never-skipped) CI gate:
// on/off equivalence over the adversarial event corpus with cache-isolated
// engines, plus a prefilter-engagement assertion. The committed corpus is
// the sole mandatory input; the real-corpus fixture is an OPTIONAL local
// enhancement loaded without skipping (review round-2 P1-3).
func TestCICorpusPrefilterEquivalence(t *testing.T) {
	raw, err := os.ReadFile(ciCorpusPath)
	if err != nil {
		t.Fatalf("committed CI corpus missing: %v", err)
	}
	var items []benchLibraryItem
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	// Mandatory path: the committed synthetic corpus always runs.
	rules := decodeBenchItems(t, items)
	// Optional local enhancement: append the real corpus only when the
	// fixture exists, never skipping the test over it.
	if realRules, ok := loadRealworldRulesOptional(t); ok {
		rules = append(rules, realRules...)
		t.Logf("real-corpus fixture present: %d extra rules", len(realRules))
	}
	if len(rules) < ciCorpusRules {
		t.Fatalf("corpus rules = %d, want >= %d", len(rules), ciCorpusRules)
	}

	build := func(on bool) *Engine {
		engine := NewEngine()
		engine.SetPrimaryFields([]string{"Method", "Path", "URI", "RawQuery", "RequestBody"})
		if err := engine.ReplaceRules(RuleBundle{
			GlobalConfig: NewGlobalConfig(),
			Rules:        rules,
		}, LoadOptions{}); err != nil {
			t.Fatalf("replace rules: %v", err)
		}
		engine.SetPrefilterEnabled(on)
		return engine
	}
	engineOff := build(false)
	engineOn := build(true)

	events := equivalenceEvents()
	for name, event := range events {
		t.Run(name, func(t *testing.T) {
			resOff, ruleOff := engineOff.DetectDetailed(event)
			allOff, _, _, _ := engineOff.matchAll(event, false, 0)
			resOn, ruleOn := engineOn.DetectDetailed(event)
			allOn, _, _, _ := engineOn.matchAll(event, false, 0)
			if resOff.Matched != resOn.Matched || (resOn.Matched && ruleOff.ID != ruleOn.ID) {
				t.Fatalf("matchTree mismatch: off=%v(%s) on=%v(%s)",
					resOff.Matched, ruleOff.ID, resOn.Matched, ruleOn.ID)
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
		t.Fatalf("prefilter did not engage on the committed corpus: %+v", st)
	}
	t.Logf("CI corpus prefilter stats: %+v (R=%.1f%%)", st,
		100*float64(st.ACExcludedCount)/float64(st.TotalRegexChecks))

	// Extractor coverage sanity on the committed corpus shapes (offline
	// check that the folded path is exercised).
	res := acextract.Extract(`(?i)wp-admin|admin-post|phpmyadmin`)
	if res.Fallback != acextract.FallbackNone || len(res.Leaves) == 0 {
		t.Fatalf("folded extraction broken: fallback=%q leaves=%v", res.Fallback, res.Leaves)
	}
}

// decodeBenchItems converts benchLibraryItem fixtures to ThreatRules with the
// same mapping as loadRealworldRules.
func decodeBenchItems(t *testing.T, items []benchLibraryItem) []ThreatRule {
	t.Helper()
	rules := make([]ThreatRule, 0, len(items))
	for _, item := range items {
		groups := make([]RuleGroup, 0, len(item.Groups))
		for _, g := range item.Groups {
			fieldRules := make(map[string]Rule, len(g.Rules))
			for field, fr := range g.Rules {
				fieldRules[field] = Rule{
					Type:   MatchType(fr.Type),
					Values: fr.Data,
					Negate: fr.Negate,
				}
			}
			groups = append(groups, RuleGroup{Logic: GroupLogic(g.Logic), Rules: fieldRules})
		}
		rules = append(rules, ThreatRule{
			ID:         item.RuleID,
			Enabled:    item.Enabled,
			RequireAll: item.And,
			EventType:  item.EventType,
			Groups:     groups,
		})
	}
	if len(rules) == 0 {
		t.Fatal("empty corpus")
	}
	return rules
}
