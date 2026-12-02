package fireeye

import "testing"

// Reviewer repro: AND group with two compound conditions mapping to the same
// event field. Both conditions hold on {"Path": "x"}, baseline matched.
func TestReviewCompoundSameFieldRepro(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path", "URI", "RawQuery"})
	err := engine.UpsertRule(ThreatRule{
		ID:      "compound-same-field",
		Enabled: true,
		Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Path|URI":      {Type: MatchString, Values: []any{"x"}},
			"Path|RawQuery": {Type: MatchString, Values: []any{"x"}},
		}}},
	}, LoadOptions{})
	if err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}
	detection := engine.Detect(map[string]string{"Path": "x"})
	if !detection.Matched {
		t.Fatalf("REGRESSION CONFIRMED: expected match on {Path:x}, got matched=false attempted=%d", detection.AttemptedRules)
	}
	t.Logf("matched rule=%s attempted=%d", detection.RuleID, detection.AttemptedRules)
}
