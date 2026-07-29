package fireeye

import "testing"

func TestDetectAllDetailedDoesNotPopulateSingleWinnerCache(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path"})
	if err := engine.ReplaceRules(RuleBundle{Rules: []ThreatRule{
		{ID: "first", Enabled: true, Priority: PriorityHigh, Rules: map[string]Rule{"Path": {Type: MatchString, Values: []any{"/same"}}}},
		{ID: "second", Enabled: true, Priority: PriorityMedium, Rules: map[string]Rule{"Path": {Type: MatchString, Values: []any{"/same"}}}},
	}}, LoadOptions{}); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}

	tree := engine.stateSnapshot().ruleTree
	if got := tree.ruleCache.Len(); got != 0 {
		t.Fatalf("initial single-winner cache length = %d", got)
	}
	result := engine.DetectAllDetailed(map[string]string{"Path": "/same"}, 1)
	if result.TotalMatches != 2 || !result.Truncated {
		t.Fatalf("unexpected multi-match result: %+v", result)
	}
	if got := tree.ruleCache.Len(); got != 0 {
		t.Fatalf("multi-match populated single-winner cache: length=%d", got)
	}
}
