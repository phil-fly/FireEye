package fireeye

import "testing"

func TestSortRulePairsUsesStableOrderingKeys(t *testing.T) {
	rules := []rulePriorityPair{
		{ruleID: "lower-priority", priority: 40, hotness: 100},
		{ruleID: "b-equal", priority: 50, hotness: 10},
		{ruleID: "a-equal", priority: 50, hotness: 10},
		{ruleID: "hotter", priority: 50, hotness: 20},
	}
	sortRulePairs(rules)
	want := []string{"hotter", "a-equal", "b-equal", "lower-priority"}
	for index, rule := range rules {
		if rule.ruleID != want[index] {
			t.Fatalf("unexpected order at %d: got %q want %q; all=%+v", index, rule.ruleID, want[index], rules)
		}
	}
}

func TestEngineEqualRankSelectionUsesRuleIDTieBreaker(t *testing.T) {
	tests := []struct {
		name      string
		matchType MatchType
		value     string
	}{
		{name: "string", matchType: MatchString, value: "/same"},
		{name: "regexp", matchType: MatchRegexp, value: `^/same$`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for iteration := 0; iteration < 20; iteration++ {
				rules := []ThreatRule{
					equalRankPathRule("z-rule", test.matchType, test.value),
					equalRankPathRule("a-rule", test.matchType, test.value),
				}
				if iteration%2 == 1 {
					rules[0], rules[1] = rules[1], rules[0]
				}
				engine := NewEngine()
				engine.SetPrimaryFields([]string{"Path"})
				if err := engine.ReplaceRules(&RuleBundle{Rules: rules}, LoadOptions{}); err != nil {
					t.Fatalf("ReplaceRules iteration %d: %v", iteration, err)
				}
				detection := engine.Detect(map[string]string{"Path": "/same"}, false)
				if detection.RuleID != "a-rule" {
					t.Fatalf("iteration %d selected %q, want a-rule", iteration, detection.RuleID)
				}
			}
		})
	}
}

func equalRankPathRule(id string, matchType MatchType, value string) ThreatRule {
	return ThreatRule{
		ID:       id,
		Enabled:  true,
		Priority: PriorityMedium,
		Meta:     Meta{Title: id},
		Groups: []RuleGroup{{
			Logic: GroupLogicAND,
			Rules: map[string]Rule{
				"Path": {Type: matchType, Values: []any{value}},
			},
		}},
	}
}
