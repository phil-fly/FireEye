package fireeye

import "testing"

func mustMatch(t *testing.T, engine *Engine, event map[string]string, wantID string) {
	t.Helper()
	detection, rule := engine.DetectDetailed(event)
	if !detection.Matched {
		t.Fatalf("expected match %s, got none (attempted=%d)", wantID, detection.AttemptedRules)
	}
	if rule.ID != wantID {
		t.Fatalf("expected rule %s, got %s", wantID, rule.ID)
	}
}

func mustNotMatch(t *testing.T, engine *Engine, event map[string]string) {
	t.Helper()
	detection, _ := engine.DetectDetailed(event)
	if detection.Matched {
		t.Fatalf("expected no match, got rule %s (attempted=%d)", detection.RuleID, detection.AttemptedRules)
	}
}

func newGroupTestEngine(t *testing.T, rules []ThreatRule) *Engine {
	t.Helper()
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Method", "Path", "URI", "RawQuery"})
	if err := engine.ReplaceRules(RuleBundle{
		GlobalConfig: NewGlobalConfig(),
		Rules:        rules,
	}, LoadOptions{}); err != nil {
		t.Fatalf("replace rules: %v", err)
	}
	return engine
}

// Regression for PR review finding 1: an AND group whose compound conditions
// share a sub-field must count each condition separately. Both conditions hold
// on {"Path": "x"} and the baseline matched; the prefilter must not drop it.
func TestANDGroupCompoundConditionsShareSubField(t *testing.T) {
	engine := newGroupTestEngine(t, []ThreatRule{{
		ID:      "compound-same-field",
		Enabled: true,
		Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Path|URI":      {Type: MatchString, Values: []any{"x"}},
			"Path|RawQuery": {Type: MatchString, Values: []any{"x"}},
		}}},
	}})
	mustMatch(t, engine, map[string]string{"Path": "x"}, "compound-same-field")
	mustMatch(t, engine, map[string]string{"URI": "x", "RawQuery": "x"}, "compound-same-field")
	mustNotMatch(t, engine, map[string]string{"URI": "x"})
	mustNotMatch(t, engine, map[string]string{"Path": "y"})
}

// AND group where one condition holds via URI and the other via RawQuery.
func TestANDGroupDistinctCompoundConditions(t *testing.T) {
	engine := newGroupTestEngine(t, []ThreatRule{{
		ID:      "compound-distinct",
		Enabled: true,
		Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Path|URI":      {Type: MatchString, Values: []any{"alpha"}},
			"Path|RawQuery": {Type: MatchString, Values: []any{"beta"}},
		}}},
	}})
	mustMatch(t, engine, map[string]string{"URI": "alpha", "RawQuery": "beta"}, "compound-distinct")
	mustNotMatch(t, engine, map[string]string{"URI": "alpha"})
	mustNotMatch(t, engine, map[string]string{"RawQuery": "beta"})
}

// A compound condition stays satisfiable through any of its representations,
// and a regex representation counts once even though it is indexed under two
// primary fields.
func TestCompoundConditionMultipleRepresentations(t *testing.T) {
	engine := newGroupTestEngine(t, []ThreatRule{{
		ID:         "compound-regex",
		Enabled:    true,
		RequireAll: false,
		Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Method":       {Type: MatchString, Values: []any{"GET"}},
			"RawQuery|URI": {Type: MatchRegexp, Values: []any{`(?i)page=mainwp-setup`}},
		}}},
	}})
	mustMatch(t, engine, map[string]string{"Method": "GET", "RawQuery": "page=mainwp-setup&x=1"}, "compound-regex")
	mustMatch(t, engine, map[string]string{"Method": "GET", "URI": "http://host/page=mainwp-setup"}, "compound-regex")
	mustNotMatch(t, engine, map[string]string{"Method": "GET"})
	mustNotMatch(t, engine, map[string]string{"Method": "POST", "RawQuery": "page=mainwp-setup"})
}

// Lazy regex evaluation must not over-satisfy: when a value condition fails,
// a regex that would match must not rescue the AND group.
func TestLazyRegexDoesNotRescueFailedValueCondition(t *testing.T) {
	engine := newGroupTestEngine(t, []ThreatRule{{
		ID:      "gated",
		Enabled: true,
		Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Path":         {Type: MatchString, Values: []any{"/expected"}},
			"RawQuery|URI": {Type: MatchRegexp, Values: []any{`.*`}},
		}}},
	}})
	mustNotMatch(t, engine, map[string]string{"Path": "/other", "RawQuery": "anything"})
	mustMatch(t, engine, map[string]string{"Path": "/expected", "RawQuery": "anything"}, "gated")
}

// Rules that cannot be fully indexed (OR group with an exists-only condition)
// land in the default bucket and must still match alongside indexed rules.
// Default-bucket entries use group slot -1 and must not merge with group 0.
func TestDefaultBucketIsolation(t *testing.T) {
	engine := newGroupTestEngine(t, []ThreatRule{
		{
			ID:      "default-rule",
			Enabled: true,
			Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
				"Missing": {Type: MatchExists, Negate: true},
				"Path":    {Type: MatchString, Values: []any{"/indexed"}},
			}}},
		},
		{
			ID:      "indexed-rule",
			Enabled: true,
			Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
				"Method": {Type: MatchString, Values: []any{"GET"}},
				"Path":   {Type: MatchString, Values: []any{"/y"}},
			}}},
		},
	})
	mustMatch(t, engine, map[string]string{"Other": "value"}, "default-rule")
	// "Missing" present: the default rule's negated exists condition fails and
	// its Path condition does not hold either, so only the indexed rule matches.
	mustMatch(t, engine, map[string]string{"Method": "GET", "Path": "/y", "Missing": "present"}, "indexed-rule")
	mustNotMatch(t, engine, map[string]string{"Method": "GET", "Path": "/z", "Missing": "present"})
}

// DetectAll must keep finding every matching rule when compound conditions and
// default-bucket rules coexist.
func TestDetectAllWithCompoundAndDefaultRules(t *testing.T) {
	engine := newGroupTestEngine(t, []ThreatRule{
		{
			ID:      "compound-multi",
			Enabled: true,
			Groups: []RuleGroup{
				{Logic: GroupLogicAND, Rules: map[string]Rule{
					"Path|URI": {Type: MatchString, Values: []any{"hit"}},
				}},
				{Logic: GroupLogicAND, Rules: map[string]Rule{
					"Method": {Type: MatchString, Values: []any{"DELETE"}},
				}},
			},
		},
		{
			ID:      "default-multi",
			Enabled: true,
			Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
				"Ghost": {Type: MatchExists, Negate: true},
			}}},
		},
	})
	results := engine.DetectAllDetailed(map[string]string{"Path": "hit"}, 0)
	ids := map[string]bool{}
	for _, match := range results.Matches {
		ids[match.Rule.ID] = true
	}
	if !ids["compound-multi"] || !ids["default-multi"] {
		t.Fatalf("expected both rules, got %v", ids)
	}
}
