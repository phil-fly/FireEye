package fireeye

import "testing"

// Unmatched scan conditions (suffix/prefix/contains) must not advance group
// progress, otherwise AND groups can be reported as satisfied by unrelated
// payloads.
func TestScanRulePrefilterRequiresMatch(t *testing.T) {
	rules := []ThreatRule{{
		ID:      "suffix-and",
		Enabled: true,
		Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Method": {Type: MatchString, Values: []any{"GET"}},
			"Path":   {Type: MatchEndsWith, Values: []any{".env"}},
		}}},
	}}
	engine := newGroupTestEngine(t, rules)
	state := engine.stateSnapshot()
	pathNode := state.ruleTree.fieldNodes["Path"]
	if pathNode == nil {
		t.Fatal("Path field node not built")
	}
	if got := len(engine.collectFieldCandidates(pathNode, "/index.html", false, nil)); got != 0 {
		t.Fatalf("unmatched Path scan rule produced %d candidates, want 0", got)
	}
	if got := len(engine.collectFieldCandidates(pathNode, "/.env", false, nil)); got != 1 {
		t.Fatalf("matched Path scan rule produced %d candidates, want 1", got)
	}
	mustNotMatch(t, engine, map[string]string{"Method": "GET", "Path": "/index.html"})
	mustMatch(t, engine, map[string]string{"Method": "GET", "Path": "/.env"}, "suffix-and")
}

// An AND group that only has a partial index (Cookie is not a primary field)
// must still be verified with the full rule; a satisfied indexed prefilter is
// not proof that the rule matches.
func TestPartialANDGroupStillVerified(t *testing.T) {
	rules := []ThreatRule{{
		ID:      "partial-and",
		Enabled: true,
		Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Method": {Type: MatchString, Values: []any{"POST"}},
			"Cookie": {Type: MatchContains, Values: []any{"secret"}},
		}}},
	}}
	engine := newGroupTestEngine(t, rules)
	mustNotMatch(t, engine, map[string]string{"Method": "POST", "Cookie": "other"})
	mustMatch(t, engine, map[string]string{"Method": "POST", "Cookie": "has-secret"}, "partial-and")
}

// A hit on an indexed condition of an OR group satisfies the group even when
// the group also contains unindexed conditions.
func TestORGroupHitStillMatchesWithUnindexedCondition(t *testing.T) {
	rules := []ThreatRule{{
		ID:      "or-unindexed",
		Enabled: true,
		Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Path":   {Type: MatchString, Values: []any{"/hit"}},
			"Cookie": {Type: MatchContains, Values: []any{"session"}},
		}}},
	}}
	engine := newGroupTestEngine(t, rules)
	mustMatch(t, engine, map[string]string{"Path": "/hit", "Cookie": "nothing"}, "or-unindexed")
	mustMatch(t, engine, map[string]string{"Path": "/miss", "Cookie": "session"}, "or-unindexed")
	mustNotMatch(t, engine, map[string]string{"Path": "/miss", "Cookie": "nothing"})
}

// A failed regex condition in an AND group must not be rescued by another
// regex condition that matches on a different field.
func TestRegexANDFailureShortCircuit(t *testing.T) {
	rules := []ThreatRule{{
		ID:      "regex-and",
		Enabled: true,
		Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Method":      {Type: MatchString, Values: []any{"POST"}},
			"RawQuery":    {Type: MatchRegexp, Values: []any{`^a=1`}},
			"RequestBody": {Type: MatchRegexp, Values: []any{`evil`}},
		}}},
	}}
	engine := newGroupTestEngine(t, rules)
	mustNotMatch(t, engine, map[string]string{"Method": "POST", "RawQuery": "a=2", "RequestBody": "evil"})
	mustMatch(t, engine, map[string]string{"Method": "POST", "RawQuery": "a=1", "RequestBody": "evil"}, "regex-and")
}

// Sensitivity scan rules must respect the presence-match mode and still be
// value-verified when the mode is disabled.
func TestSensitivityScanRuleHonorsMode(t *testing.T) {
	rules := []ThreatRule{{
		ID:      "sensitive-path",
		Enabled: true,
		Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
			"Method": {Type: MatchString, Values: []any{"GET"}},
			"Path":   {Type: MatchContains, Values: []any{"admin"}, Sensitivity: true},
		}}},
	}}
	engine := newGroupTestEngine(t, rules)
	other := map[string]string{"Method": "GET", "Path": "/public"}
	if _, hit, _, _ := engine.matchTree(other, false); hit {
		t.Fatal("sensitivity rule matched non-matching value with presence mode disabled")
	}
	if _, hit, _, _ := engine.matchTree(other, true); !hit {
		t.Fatal("sensitivity rule did not match with presence mode enabled")
	}
	hitEvent := map[string]string{"Method": "GET", "Path": "/admin/users"}
	if _, hit, _, _ := engine.matchTree(hitEvent, false); !hit {
		t.Fatal("sensitivity rule did not match matching value with presence mode disabled")
	}
}
