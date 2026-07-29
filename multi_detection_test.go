package fireeye_test

import (
	"testing"

	fireeye "github.com/phil-fly/FireEye"
)

func TestDetectAllDetailedReportsBoundedStableMatches(t *testing.T) {
	engine := fireeye.NewEngine()
	engine.SetPrimaryFields([]string{"Path", "Method"})
	rules := []fireeye.ThreatRule{
		{
			ID: "z-lower-priority", Enabled: true, Priority: fireeye.PriorityMedium,
			Rules: map[string]fireeye.Rule{"Path": {Type: fireeye.MatchString, Values: []any{"/shared"}}},
		},
		{
			ID: "z-equal-priority", Enabled: true, Priority: fireeye.PriorityHigh,
			Rules: map[string]fireeye.Rule{"Path": {Type: fireeye.MatchString, Values: []any{"/shared"}}},
		},
		{
			ID: "a-equal-priority", Enabled: true, Priority: fireeye.PriorityHigh,
			RequireAll: true,
			Rules: map[string]fireeye.Rule{
				"Path":   {Type: fireeye.MatchString, Values: []any{"/shared"}},
				"Method": {Type: fireeye.MatchString, Values: []any{"POST"}},
			},
		},
	}
	if err := engine.ReplaceRules(fireeye.RuleBundle{Rules: rules}, fireeye.LoadOptions{}); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}

	got := engine.DetectAllDetailed(map[string]string{"Path": "/shared", "Method": "POST"}, 2)
	if got.TotalMatches != 3 || !got.Truncated || len(got.Matches) != 2 || got.AttemptedRules != 3 {
		t.Fatalf("unexpected multi-match summary: %+v", got)
	}
	if got.Matches[0].Rule.ID != "a-equal-priority" || got.Matches[1].Rule.ID != "z-equal-priority" {
		t.Fatalf("unexpected match order: %+v", got.Matches)
	}
	for _, match := range got.Matches {
		if match.Detection.RuleID != match.Rule.ID || match.Detection.AttemptedRules != got.AttemptedRules {
			t.Fatalf("inconsistent detailed match: %+v", match)
		}
	}

	got.Matches[0].Rule.Rules["Path"] = fireeye.Rule{Type: fireeye.MatchString, Values: []any{"/mutated"}}
	again := engine.DetectAllDetailed(map[string]string{"Path": "/shared", "Method": "POST"}, 0)
	if len(again.Matches) != 3 || again.Matches[0].Rule.Rules["Path"].Values[0] != "/shared" {
		t.Fatalf("match order or clone isolation failed: %+v", again.Matches)
	}
}

func TestDetectAllDetailedIncludesDefaultIndexedRulesOnce(t *testing.T) {
	engine := fireeye.NewEngine()
	engine.SetPrimaryFields([]string{"Path"})
	rule := fireeye.ThreatRule{
		ID: "header-only", Enabled: true, Priority: fireeye.PriorityLow,
		Rules: map[string]fireeye.Rule{"X-Probe": {Type: fireeye.MatchContains, Values: []any{"yes"}}},
	}
	if err := engine.UpsertRule(rule, fireeye.LoadOptions{}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}
	got := engine.DetectAllDetailed(map[string]string{"Path": "/", "X-Probe": "yes-please"}, 8)
	if got.TotalMatches != 1 || got.Truncated || len(got.Matches) != 1 || got.Matches[0].Rule.ID != rule.ID {
		t.Fatalf("unexpected matches: %+v", got)
	}
}

func TestDetectAllDetailedWithOptionsUsesSensitivePresenceMatching(t *testing.T) {
	engine := fireeye.NewEngine()
	if err := engine.UpsertRule(fireeye.ThreatRule{
		ID: "sensitive", Enabled: true, Priority: fireeye.PriorityHigh,
		Rules: map[string]fireeye.Rule{
			"Path": {Type: fireeye.MatchString, Values: []any{"/secret"}, Sensitivity: true},
		},
	}, fireeye.LoadOptions{}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	withoutOption := engine.DetectAllDetailed(map[string]string{"Path": "/different"}, 4)
	if withoutOption.TotalMatches != 0 {
		t.Fatalf("normal comparison unexpectedly matched: %+v", withoutOption)
	}
	withOption := engine.DetectAllDetailedWithOptions(
		map[string]string{"Path": "/different"},
		fireeye.MultiDetectionOptions{
			DetectionOptions: fireeye.DetectionOptions{SensitiveFieldsMatchByPresence: true},
			MaxMatches:       4,
		},
	)
	if withOption.TotalMatches != 1 || len(withOption.Matches) != 1 || withOption.Matches[0].Rule.ID != "sensitive" {
		t.Fatalf("sensitive presence comparison did not match: %+v", withOption)
	}
}

func TestDetectAllDetailedIgnoresSingleWinnerCacheAndCountsTruncatedHits(t *testing.T) {
	engine := fireeye.NewEngine()
	engine.SetPrimaryFields([]string{"Path"})
	for _, rule := range []fireeye.ThreatRule{
		{ID: "first", Enabled: true, Priority: fireeye.PriorityHigh, Rules: map[string]fireeye.Rule{"Path": {Type: fireeye.MatchString, Values: []any{"/same"}}}},
		{ID: "second", Enabled: true, Priority: fireeye.PriorityMedium, Rules: map[string]fireeye.Rule{"Path": {Type: fireeye.MatchString, Values: []any{"/same"}}}},
	} {
		if err := engine.UpsertRule(rule, fireeye.LoadOptions{}); err != nil {
			t.Fatalf("UpsertRule: %v", err)
		}
	}
	event := map[string]string{"Path": "/same"}
	if winner := engine.Detect(event); winner.RuleID != "first" {
		t.Fatalf("single detection winner = %+v", winner)
	}

	got := engine.DetectAllDetailed(event, 1)
	if got.TotalMatches != 2 || !got.Truncated || len(got.Matches) != 1 {
		t.Fatalf("cached winner hid complete matches: %+v", got)
	}
	counts := make(map[string]int64)
	for _, hotRule := range engine.IndexStats().HotRules {
		counts[hotRule.RuleID] = hotRule.Count
	}
	if counts["first"] != 2 || counts["second"] != 1 {
		t.Fatalf("unexpected hit counts after truncated multi-match: %+v", counts)
	}
}
