package fireeye_test

import (
	"testing"

	fireeye "github.com/phil-fly/FireEye"
)

func TestDetectCandidatesDetailedReportsBoundedStableMatches(t *testing.T) {
	engine := fireeye.NewEngine()
	engine.SetPrimaryFields([]string{"Path", "Method"})
	rules := []fireeye.ThreatRule{
		{
			ID: "lower-priority", Enabled: true, Priority: fireeye.PriorityMedium,
			Rules: map[string]fireeye.Rule{"Path": {Type: fireeye.MatchString, Values: []any{"/shared"}}},
		},
		{
			ID: "higher-priority", Enabled: true, Priority: fireeye.PriorityHigh,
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

	got := engine.DetectCandidatesDetailed(map[string]string{"Path": "/shared", "Method": "POST"}, 1)
	if got.TotalMatches != 2 || !got.Truncated || len(got.Candidates) != 1 {
		t.Fatalf("unexpected candidate summary: %+v", got)
	}
	if candidate := got.Candidates[0]; candidate.Rule.ID != "higher-priority" || candidate.Detection.RuleID != "higher-priority" || candidate.Priority != fireeye.PriorityHigh || candidate.StableOrder != 0 {
		t.Fatalf("unexpected first candidate: %+v", candidate)
	}

	got.Candidates[0].Rule.ID = "mutated"
	again := engine.DetectCandidatesDetailed(map[string]string{"Path": "/shared", "Method": "POST"}, 0)
	if len(again.Candidates) != 2 || again.Candidates[0].Rule.ID != "higher-priority" || again.Candidates[1].Rule.ID != "lower-priority" {
		t.Fatalf("candidate order or clone isolation failed: %+v", again.Candidates)
	}
}

func TestDetectCandidatesDetailedIncludesDefaultIndexedRulesOnce(t *testing.T) {
	engine := fireeye.NewEngine()
	engine.SetPrimaryFields([]string{"Path"})
	rule := fireeye.ThreatRule{
		ID: "header-only", Enabled: true, Priority: fireeye.PriorityLow,
		Rules: map[string]fireeye.Rule{"X-Probe": {Type: fireeye.MatchContains, Values: []any{"yes"}}},
	}
	if err := engine.UpsertRule(rule, fireeye.LoadOptions{}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}
	got := engine.DetectCandidatesDetailed(map[string]string{"Path": "/", "X-Probe": "yes-please"}, 8)
	if got.TotalMatches != 1 || got.Truncated || len(got.Candidates) != 1 || got.Candidates[0].Rule.ID != rule.ID {
		t.Fatalf("unexpected candidates: %+v", got)
	}
}
