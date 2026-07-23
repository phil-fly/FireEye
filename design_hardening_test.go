package fireeye

import (
	"strings"
	"testing"
)

func TestThreatRuleCacheOwnsStoredRules(t *testing.T) {
	original := ThreatRule{
		ID:      "owned",
		Enabled: true,
		Meta:    Meta{References: []string{"original"}},
		Tags:    []string{"original"},
		Rules: map[string]Rule{
			"Path": {Type: MatchString, Values: []any{"/original"}},
		},
	}

	cache := newRuleCache()
	cache.Add(original.ID, original)
	original.Tags[0] = "caller-mutated"
	original.Rules["Path"] = Rule{Type: MatchString, Values: []any{"/caller-mutated"}}

	stored, ok := cache.Get(original.ID)
	if !ok || stored.Tags[0] != "original" || stored.Rules["Path"].Values[0] != "/original" {
		t.Fatalf("cache retained caller-owned data: %+v", stored)
	}

	stored.Tags[0] = "getter-mutated"
	stored.Rules["Path"] = Rule{Type: MatchString, Values: []any{"/getter-mutated"}}
	again, _ := cache.Get(original.ID)
	if again.Tags[0] != "original" || again.Rules["Path"].Values[0] != "/original" {
		t.Fatalf("cache getter exposed mutable state: %+v", again)
	}
}

func TestMatchResultCacheOwnsStoredRules(t *testing.T) {
	cache := newMatchResultCache(1)
	rule := ThreatRule{ID: "cached", Tags: []string{"original"}}
	cache.Store("event", rule)
	rule.Tags[0] = "caller-mutated"

	stored, ok := cache.Get("event")
	if !ok || stored.Tags[0] != "original" {
		t.Fatalf("match cache retained caller-owned data: %+v", stored)
	}
	stored.Tags[0] = "getter-mutated"
	again, _ := cache.Get("event")
	if again.Tags[0] != "original" {
		t.Fatalf("match cache getter exposed mutable state: %+v", again)
	}
}

func TestRuleValidateRejectsMissingAndNonStringValues(t *testing.T) {
	for _, test := range []struct {
		name string
		rule Rule
		want string
	}{
		{name: "missing", rule: Rule{Type: MatchString}, want: "match values are required"},
		{name: "non-string", rule: Rule{Type: MatchContains, Values: []any{42}}, want: "must be string"},
		{name: "exists", rule: Rule{Type: MatchExists}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := test.rule.Validate()
			if test.want == "" && err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("Validate error=%v, want %q", err, test.want)
			}
		})
	}
}

func TestDetectWithOptionsNamesSensitiveFieldSemantics(t *testing.T) {
	engine := NewEngine()
	if err := engine.UpsertRule(ThreatRule{
		ID:       "sensitive-field",
		Enabled:  true,
		Priority: PriorityHigh,
		Rules: map[string]Rule{
			"Path": {Type: MatchString, Values: []any{"/secret"}, Sensitivity: true},
		},
	}, LoadOptions{}); err != nil {
		t.Fatal(err)
	}

	event := map[string]string{"Path": "/different"}
	if result := engine.DetectWithOptions(event, DetectionOptions{}); result.Matched {
		t.Fatalf("value matching unexpectedly matched: %+v", result)
	}
	if result := engine.DetectWithOptions(event, DetectionOptions{SensitiveFieldsMatchByPresence: true}); !result.Matched {
		t.Fatalf("presence matching did not match: %+v", result)
	}
}

func TestRulePreparationRejectsUnresolvedVariables(t *testing.T) {
	engine := NewEngine()
	err := engine.UpsertRule(ThreatRule{
		ID:       "unresolved-variable",
		Enabled:  true,
		Priority: PriorityHigh,
		Rules: map[string]Rule{
			"Path": {Type: MatchString, Values: []any{"${MISSING_PATH}"}},
		},
	}, LoadOptions{})
	if err == nil || !strings.Contains(err.Error(), `rules.Path.data[0]: unresolved variable "${MISSING_PATH}"`) {
		t.Fatalf("UpsertRule error=%v", err)
	}
}

func TestExplicitZeroPriorityIsRejected(t *testing.T) {
	bundle, err := DecodeRuleBundle([]byte("id: zero-priority\nenabled: true\npriority: 0\nrules:\n  Path: {type: exists}\n"))
	if err != nil {
		t.Fatal(err)
	}
	err = NewEngine().ReplaceRules(bundle, LoadOptions{})
	if err == nil || !strings.Contains(err.Error(), "priority must be between 1 and 100") {
		t.Fatalf("ReplaceRules error=%v", err)
	}
}
