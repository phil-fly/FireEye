package fireeye_test

import (
	"strings"
	"testing"

	fireeye "github.com/phil-fly/FireEye"
)

func TestRuleValidate(t *testing.T) {
	tests := []struct {
		name    string
		rule    fireeye.Rule
		wantErr string
	}{
		{
			name: "valid",
			rule: fireeye.Rule{Type: fireeye.MatchRegexp, Values: []any{`^/admin(?:/.*)?$`}},
		},
		{
			name:    "unsupported match type",
			rule:    fireeye.Rule{Type: fireeye.MatchType("unknown")},
			wantErr: "unsupported match type",
		},
		{
			name: "unsupported extraction type",
			rule: fireeye.Rule{
				Type:       fireeye.MatchString,
				Extraction: []fireeye.ExtractionRule{{Type: fireeye.ExtractionType("unknown")}},
			},
			wantErr: "unsupported extraction type",
		},
		{
			name:    "invalid regexp",
			rule:    fireeye.Rule{Type: fireeye.MatchRegexp, Values: []any{"["}},
			wantErr: "failed to compile regexp",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.rule.Validate()
			if test.wantErr == "" && err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr)) {
				t.Fatalf("Validate error = %v, want substring %q", err, test.wantErr)
			}
		})
	}
}

func TestThreatRuleExtractFieldsSupportsAllExtractionTypes(t *testing.T) {
	rule := fireeye.ThreatRule{
		Extraction: map[string]fireeye.ExtractionNode{
			"regexp": {
				Field: "Regexp",
				Rules: []fireeye.ExtractionRule{{Type: fireeye.ExtractionRegexp, Expression: `token=([^&]+)`}},
			},
			"base64": {
				Field: "Base64",
				Rules: []fireeye.ExtractionRule{{Type: fireeye.ExtractionBase64Decode}},
			},
			"urldecode": {
				Field: "URL",
				Rules: []fireeye.ExtractionRule{{Type: fireeye.ExtractionURLDecode}},
			},
			"gjson": {
				Field: "JSON",
				Rules: []fireeye.ExtractionRule{{Type: fireeye.ExtractionGJSON, Expression: "user.name"}},
			},
		},
	}

	got := rule.ExtractFields(map[string]string{
		"Regexp": "token=secret&next=true",
		"Base64": "c2VjcmV0",
		"URL":    "hello%20world",
		"JSON":   `{"user":{"name":"alice"}}`,
	})
	if len(got) != 4 || got["regexp"] != "secret" || got["base64"] != "secret" || got["urldecode"] != "hello world" || got["gjson"] != "alice" {
		t.Fatalf("unexpected ExtractFields result: %#v", got)
	}
}

func TestEngineRuleTreeStatsAndRebuildRuleIndex(t *testing.T) {
	engine := fireeye.NewEngine()
	rule := fireeye.ThreatRule{
		ID:       "indexed-rule",
		Enabled:  true,
		Priority: fireeye.PriorityHigh,
		Rules: map[string]fireeye.Rule{
			"Path": {Type: fireeye.MatchString, Values: []any{"/indexed"}},
		},
	}
	if err := engine.UpsertRule(rule, fireeye.LoadOptions{}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	assertIndexedRuleStats(t, engine.RuleTreeStats(), 1, "Path")
	engine.RebuildRuleIndex()
	assertIndexedRuleStats(t, engine.RuleTreeStats(), 1, "Path")

	if result := engine.Detect(map[string]string{"Path": "/indexed"}, false); !result.Matched || result.RuleID != rule.ID {
		t.Fatalf("Detect after rebuild = %+v", result)
	}

	replacement := fireeye.ThreatRule{
		ID:       "replacement-rule",
		Enabled:  true,
		Priority: fireeye.PriorityMedium,
		Rules: map[string]fireeye.Rule{
			"Method": {Type: fireeye.MatchString, Values: []any{"POST"}},
		},
	}
	if err := engine.ReplaceRules(&fireeye.RuleBundle{Rules: []fireeye.ThreatRule{replacement}}, fireeye.LoadOptions{}); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}
	assertIndexedRuleStats(t, engine.RuleTreeStats(), 1, "Method")
}

func assertIndexedRuleStats(t *testing.T, stats map[string]interface{}, wantRules int, field string) {
	t.Helper()
	if stats == nil || stats["rule_count"] != wantRules {
		t.Fatalf("rule tree stats = %#v, want rule_count %d", stats, wantRules)
	}
	fieldStats, ok := stats["field_stats"].(map[string]map[string]int)
	if !ok {
		t.Fatalf("field_stats type = %T", stats["field_stats"])
	}
	if _, ok := fieldStats[field]; !ok {
		t.Fatalf("field_stats = %#v, want field %q", fieldStats, field)
	}
}

func TestThreatRuleHasExplicitPriority(t *testing.T) {
	tests := []struct {
		name      string
		data      string
		wantFlags []bool
	}{
		{
			name:      "explicit yaml priority",
			data:      "id: explicit\nenabled: true\npriority: 42\nrules:\n  Path:\n    type: exists\n",
			wantFlags: []bool{true},
		},
		{
			name:      "default json priority",
			data:      `{"id":"default","enabled":true,"rules":{"Path":{"type":"exists"}}}`,
			wantFlags: []bool{false},
		},
		{
			name:      "mixed bundle priority",
			data:      "rules:\n  - id: first\n    enabled: true\n    priority: 77\n    rules:\n      Path:\n        type: exists\n  - id: second\n    enabled: true\n    rules:\n      Method:\n        type: exists\n",
			wantFlags: []bool{true, false},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bundle, err := fireeye.DecodeRuleBundle([]byte(test.data))
			if err != nil {
				t.Fatalf("DecodeRuleBundle: %v", err)
			}
			if len(bundle.Rules) != len(test.wantFlags) {
				t.Fatalf("decoded %d rules, want %d", len(bundle.Rules), len(test.wantFlags))
			}
			for index, want := range test.wantFlags {
				if got := bundle.Rules[index].HasExplicitPriority(); got != want {
					t.Fatalf("rules[%d].HasExplicitPriority() = %t, want %t", index, got, want)
				}
			}
		})
	}
}
