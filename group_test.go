package fireeye

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestThreatRuleGroupsPreserveAlternativeFieldRelationships(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path", "Method"})
	rule := ThreatRule{
		ID:       "multi-shape-policy",
		Enabled:  true,
		Priority: PriorityHigh,
		Meta:     Meta{Title: "multi-shape policy"},
		Groups: []RuleGroup{
			{
				Logic: GroupLogicAND,
				Rules: map[string]Rule{
					"Method": {Type: MatchString, Values: []any{"GET"}},
					"Path":   {Type: MatchString, Values: []any{"/first"}},
				},
			},
			{
				Logic: GroupLogicAND,
				Rules: map[string]Rule{
					"Method": {Type: MatchString, Values: []any{"POST"}},
					"Path":   {Type: MatchString, Values: []any{"/second"}},
				},
			},
		},
	}
	if err := engine.UpsertRule(rule, LoadOptions{}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	for _, event := range []map[string]string{
		{"Method": "GET", "Path": "/first"},
		{"Method": "POST", "Path": "/second"},
	} {
		if detection := engine.Detect(event); !detection.Matched || detection.RuleID != rule.ID {
			t.Fatalf("expected group to match event=%v detection=%+v", event, detection)
		}
	}
	for _, event := range []map[string]string{
		{"Method": "GET", "Path": "/second"},
		{"Method": "POST", "Path": "/first"},
	} {
		if detection := engine.Detect(event); detection.Matched {
			t.Fatalf("expected group boundaries to reject cross-product event=%v", event)
		}
	}

	if stats := engine.IndexStats(); stats.RuleCount != 1 {
		t.Fatalf("expected groups to count as one parent rule, got %+v", stats)
	}
}

func TestRuleGroupORLogic(t *testing.T) {
	rule := ThreatRule{
		ID:      "or-group",
		Enabled: true,
		Groups: []RuleGroup{{
			Logic: GroupLogicOR,
			Rules: map[string]Rule{
				"Method": {Type: MatchString, Values: []any{"GET"}},
				"Path":   {Type: MatchString, Values: []any{"/second"}},
			},
		}},
	}
	if err := rule.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !rule.match(map[string]string{"Method": "POST", "Path": "/second"}, false) {
		t.Fatal("expected one field in an OR group to match")
	}
	if rule.match(map[string]string{"Method": "POST", "Path": "/other"}, false) {
		t.Fatal("expected OR group to miss when every field misses")
	}
}

func TestRuleGroupSupportsAllPublicMatchers(t *testing.T) {
	tests := []struct {
		name string
		rule Rule
	}{
		{name: "string", rule: Rule{Type: MatchString, Values: []any{"value"}}},
		{name: "regexp", rule: Rule{Type: MatchRegexp, Values: []any{`^val.*ue$`}}},
		{name: "startswith", rule: Rule{Type: MatchStartsWith, Values: []any{"val"}}},
		{name: "endswith", rule: Rule{Type: MatchEndsWith, Values: []any{"lue"}}},
		{name: "contains", rule: Rule{Type: MatchContains, Values: []any{"alu"}}},
		{name: "contains_all", rule: Rule{Type: MatchContainsAll, Values: []any{"val", "lue"}}},
		{name: "exists", rule: Rule{Type: MatchExists}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			engine := NewEngine()
			engine.SetPrimaryFields([]string{"Field"})
			rule := ThreatRule{
				ID:       "group-" + test.name,
				Enabled:  true,
				Priority: PriorityMedium,
				Groups: []RuleGroup{{
					Logic: GroupLogicAND,
					Rules: map[string]Rule{"Field": test.rule},
				}},
			}
			if err := engine.UpsertRule(rule, LoadOptions{}); err != nil {
				t.Fatalf("UpsertRule: %v", err)
			}
			if detection := engine.Detect(map[string]string{"Field": "value"}); !detection.Matched || detection.RuleID != rule.ID {
				t.Fatalf("matcher %s did not match through a group: %+v", test.name, detection)
			}
		})
	}
}

func TestRuleGroupValidation(t *testing.T) {
	validFieldRules := map[string]Rule{"Path": {Type: MatchString, Values: []any{"/"}}}
	tests := []struct {
		name string
		rule ThreatRule
		want string
	}{
		{name: "missing logic", rule: ThreatRule{ID: "missing", Groups: []RuleGroup{{Rules: validFieldRules}}}, want: "groups[0].logic is required"},
		{name: "lowercase logic", rule: ThreatRule{ID: "lower", Groups: []RuleGroup{{Logic: "and", Rules: validFieldRules}}}, want: `groups[0].logic must be "AND" or "OR"`},
		{name: "unknown logic", rule: ThreatRule{ID: "unknown", Groups: []RuleGroup{{Logic: "XOR", Rules: validFieldRules}}}, want: `groups[0].logic must be "AND" or "OR"`},
		{name: "empty group", rule: ThreatRule{ID: "empty", Groups: []RuleGroup{{Logic: GroupLogicAND}}}, want: "groups[0].rules is required"},
		{name: "rules and groups", rule: ThreatRule{ID: "both", Rules: validFieldRules, Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: validFieldRules}}}, want: "rules and groups cannot both be configured"},
		{name: "no rule set", rule: ThreatRule{ID: "none"}, want: "rules or groups is required"},
		{
			name: "unknown matcher",
			rule: ThreatRule{
				ID: "matcher",
				Groups: []RuleGroup{{
					Logic: GroupLogicAND,
					Rules: map[string]Rule{"Path": {Type: "unknown"}},
				}},
			},
			want: `groups[0].rules.Path: unsupported match type "unknown"`,
		},
		{
			name: "unresolved reference",
			rule: ThreatRule{
				ID: "reference",
				Groups: []RuleGroup{{
					Logic: GroupLogicAND,
					Rules: map[string]Rule{"Path": {Ref: "rule_templates.missing"}},
				}},
			},
			want: `groups[0].rules.Path: unresolved rule reference "rule_templates.missing"`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.rule.Validate()
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected error containing %q, got %v", test.want, err)
			}
		})
	}
}

func TestRuleGroupReferencesExtractionAndCloneIsolation(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path"})
	config := NewGlobalConfig()
	config.Patterns["GROUP_PATH"] = `^/group/[0-9]+$`
	config.RuleTemplates["group_path"] = Rule{Type: MatchRegexp, Values: []any{"${GROUP_PATH}"}}
	if err := engine.ReplaceRules(RuleBundle{GlobalConfig: config}, LoadOptions{}); err != nil {
		t.Fatalf("ReplaceRules config: %v", err)
	}

	rule := ThreatRule{
		ID:       "group-reference",
		Enabled:  true,
		Priority: PriorityMedium,
		Groups: []RuleGroup{{
			Logic: GroupLogicAND,
			Rules: map[string]Rule{
				"Path": {Ref: "rule_templates.group_path"},
				"Body": {
					Type:            MatchString,
					Values:          []any{"hello"},
					ValueExtraction: true,
					Extraction:      []ExtractionRule{{Type: ExtractionBase64Decode}},
				},
			},
		}},
		Extraction: map[string]ExtractionNode{
			"identifier": {Field: "Path", Rules: []ExtractionRule{{Type: ExtractionRegexp, Expression: `/group/([0-9]+)`}}},
		},
	}
	if err := engine.UpsertRule(rule, LoadOptions{}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	rule.Groups[0].Rules["Path"] = Rule{Type: MatchString, Values: []any{"/mutated"}}
	rule.Extraction["identifier"] = ExtractionNode{Field: "Body"}
	detection := engine.Detect(map[string]string{"Path": "/group/42", "Body": "aGVsbG8="})
	if !detection.Matched || detection.ExtractedFields["identifier"] != "42" {
		t.Fatalf("expected cloned templates and extractionflow to match: %+v", detection)
	}
	if detection := engine.Detect(map[string]string{"Path": "/mutated", "Body": "aGVsbG8="}); detection.Matched {
		t.Fatalf("caller mutation changed the prepared engine rule: %+v", detection)
	}
}

func TestRuleGroupRoundTripPreservesContract(t *testing.T) {
	rule := ThreatRule{
		ID:       "round-trip",
		Enabled:  true,
		Priority: 63,
		Meta: Meta{
			Title:       "Round trip",
			Author:      "example",
			Description: "preserve metadata",
			References:  []string{"https://example.test/rule"},
		},
		Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Path": {Type: MatchStartsWith, Values: []any{"/api"}},
		}}},
		Source:      "custom",
		System:      "web",
		Level:       "medium",
		Tags:        []string{"type.multi-shape"},
		EventType:   "Service Probing",
		Expressions: []string{"group-contract"},
	}
	data, err := yaml.Marshal(rule)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	bundle, err := DecodeRuleBundle(data)
	if err != nil {
		t.Fatalf("DecodeRuleBundle: %v", err)
	}
	loaded := bundle.Rules[0]
	if len(loaded.Groups) != 1 || loaded.Groups[0].Logic != GroupLogicOR ||
		!reflect.DeepEqual(loaded.Meta, rule.Meta) || loaded.Priority != rule.Priority ||
		loaded.Source != rule.Source || loaded.System != rule.System || loaded.Level != rule.Level ||
		!reflect.DeepEqual(loaded.Tags, rule.Tags) || loaded.EventType != rule.EventType ||
		!reflect.DeepEqual(loaded.Expressions, rule.Expressions) {
		t.Fatalf("groups or metadata changed during round-trip: %+v", loaded)
	}
}

func TestPublicGroupExampleLoadsAndDetects(t *testing.T) {
	data, err := os.ReadFile("examples/rules/multi-shape-web-request.yml")
	if err != nil {
		t.Fatalf("ReadFile example: %v", err)
	}
	bundle, err := DecodeRuleBundle(data)
	if err != nil {
		t.Fatalf("DecodeRuleBundle example: %v", err)
	}
	rule := bundle.Rules[0]
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Method", "Path"})
	if err := engine.UpsertRule(rule, LoadOptions{}); err != nil {
		t.Fatalf("UpsertRule example: %v", err)
	}
	if detection := engine.Detect(map[string]string{"Method": "POST", "Path": "/second"}); !detection.Matched || detection.RuleID != rule.ID {
		t.Fatalf("example did not match its second group: %+v", detection)
	}
	if detection := engine.Detect(map[string]string{"Method": "GET", "Path": "/second"}); detection.Matched {
		t.Fatalf("example allowed a cross-group combination: %+v", detection)
	}
}

func TestExistsMatcherAndRequiredFieldPrefilter(t *testing.T) {
	tests := []struct {
		name      string
		field     string
		negate    bool
		event     map[string]string
		matched   bool
		sensitive bool
	}{
		{name: "exists", field: "FieldA", event: map[string]string{"FieldA": "value"}, matched: true},
		{name: "empty value still exists", field: "FieldA", event: map[string]string{"FieldA": ""}, matched: true},
		{name: "missing", field: "FieldA", event: map[string]string{"Other": "value"}, matched: false},
		{name: "not exists", field: "FieldA", negate: true, event: map[string]string{"Other": "value"}, matched: true},
		{name: "not exists rejects empty present value", field: "FieldA", negate: true, event: map[string]string{"FieldA": ""}, matched: false},
		{name: "compound exists", field: "FieldA|FieldB", event: map[string]string{"FieldB": "value"}, matched: true},
		{name: "compound not exists", field: "FieldA|FieldB", negate: true, event: map[string]string{"Other": "value"}, matched: true},
		{name: "sensitivity does not invent existence", field: "FieldA", event: map[string]string{"Other": "value"}, matched: false, sensitive: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			engine := NewEngine()
			engine.SetPrimaryFields([]string{"FieldA", "FieldB"})
			rule := ThreatRule{
				ID:       "exists-rule",
				Enabled:  true,
				Priority: PriorityMedium,
				Groups: []RuleGroup{{Logic: GroupLogicAND, Rules: map[string]Rule{
					test.field: {Type: MatchExists, Negate: test.negate, Sensitivity: true},
				}}},
			}
			if err := engine.UpsertRule(rule, LoadOptions{}); err != nil {
				t.Fatalf("UpsertRule: %v", err)
			}
			if got := engine.DetectWithOptions(test.event, DetectionOptions{SensitiveFieldsMatchByPresence: test.sensitive}).Matched; got != test.matched {
				t.Fatalf("matched=%v, want %v", got, test.matched)
			}
		})
	}
}

func TestORGroupWithUnindexedAlternativeUsesDefaultIndex(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path"})
	rule := ThreatRule{
		ID:       "or-default-index",
		Enabled:  true,
		Priority: PriorityMedium,
		Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"Path":    {Type: MatchString, Values: []any{"/indexed"}},
			"Missing": {Type: MatchExists, Negate: true},
		}}},
	}
	if err := engine.UpsertRule(rule, LoadOptions{}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}
	if detection := engine.Detect(map[string]string{"Other": "value"}); !detection.Matched {
		t.Fatalf("expected not-exists alternative to match through default index: %+v", detection)
	}
}

func TestCompoundORFieldIndexesEveryPrimaryAlternative(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"FieldA", "FieldB"})
	if err := engine.UpsertRule(ThreatRule{
		ID:       "compound-primary",
		Enabled:  true,
		Priority: PriorityMedium,
		Groups: []RuleGroup{{Logic: GroupLogicOR, Rules: map[string]Rule{
			"FieldA|FieldB": {Type: MatchString, Values: []any{"match"}},
		}}},
	}, LoadOptions{}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}
	if detection := engine.Detect(map[string]string{"FieldB": "match"}); !detection.Matched {
		t.Fatalf("expected compound matcher to use the second primary index: %+v", detection)
	}
}

func TestReplaceRulesRejectsInvalidSnapshotAtomically(t *testing.T) {
	engine := NewEngine()
	valid := ThreatRule{
		ID:       "stable-rule",
		Enabled:  true,
		Priority: PriorityMedium,
		Rules:    map[string]Rule{"Path": {Type: MatchString, Values: []any{"/stable"}}},
	}
	if err := engine.ReplaceRules(RuleBundle{Rules: []ThreatRule{valid}}, LoadOptions{}); err != nil {
		t.Fatalf("load valid snapshot: %v", err)
	}
	invalid := ThreatRule{
		ID:       "invalid-rule",
		Enabled:  true,
		Priority: PriorityMedium,
		Rules:    map[string]Rule{"Path": {Type: "unknown"}},
	}
	if err := engine.ReplaceRules(RuleBundle{Rules: []ThreatRule{invalid}}, LoadOptions{}); err == nil {
		t.Fatal("expected invalid replacement snapshot to fail")
	}
	if detection := engine.Detect(map[string]string{"Path": "/stable"}); !detection.Matched || detection.RuleID != valid.ID {
		t.Fatalf("invalid replacement changed the active snapshot: %+v", detection)
	}
}

func TestDecodeRuleBundleStrictPublicContract(t *testing.T) {
	yamlData := []byte(`rules:
  - id: decoded-rule
    meta:
      title: Decoded rule
      author: example
    enabled: true
    priority: 71
    groups:
      - logic: AND
        rules:
          Method:
            type: string
            data: [GET]
          Path:
            type: string
            data: [/decoded]
    tags: [type.multi-shape]
    event_type: Service Probing
`)
	bundle, err := DecodeRuleBundle(yamlData)
	if err != nil {
		t.Fatalf("DecodeRuleBundle: %v", err)
	}
	if len(bundle.Rules) != 1 || !bundle.Rules[0].HasExplicitPriority() || bundle.Rules[0].Priority != 71 {
		t.Fatalf("priority information was not preserved: %+v", bundle.Rules)
	}
	engine := NewEngine()
	if err := engine.ReplaceRules(bundle, LoadOptions{}); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}
	detection := engine.Detect(map[string]string{"Method": "GET", "Path": "/decoded"})
	if !detection.Matched || detection.RuleID != "decoded-rule" || detection.Title != "Decoded rule" || !reflect.DeepEqual(detection.Tags, []string{"type.multi-shape"}) {
		t.Fatalf("unexpected public detection result: %+v", detection)
	}

	jsonBundle, err := DecodeRuleBundle([]byte(`{"id":"json-rule","enabled":true,"groups":[{"logic":"OR","rules":{"Field":{"type":"exists"}}}]}`))
	if err != nil || len(jsonBundle.Rules) != 1 || jsonBundle.Rules[0].Groups[0].Logic != GroupLogicOR {
		t.Fatalf("decode JSON rule: bundle=%+v err=%v", jsonBundle, err)
	}

	invalid := []struct {
		name string
		data string
		want string
	}{
		{name: "old candidates", data: "id: old\nenabled: true\ncandidates: []\n", want: "field candidates not found"},
		{name: "response field", data: "id: response\nenabled: true\ndeception_response:\n  status: 200\nrules:\n  Path:\n    type: string\n    data: [/]\n", want: "field deception_response not found"},
		{name: "action field", data: "id: action\nenabled: true\naction: block\nrules:\n  Path:\n    type: string\n    data: [/]\n", want: "field action not found"},
		{name: "route field", data: "id: route\nenabled: true\nroute: decoy\nrules:\n  Path:\n    type: string\n    data: [/]\n", want: "field route not found"},
		{name: "group rules type path", data: "id: bad-rules\nenabled: true\ngroups:\n  - logic: AND\n    rules: []\n", want: "groups[0].rules"},
		{name: "group data type path", data: "id: bad-data\nenabled: true\ngroups:\n  - logic: AND\n    rules:\n      Path:\n        type: string\n        data: /\n", want: "groups[0].rules.Path.data"},
		{name: "bundle group rules type path", data: "rules:\n  - id: bad-rules\n    enabled: true\n    groups:\n      - logic: AND\n        rules: []\n", want: "rules[0].groups[0].rules"},
		{name: "empty group path", data: "id: empty\nenabled: true\ngroups:\n  - logic: AND\n    rules: {}\n", want: "groups[0].rules is required"},
		{name: "bundle group path", data: "rules:\n  - id: empty\n    enabled: true\n    groups:\n      - logic: AND\n        rules: {}\n", want: "rules[0]: groups[0].rules is required"},
		{name: "boolean logic", data: "id: boolean\nenabled: true\ngroups:\n  - logic: true\n    rules:\n      Path:\n        type: string\n        data: [/]\n", want: `groups[0].logic must be "AND" or "OR"`},
		{name: "multiple documents", data: "id: first\nenabled: true\nrules:\n  Path:\n    type: string\n    data: [/]\n---\nid: second\nenabled: true\nrules:\n  Path:\n    type: string\n    data: [/]\n", want: "multiple YAML documents are not supported"},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			_, err := DecodeRuleBundle([]byte(test.data))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected error containing %q, got %v", test.want, err)
			}
		})
	}
}

func TestDetectionOnlyPublicModels(t *testing.T) {
	for _, model := range []reflect.Type{reflect.TypeOf(ThreatRule{}), reflect.TypeOf(RuleGroup{}), reflect.TypeOf(DetectionResult{}), reflect.TypeOf(Engine{})} {
		for _, forbidden := range []string{"DeceptionResponse", "Response", "Route", "Action"} {
			if _, ok := model.FieldByName(forbidden); ok {
				t.Fatalf("%s unexpectedly exposes %s", model.Name(), forbidden)
			}
		}
	}
	data, err := json.Marshal(DetectionResult{Matched: true, RuleID: "rule"})
	if err != nil {
		t.Fatalf("marshal DetectionResult: %v", err)
	}
	for _, forbidden := range []string{"response", "route", "action"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("DetectionResult contains forbidden field %q: %s", forbidden, data)
		}
	}
}
