package fireeye

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestExtractionHelpersCoverSupportedTypes(t *testing.T) {
	if got := applyBase64Extraction("aGVsbG8="); !got.Success || got.Value != "hello" {
		t.Fatalf("FAILED: base64 extraction mismatch: %+v", got)
	}
	if got := applyURLDecodeExtraction("a%2Fb+c"); !got.Success || got.Value != "a/b c" {
		t.Fatalf("FAILED: URL decode extraction mismatch: %+v", got)
	}
	if got := applyGJSONExtraction(`{"items":[{"name":"alpha"}],"ok":true}`, "items[0].name"); !got.Success || got.Value != "alpha" {
		t.Fatalf("FAILED: GJSON extraction mismatch: %+v", got)
	}
	if got := applyRegexpExtraction("token=abc123", `token=([a-z0-9]+)`); !got.Success || got.Value != "abc123" {
		t.Fatalf("FAILED: regexp extraction mismatch: %+v", got)
	}

	flow := []ExtractionRule{
		{Type: ExtractionURLDecode},
		{Type: ExtractionRegexp, Expression: `id=([0-9]+)`},
	}
	if got := applyExtractionRules("id%3D123", flow); !got.Success || got.Value != "123" {
		t.Fatalf("FAILED: extraction flow mismatch: %+v", got)
	}

	if got := valueExtractionHandle("aGVsbG8=", []ExtractionRule{{Type: ExtractionBase64Decode}}); got != "hello" {
		t.Fatalf("FAILED: value extraction mismatch: %q", got)
	}
	if got := getValueFromFields(map[string]string{"B": "bee"}, "A|B"); got != "bee" {
		t.Fatalf("FAILED: compound field lookup mismatch: %q", got)
	}

	extracted := extractionHandle(map[string]string{"Body": `{"token":"secret"}`}, map[string]ExtractionNode{
		"": {Field: "Body"},
		"token": {
			Field: "Missing|Body",
			Rules: []ExtractionRule{{Type: ExtractionGJSON, Expression: "token"}},
		},
	})
	if extracted["token"] != "secret" {
		t.Fatalf("FAILED: compound extraction mismatch: %+v", extracted)
	}
	t.Log("PASSED: extraction helpers cover all supported extraction types")
}

func TestEngineInspectionAndPrimaryFieldHelpers(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{" Body ", "Path", "Body", ""})
	if got := engine.PrimaryFields(); len(got) != 2 || got[0] != "Body" || got[1] != "Path" {
		t.Fatalf("FAILED: unexpected primary fields: %+v", got)
	}

	if err := engine.UpsertRule(ThreatRule{
		ID:         "inspect-rule",
		Enabled:    true,
		RequireAll: false,
		Priority:   PriorityHigh,
		Meta:       Meta{Title: "inspect"},
		Rules: map[string]Rule{
			"Path": {Type: MatchContains, Values: []any{"/admin"}},
		},
	}, LoadOptions{}); err != nil {
		t.Fatalf("FAILED: UpsertRule: %v", err)
	}

	if !strings.Contains(engine.Detect(map[string]string{"Path": "/admin"}).JSON(), "inspect-rule") {
		t.Fatalf("FAILED: detection JSON did not include matched rule")
	}

	stats := engine.IndexStats()
	if stats.RuleCount != 1 {
		t.Fatalf("FAILED: expected one rule in tree stats: %+v", stats)
	}
	t.Log("PASSED: engine inspection helpers and lazy priority caches are covered")
}

func TestGlobalConfigHelpersAndRuleReferences(t *testing.T) {
	config := &GlobalConfig{
		Version:  "1.0",
		Patterns: map[string]string{"TOKEN": "secret", "FIELD": "Body"},
		RuleTemplates: map[string]Rule{
			"contains_token": {Type: MatchContains, Values: []any{"${TOKEN}"}},
		},
		ExtractionTemplates: map[string]ExtractionNode{
			"extract_token": {
				Field: "${FIELD}",
				Rules: []ExtractionRule{{Type: ExtractionRegexp, Expression: `token=(${TOKEN})`}},
			},
		},
	}

	if got := config.resolveVariablesInSlice([]string{"${TOKEN}", "plain"}); got[0] != "secret" || got[1] != "plain" {
		t.Fatalf("FAILED: resolveVariablesInSlice mismatch: %+v", got)
	}

	node := ExtractionNode{Field: "${FIELD}", Rules: []ExtractionRule{{Type: ExtractionRegexp, Expression: "${TOKEN}"}}}
	config.resolveVariablesInExtractionNode(&node)
	if node.Field != "Body" || node.Rules[0].Expression != "secret" {
		t.Fatalf("FAILED: ResolveVariablesInExtractionNode mismatch: %+v", node)
	}

	resolvedRule, ok := config.resolveRuleRef("rule_templates.contains_token")
	if !ok || resolvedRule.Values[0] != "secret" {
		t.Fatalf("FAILED: ResolveRuleRef mismatch: ok=%v rule=%+v", ok, resolvedRule)
	}
	resolvedNode, ok := config.resolveExtractionRef("extraction_templates.extract_token")
	if !ok || resolvedNode.Field != "Body" || resolvedNode.Rules[0].Expression != `token=(secret)` {
		t.Fatalf("FAILED: ResolveExtractionRef mismatch: ok=%v node=%+v", ok, resolvedNode)
	}
	t.Log("PASSED: global config helper coverage includes extraction templates")
}

func TestRulePriorityPreparation(t *testing.T) {
	rule := ThreatRule{
		ID:       "utility-rule",
		Enabled:  true,
		Priority: 0,
		Meta:     Meta{Title: "SQL Injection Probe"},
		Tags:     []string{"CVE-2026-0001", "sql"},
		Level:    "high",
		Rules: map[string]Rule{
			"Path": {Type: MatchContainsAll, Values: []any{"admin", "login"}},
		},
	}
	prepared, err := prepareRuleDefinition(rule, nil)
	if err != nil {
		t.Fatalf("FAILED: prepareRuleDefinition: %v", err)
	}
	if prepared.Priority != PriorityMedium || prepared.EventType != "" {
		t.Fatalf("FAILED: preparation applied hidden classification policy: %+v", prepared)
	}
	if !prepared.match(map[string]string{"Path": "/admin/login"}, false) {
		t.Fatalf("FAILED: expected contains_all rule to match")
	}

	result := prepared.buildDetectionResult(map[string]string{"Path": "/admin/login"}, 5, 1)
	var parsed DetectionResult
	if err := json.Unmarshal([]byte(result.JSON()), &parsed); err != nil {
		t.Fatalf("FAILED: DetectionResult JSON should unmarshal: %v", err)
	}
	if parsed.RuleID != "utility-rule" {
		t.Fatalf("FAILED: unexpected parsed result: %+v", parsed)
	}
	invalid := rule
	invalid.Priority = PriorityHighest + 1
	if _, err := prepareRuleDefinition(invalid, nil); err == nil {
		t.Fatalf("FAILED: expected out-of-range priority to fail")
	}
	t.Log("PASSED: priority defaults and validation are explicit")
}

func TestRegexTimeoutAndCacheKeyHashShape(t *testing.T) {
	re, err := compileRegexPattern("^/admin")
	if err != nil {
		t.Fatalf("FAILED: compileRegexPattern: %v", err)
	}
	if re.MatchTimeout != RegexMatchTimeout || re.MatchTimeout <= 0 || re.MatchTimeout == time.Duration(1<<63-1) {
		t.Fatalf("FAILED: expected finite regex timeout, got %v", re.MatchTimeout)
	}

	key := generateCacheKey(map[string]string{"a": "b;c=d"}, true)
	if len(key) != 64 {
		t.Fatalf("FAILED: expected sha256 hex cache key length 64, got %d (%q)", len(key), key)
	}
	if key == generateCacheKey(map[string]string{"a": "b", "c": "d"}, true) {
		t.Fatalf("FAILED: expected distinct hash keys for distinct events")
	}
	t.Log("PASSED: regex timeout and hashed cache key shape are covered")
}

func TestCacheHelperCoverage(t *testing.T) {
	cache := newRuleCache()
	cache.Add("rule", ThreatRule{
		ID:      "rule",
		Enabled: true,
		Rules: map[string]Rule{
			"Path": {Type: MatchContains, Values: []any{"hit"}},
		},
	})
	if got := cache.Length(); got != 1 {
		t.Fatalf("FAILED: Add should count a unique key, got %d", got)
	}

	clone := cache.Clone()
	if _, ok := clone.Get("rule"); !ok {
		t.Fatalf("FAILED: cloned cache should contain rule")
	}
	t.Log("PASSED: cache helper paths are covered")
}
