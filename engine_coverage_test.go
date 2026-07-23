package fireeye

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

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

func TestHTTPParsersCoverRequestAndResponsePaths(t *testing.T) {
	rawRequest := "POST /submit?x=1 HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\na=b&c=d"
	requestMap, err := RawHTTPToMap(rawRequest)
	if err != nil {
		t.Fatalf("FAILED: RawHTTPToMap: %v", err)
	}
	if requestMap["Method"] != "POST" || requestMap["Path"] != "/submit" || requestMap["RawQuery"] != "x=1" {
		t.Fatalf("FAILED: unexpected request map: %+v", requestMap)
	}
	if requestMap["Host"] != "example.com" || requestMap["Form-a"] != "b" || requestMap["RequestBody"] != "a=b&c=d" {
		t.Fatalf("FAILED: expected host, form, and body fields: %+v", requestMap)
	}

	var response ResponseParser
	if err := response.ContentParse("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><title>Hello</title></html>"); err != nil {
		t.Fatalf("FAILED: response ContentParse: %v", err)
	}
	if response.StatusCode != http.StatusOK || response.Title != "Hello" {
		t.Fatalf("FAILED: unexpected response parse result: %+v", response)
	}

	dir := t.TempDir()
	responsePath := filepath.Join(dir, "response.txt")
	if err := os.WriteFile(responsePath, []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<link href=\"/a.css\"><script src=\"/app.js\"></script>"), 0644); err != nil {
		t.Fatalf("FAILED: write response fixture: %v", err)
	}
	var fileResponse ResponseParser
	if err := fileResponse.FileParse(responsePath); err != nil {
		t.Fatalf("FAILED: response FileParse: %v", err)
	}
	if fileResponse.StatusCode != http.StatusOK {
		t.Fatalf("FAILED: expected status 200, got %d", fileResponse.StatusCode)
	}
	t.Log("PASSED: HTTP request and response parsers cover map conversion and HTML parsing")
}

func TestEngineInspectionAndPrimaryFieldHelpers(t *testing.T) {
	engine := NewEngine()
	if caches := engine.GetPriorityRuleCaches(); len(caches) != 0 {
		t.Fatalf("FAILED: expected lazy priority caches on empty engine, got %d", len(caches))
	}

	engine.SetPrimaryFields([]string{"Path", "Agent"})
	engine.AddPrimaryField("Body")
	engine.AddPrimaryField("Body")
	if !engine.MovePrimaryField("Body", 0) {
		t.Fatalf("FAILED: expected MovePrimaryField to succeed")
	}
	if !engine.RemovePrimaryField("Agent") {
		t.Fatalf("FAILED: expected RemovePrimaryField to succeed")
	}
	if got := engine.GetPrimaryFields(); len(got) != 2 || got[0] != "Body" || got[1] != "Path" {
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

	if caches := engine.GetPriorityRuleCaches(); len(caches) != 1 || caches[0].GetPriority() != PriorityHigh || caches[0].GetRuleCache().Length() != 1 {
		t.Fatalf("FAILED: unexpected priority caches: %+v", caches)
	}
	if rule, hit := engine.MatchPool(map[string]string{"Path": "/admin"}, false); !hit || rule.ID != "inspect-rule" {
		t.Fatalf("FAILED: MatchPool miss, hit=%v rule=%+v", hit, rule)
	}
	if !strings.Contains(engine.DetectJSON(map[string]string{"Path": "/admin"}, false), "inspect-rule") {
		t.Fatalf("FAILED: DetectJSON did not include matched rule")
	}
	if !strings.Contains(engine.RulesJSON(), "inspect-rule") {
		t.Fatalf("FAILED: RulesJSON did not include rule")
	}
	if !strings.Contains(engine.FieldStatsJSON(), "Path") {
		t.Fatalf("FAILED: FieldStatsJSON did not include Path")
	}
	if fields := engine.GetFieldList(); len(fields) != 1 || fields[0].Field != "Path" {
		t.Fatalf("FAILED: GetFieldList mismatch: %+v", fields)
	}

	stats := engine.RuleTreeStats()
	if stats["rule_count"].(int) != 1 {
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

	if value, ok := config.GetPattern("TOKEN"); !ok || value != "secret" {
		t.Fatalf("FAILED: GetPattern mismatch")
	}
	if got := config.ResolveVariablesInSlice([]string{"${TOKEN}", "plain"}); got[0] != "secret" || got[1] != "plain" {
		t.Fatalf("FAILED: ResolveVariablesInSlice mismatch: %+v", got)
	}

	node := ExtractionNode{Field: "${FIELD}", Rules: []ExtractionRule{{Type: ExtractionRegexp, Expression: "${TOKEN}"}}}
	config.ResolveVariablesInExtractionNode(&node)
	if node.Field != "Body" || node.Rules[0].Expression != "secret" {
		t.Fatalf("FAILED: ResolveVariablesInExtractionNode mismatch: %+v", node)
	}

	resolvedRule, ok := config.ResolveRuleRef("rule_templates.contains_token")
	if !ok || resolvedRule.Values[0] != "secret" {
		t.Fatalf("FAILED: ResolveRuleRef mismatch: ok=%v rule=%+v", ok, resolvedRule)
	}
	resolvedNode, ok := config.ResolveExtractionRef("extraction_templates.extract_token")
	if !ok || resolvedNode.Field != "Body" || resolvedNode.Rules[0].Expression != `token=(secret)` {
		t.Fatalf("FAILED: ResolveExtractionRef mismatch: ok=%v node=%+v", ok, resolvedNode)
	}
	if _, ok := config.GetExtractionTemplate("extract_token"); !ok {
		t.Fatalf("FAILED: expected extraction template")
	}
	if len(config.ListRuleTemplates()) != 1 || len(config.ListExtractionTemplates()) != 1 {
		t.Fatalf("FAILED: expected template names")
	}
	t.Log("PASSED: global config helper coverage includes extraction templates")
}

func TestLoaderStatsAndRuleUtilityHelpers(t *testing.T) {
	if !IsRuleFile("demo.yml") || !IsRuleFile("demo.yaml") || IsRuleFile("demo.txt") {
		t.Fatalf("FAILED: IsRuleFile extension handling mismatch")
	}

	rule := ThreatRule{
		ID:       "utility-rule",
		Enabled:  true,
		Priority: PriorityMedium,
		Meta:     Meta{Title: "SQL Injection Probe"},
		Tags:     []string{"CVE-2026-0001", "sql"},
		Level:    "high",
		Rules: map[string]Rule{
			"Path": {Type: MatchContainsAll, Values: []any{"admin", "login"}},
		},
	}
	if !initializeRulePriorityAndEventType(&rule) {
		t.Fatalf("FAILED: expected priority or event type initialization")
	}
	if rule.Priority != PriorityHigh || rule.EventType != "SQL Injection" {
		t.Fatalf("FAILED: unexpected initialized rule: %+v", rule)
	}
	explicitPriorityRule := ThreatRule{
		ID:               "explicit-priority-rule",
		Enabled:          true,
		Priority:         PriorityLow,
		priorityExplicit: true,
		Tags:             []string{"CVE-2026-0002"},
		EventType:        "preset",
	}
	if initializeRulePriorityAndEventType(&explicitPriorityRule) {
		t.Fatalf("FAILED: explicit priority should not be auto-raised: %+v", explicitPriorityRule)
	}
	if explicitPriorityRule.Priority != PriorityLow {
		t.Fatalf("FAILED: expected explicit priority to stay %d, got %d", PriorityLow, explicitPriorityRule.Priority)
	}
	if !rule.MatchAnd(map[string]string{"Path": "/admin/login"}, false) {
		t.Fatalf("FAILED: expected MatchAnd contains_all rule to match")
	}
	if !strings.Contains(rule.Print(), "SQL Injection Probe") {
		t.Fatalf("FAILED: Print did not include rule title")
	}
	if !strings.Contains(rule.Results(map[string]string{"Path": "/admin/login"}, 5), "utility-rule") {
		t.Fatalf("FAILED: Results did not include rule id")
	}

	stats := NewFieldStats()
	stats.Analyze(map[string]ThreatRule{"utility-rule": rule})
	top := stats.TopN(5)
	if len(top) != 1 || top[0].Field != "Path" {
		t.Fatalf("FAILED: field stats mismatch: %+v", top)
	}

	var parsed DetectionResult
	if err := json.Unmarshal([]byte(rule.Results(map[string]string{"Path": "/admin/login"}, 5)), &parsed); err != nil {
		t.Fatalf("FAILED: Results JSON should unmarshal: %v", err)
	}
	if parsed.RuleID != "utility-rule" {
		t.Fatalf("FAILED: unexpected parsed result: %+v", parsed)
	}
	localized := ThreatRule{Meta: Meta{Title: "端口扫描探测"}, Tags: []string{"demo"}}
	if got := determineEventType(&localized); got != "Port Scanning" {
		t.Fatalf("FAILED: localized keyword event type mismatch: %q", got)
	}
	t.Log("PASSED: loader, match, stats, and rule utility helpers are covered")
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

func TestCacheAndWatcherHelperCoverage(t *testing.T) {
	cache := NewThreatRuleCache()
	cache.Set("rule", ThreatRule{
		ID:      "rule",
		Enabled: true,
		Rules: map[string]Rule{
			"Path": {Type: MatchContains, Values: []any{"hit"}},
		},
	})
	if got := cache.Length(); got != 0 {
		t.Fatalf("FAILED: Set should not alter explicit cache length, got %d", got)
	}
	if rule, hit := cache.Hit(map[string]string{"Path": "/hit"}, false); !hit || rule.ID != "rule" {
		t.Fatalf("FAILED: cache Hit mismatch, hit=%v rule=%+v", hit, rule)
	}

	clone := cache.Clone()
	if _, ok := clone.Get("rule"); !ok {
		t.Fatalf("FAILED: cloned cache should contain rule")
	}

	engine := NewEngine()
	engine.SetWatcherSensitivity(true)
	if engine.IsWatcherEnabled() {
		t.Fatalf("FAILED: watcher should not be enabled before StartRuleWatcher")
	}
	t.Log("PASSED: cache and watcher helper paths are covered")
}
