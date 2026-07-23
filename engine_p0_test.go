package fireeye

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func writeTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	filePath := filepath.Join(dir, name)
	if err := os.WriteFile(filePath, []byte(content), 0644); err != nil {
		t.Fatalf("FAILED: write %s: %v", filePath, err)
	}
	return filePath
}

func newLoadedEngine(t *testing.T, dir string) *Engine {
	t.Helper()
	engine := NewEngine()
	if err := engine.SetRuleDirectory(dir); err != nil {
		t.Fatalf("FAILED: SetRuleDirectory: %v", err)
	}
	if err := engine.LoadRules(false); err != nil {
		t.Fatalf("FAILED: LoadRules: %v", err)
	}
	engine.InitRuleTree()
	return engine
}

func TestTreeMatchPrimaryFieldContainsRule(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "contains.yml", `id: contains-primary
meta:
  title: "contains primary"
  author: "test"
  description: "test"
enabled: true
and: false
priority: 50
rules:
  Path:
    type: contains
    data: ["admin"]
`)

	engine := newLoadedEngine(t, dir)
	rule, hit, attempts := engine.TreeMatch(map[string]string{"Path": "/foo/admin/panel"}, false)
	if !hit {
		t.Fatalf("FAILED: expected contains rule to hit")
	}
	if rule.ID != "contains-primary" {
		t.Fatalf("FAILED: unexpected rule id %q", rule.ID)
	}
	if attempts == 0 {
		t.Fatalf("FAILED: expected tree matcher to try at least one rule")
	}
	t.Log("PASSED: contains rule on primary field matches through tree candidates")
}

func TestTreeMatchPrimaryFieldRegexpRule(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "regexp.yml", `id: regexp-primary
meta:
  title: "regexp primary"
  author: "test"
  description: "test"
enabled: true
and: false
priority: 50
rules:
  Path:
    type: regexp
    data: ["/admin/[0-9]+"]
`)

	engine := newLoadedEngine(t, dir)
	rule, hit, _ := engine.TreeMatch(map[string]string{"Path": "/admin/123"}, false)
	if !hit {
		t.Fatalf("FAILED: expected regexp rule to hit")
	}
	if rule.ID != "regexp-primary" {
		t.Fatalf("FAILED: unexpected rule id %q", rule.ID)
	}
	t.Log("PASSED: regexp rule on primary field matches through tree regex index")
}

func TestLoadRulesResolvesGlobalRegexRef(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "_global_patterns.yaml", `version: "1.0"
patterns:
  ADMIN_RE: "/admin/[0-9]+"
rule_templates:
  admin_probe:
    type: regexp
    data:
      - "${ADMIN_RE}"
`)
	writeTestFile(t, dir, "ref-rule.yml", `id: global-ref-regexp
meta:
  title: "global ref regexp"
  author: "test"
  description: "test"
enabled: true
and: false
priority: 50
rules:
  Path:
    $ref: rule_templates.admin_probe
`)

	engine := newLoadedEngine(t, dir)
	rule, hit, _ := engine.TreeMatch(map[string]string{"Path": "/admin/456"}, false)
	if !hit {
		t.Fatalf("FAILED: expected global regex ref rule to hit")
	}
	if rule.ID != "global-ref-regexp" {
		t.Fatalf("FAILED: unexpected rule id %q", rule.ID)
	}
	t.Log("PASSED: LoadRules resolves global variables and rule template refs before regex validation")
}

func TestReloadAllRulesRefreshesGlobalConfig(t *testing.T) {
	dir := t.TempDir()
	globalPath := writeTestFile(t, dir, "_global_patterns.yaml", `version: "1.0"
patterns:
  ADMIN_RE: "/admin/[0-9]+"
rule_templates:
  admin_probe:
    type: regexp
    data:
      - "${ADMIN_RE}"
`)
	writeTestFile(t, dir, "ref-rule.yml", `id: reload-global-ref
meta:
  title: "reload global ref"
  author: "test"
  description: "test"
enabled: true
and: false
priority: 50
rules:
  Path:
    $ref: rule_templates.admin_probe
`)

	engine := newLoadedEngine(t, dir)
	if _, hit, _ := engine.TreeMatch(map[string]string{"Path": "/admin/321"}, false); !hit {
		t.Fatalf("FAILED: expected pre-reload rule to match")
	}

	writeTestFile(t, dir, filepath.Base(globalPath), `version: "1.0"
patterns:
  ADMIN_RE: "/console/[0-9]+"
rule_templates:
  admin_probe:
    type: regexp
    data:
      - "${ADMIN_RE}"
`)

	if err := engine.reloadAllRules(); err != nil {
		t.Fatalf("FAILED: reloadAllRules: %v", err)
	}

	if _, hit, _ := engine.TreeMatch(map[string]string{"Path": "/admin/321"}, false); hit {
		t.Fatalf("FAILED: expected old global pattern to stop matching after reload")
	}
	rule, hit, _ := engine.TreeMatch(map[string]string{"Path": "/console/321"}, false)
	if !hit || rule.ID != "reload-global-ref" {
		t.Fatalf("FAILED: expected reloaded global pattern to match, hit=%v id=%q", hit, rule.ID)
	}
	t.Log("PASSED: reloadAllRules refreshes global config and rebuilds regex candidates")
}

func TestWatcherCreateUsesGlobalResolution(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "_global_patterns.yaml", `version: "1.0"
patterns:
  ADMIN_RE: "/portal/[0-9]+"
rule_templates:
  admin_probe:
    type: regexp
    data:
      - "${ADMIN_RE}"
`)

	engine := newLoadedEngine(t, dir)
	ruleFile := writeTestFile(t, dir, "watch-create.yml", `id: watcher-create-ref
meta:
  title: "watcher create ref"
  author: "test"
  description: "test"
enabled: true
and: false
priority: 50
rules:
  Path:
    $ref: rule_templates.admin_probe
`)

	engine.handleRuleFileCreate(ruleFile)
	rule, hit, _ := engine.TreeMatch(map[string]string{"Path": "/portal/789"}, false)
	if !hit || rule.ID != "watcher-create-ref" {
		t.Fatalf("FAILED: expected watcher create path to resolve globals, hit=%v id=%q", hit, rule.ID)
	}
	t.Log("PASSED: watcher create path reuses the same global-resolution pipeline")
}

func TestLoadRulesSupportsRulePackageFiles(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "package.yml", `rules:
  - id: package-one
    meta:
      title: "package one"
      author: "test"
      description: "test"
    enabled: true
    and: false
    priority: 50
    rules:
      Path:
        type: string
        data: ["/one"]
  - id: package-two
    meta:
      title: "package two"
      author: "test"
      description: "test"
    enabled: true
    and: false
    priority: 60
    rules:
      Path:
        type: string
        data: ["/two"]
`)

	engine := newLoadedEngine(t, dir)
	for path, wantID := range map[string]string{
		"/one": "package-one",
		"/two": "package-two",
	} {
		rule, hit, _ := engine.TreeMatch(map[string]string{"Path": path}, false)
		if !hit || rule.ID != wantID {
			t.Fatalf("FAILED: expected package rule %s to match %s, hit=%v id=%q", wantID, path, hit, rule.ID)
		}
		if rule.Source != filepath.Join(dir, "package.yml") {
			t.Fatalf("FAILED: expected package rule source to be the package file, got %q", rule.Source)
		}
	}

	bundle, err := LoadRawRuleFileBundle(filepath.Join(dir, "package.yml"))
	if err != nil {
		t.Fatalf("FAILED: LoadRawRuleFileBundle: %v", err)
	}
	if len(bundle.Rules) != 2 {
		t.Fatalf("FAILED: expected two raw rules in package, got %d", len(bundle.Rules))
	}
	if _, err := LoadRawRuleFile(filepath.Join(dir, "package.yml")); err == nil || !strings.Contains(err.Error(), "LoadRawRuleFileBundle") {
		t.Fatalf("FAILED: expected single-rule API to reject multi-rule package, got %v", err)
	}
	t.Log("PASSED: LoadRules expands package files while preserving legacy single-rule API boundaries")
}

func TestWatcherUpdateReplacesAllRulesFromPackageFile(t *testing.T) {
	dir := t.TempDir()
	engine := newLoadedEngine(t, dir)
	packagePath := writeTestFile(t, dir, "watch-package.yml", `rules:
  - id: watch-package-one
    meta:
      title: "watch package one"
      author: "test"
      description: "test"
    enabled: true
    and: false
    priority: 50
    rules:
      Path:
        type: string
        data: ["/old-one"]
  - id: watch-package-two
    meta:
      title: "watch package two"
      author: "test"
      description: "test"
    enabled: true
    and: false
    priority: 50
    rules:
      Path:
        type: string
        data: ["/old-two"]
`)
	engine.handleRuleFileCreate(packagePath)
	if rule, hit, _ := engine.TreeMatch(map[string]string{"Path": "/old-two"}, false); !hit || rule.ID != "watch-package-two" {
		t.Fatalf("FAILED: expected package create to load second rule, hit=%v id=%q", hit, rule.ID)
	}

	writeTestFile(t, dir, "watch-package.yml", `rules:
  - id: watch-package-one
    meta:
      title: "watch package one updated"
      author: "test"
      description: "test"
    enabled: true
    and: false
    priority: 50
    rules:
      Path:
        type: string
        data: ["/new-one"]
`)
	engine.handleRuleFileUpdate(packagePath)

	if rule, hit, _ := engine.TreeMatch(map[string]string{"Path": "/old-two"}, false); hit {
		t.Fatalf("FAILED: expected stale package rule to be removed, got id=%q", rule.ID)
	}
	rule, hit, _ := engine.TreeMatch(map[string]string{"Path": "/new-one"}, false)
	if !hit || rule.ID != "watch-package-one" {
		t.Fatalf("FAILED: expected updated package rule to match, hit=%v id=%q", hit, rule.ID)
	}
	t.Log("PASSED: watcher update replaces all rules that came from the package file")
}

func TestTreeMatchCacheSeparatesSensitivity(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "sensitivity.yml", `id: sensitivity-cache
meta:
  title: "sensitivity cache"
  author: "test"
  description: "test"
enabled: true
and: false
priority: 50
rules:
  Path:
    sensitivity: true
    type: contains
    data: ["abc"]
`)

	engine := newLoadedEngine(t, dir)
	event := map[string]string{"Path": "/not-match"}

	rule, hit, _ := engine.TreeMatch(event, true)
	if !hit || rule.ID != "sensitivity-cache" {
		t.Fatalf("FAILED: expected sensitivity=true path to hit, hit=%v id=%q", hit, rule.ID)
	}

	rule, hit, _ = engine.TreeMatch(event, false)
	if hit {
		t.Fatalf("FAILED: expected sensitivity=false path not to reuse cached sensitivity hit, got id=%q", rule.ID)
	}

	t.Log("PASSED: ruleCache isolates sensitivity=true and sensitivity=false entries")
}

func TestTreeMatchCacheIsBounded(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "bounded.yml", `id: bounded-cache
meta:
  title: "bounded cache"
  author: "test"
  description: "test"
enabled: true
and: false
priority: 50
rules:
  CustomField:
    type: contains
    data: ["token-"]
`)

	engine := newLoadedEngine(t, dir)
	firstEvent := map[string]string{"CustomField": "token-0"}
	firstKey := generateCacheKey(firstEvent, false)

	for i := 0; i < defaultMatchResultCacheSize+128; i++ {
		event := map[string]string{"CustomField": fmt.Sprintf("token-%d", i)}
		rule, hit, _ := engine.TreeMatch(event, false)
		if !hit || rule.ID != "bounded-cache" {
			t.Fatalf("FAILED: expected bounded cache rule to hit for event %d, hit=%v id=%q", i, hit, rule.ID)
		}
	}

	tree := engine.GetRuleTree()
	if tree == nil {
		t.Fatalf("FAILED: expected rule tree snapshot to be initialized")
	}

	if size := tree.ruleCache.Len(); size > defaultMatchResultCacheSize {
		t.Fatalf("FAILED: cache size exceeded limit, got=%d max=%d", size, defaultMatchResultCacheSize)
	}

	if _, found := tree.ruleCache.Get(firstKey); found {
		t.Fatalf("FAILED: expected oldest cache entry to be evicted when cache reaches limit")
	}

	t.Log("PASSED: ruleCache is bounded and evicts old entries")
}

func TestUpdateHitCountIsAtomic(t *testing.T) {
	tree := NewRuleTree()
	const workers = 32
	const loopsPerWorker = 200

	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < loopsPerWorker; i++ {
				tree.updateHitCount("atomic-rule")
			}
		}()
	}
	wg.Wait()

	want := int64(workers * loopsPerWorker)
	got := ruleHotness(tree.hitCounter, "atomic-rule")
	if got != want {
		t.Fatalf("FAILED: atomic hit count mismatch, want=%d got=%d", want, got)
	}

	t.Log("PASSED: updateHitCount is atomic under concurrent increments")
}

func TestEngineCheckReturnsStructuredResult(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "structured.yml", `id: structured-result
meta:
  title: "structured result"
  author: "test"
  description: "structured"
  references: ["https://example.com/rule"]
enabled: true
and: false
priority: 50
level: high
event_type: Test Event
tags: ["demo"]
rules:
  Path:
    type: contains
    data: ["/admin"]
extraction:
  payload:
    field: Path
    rules:
      - type: regexp
        data: "/(admin.*)$"
`)

	engine := newLoadedEngine(t, dir)
	result := engine.Detect(map[string]string{"Path": "/portal/admin-console"}, false)
	if !result.Matched {
		t.Fatalf("FAILED: expected structured result to indicate a match")
	}
	if result.RuleID != "structured-result" {
		t.Fatalf("FAILED: unexpected rule id %q", result.RuleID)
	}
	if result.AttemptedRules == 0 {
		t.Fatalf("FAILED: expected attempted_rules > 0")
	}
	if result.ProcessingTimeUs < 0 {
		t.Fatalf("FAILED: expected non-negative processing_time_us")
	}
	if result.ExtractedFields["payload"] == "" {
		t.Fatalf("FAILED: expected extracted_fields to be present")
	}
	jsonResult := result.JSON()
	if !strings.Contains(jsonResult, "\"matched\": true") && !strings.Contains(jsonResult, "\"matched\":true") {
		t.Fatalf("FAILED: expected JSON output to include matched=true, got=%s", jsonResult)
	}
	if result.Event != nil {
		t.Fatalf("FAILED: expected unmatched raw event payload to stay omitted from structured result")
	}

	t.Log("PASSED: Engine.Check returns structured result and JSON serialization stays available")
}

func TestAddThreatRuleRejectsDuplicateIDsAcrossPriorities(t *testing.T) {
	engine := NewEngine()
	rules := map[string]Rule{"Path": {Type: MatchString, Values: []any{"/duplicate"}}}
	if err := engine.AddThreatRule(ThreatRule{ID: "dup-id", Enabled: true, Priority: PriorityLow, Rules: rules}); err != nil {
		t.Fatalf("FAILED: first AddThreatRule returned error: %v", err)
	}
	if err := engine.AddThreatRule(ThreatRule{ID: "dup-id", Enabled: true, Priority: PriorityHigh, Rules: rules}); err == nil {
		t.Fatalf("FAILED: expected duplicate rule id across priorities to be rejected")
	}
	t.Log("PASSED: rule_id uniqueness is enforced across all priority buckets")
}

func TestLoadRuleFileDoesNotRewriteRuleFile(t *testing.T) {
	dir := t.TempDir()
	path := writeTestFile(t, dir, "pure-read.yml", `id: pure-read
meta:
  title: "pure read"
  author: "test"
  description: "test"
enabled: true
and: false
priority: 50
rules:
  Path:
    type: contains
    data: ["/demo"]
`)

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("FAILED: pre-read file read: %v", err)
	}
	if _, err := LoadRuleFile(path); err != nil {
		t.Fatalf("FAILED: LoadRuleFile returned error: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("FAILED: post-read file read: %v", err)
	}
	if string(before) != string(after) {
		t.Fatalf("FAILED: expected LoadRuleFile to be pure read and not rewrite the rule file")
	}
	t.Log("PASSED: LoadRuleFile no longer rewrites source files")
}

func TestRequestParserReadReturnsExplicitErrors(t *testing.T) {
	rp := &RequestParser{}
	req := &http.Request{Method: "GET", RequestURI: "%zz", Header: make(http.Header)}
	if err := rp.read(req); err == nil {
		t.Fatalf("FAILED: expected invalid request URI to return an error")
	}
	t.Log("PASSED: request parsing surfaces URI errors instead of swallowing them")
}

func TestGetRuleTreeReturnsSnapshot(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "snapshot.yml", `id: snapshot-rule
meta:
  title: "snapshot rule"
  author: "test"
  description: "test"
enabled: true
and: false
priority: 50
rules:
  CustomField:
    type: contains
    data: ["snap-"]
`)

	engine := newLoadedEngine(t, dir)
	snapshot := engine.GetRuleTree()
	if snapshot == nil {
		t.Fatalf("FAILED: expected rule tree snapshot")
	}
	for i := 0; i < 4; i++ {
		_, _, _ = engine.TreeMatch(map[string]string{"CustomField": fmt.Sprintf("snap-%d", i)}, false)
	}
	if snapshot.ruleCache.Len() != 0 {
		t.Fatalf("FAILED: expected old snapshot cache to remain unchanged after new matches")
	}
	live := engine.GetRuleTree()
	if live.ruleCache.Len() == 0 {
		t.Fatalf("FAILED: expected fresh snapshot to reflect current cache state")
	}
	t.Log("PASSED: GetRuleTree returns an inspection snapshot, not the live mutable tree")
}

type staticRuleProvider struct {
	bundle *RuleBundle
	err    error
}

func (p staticRuleProvider) Load(ctx context.Context) (*RuleBundle, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.bundle, nil
}

func TestLoadFromProviderSupportsCallerManagedBundle(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path"})

	bundle := &RuleBundle{
		GlobalConfig: &GlobalConfig{
			Version:  "1.0",
			Patterns: map[string]string{"ADMIN_RE": "/console/[0-9]+"},
			RuleTemplates: map[string]Rule{
				"admin_probe": {
					Type:   MatchRegexp,
					Values: []any{"${ADMIN_RE}"},
				},
			},
			ExtractionTemplates: map[string]ExtractionNode{},
		},
		Rules: []ThreatRule{{
			ID:         "provider-managed-rule",
			Enabled:    true,
			RequireAll: false,
			Priority:   50,
			Rules: map[string]Rule{
				"Path": {Ref: "rule_templates.admin_probe"},
			},
		}},
	}

	if err := engine.LoadFromProvider(context.Background(), staticRuleProvider{bundle: bundle}, LoadOptions{}); err != nil {
		t.Fatalf("FAILED: LoadFromProvider: %v", err)
	}

	rule, hit, _ := engine.TreeMatch(map[string]string{"Path": "/console/321"}, false)
	if !hit || rule.ID != "provider-managed-rule" {
		t.Fatalf("FAILED: expected provider-managed rule to match, hit=%v id=%q", hit, rule.ID)
	}
	t.Log("PASSED: LoadFromProvider allows caller-managed rule bundles")
}

func TestUpsertRuleUsesCurrentGlobalConfigAndRebuildsTree(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path"})
	engine.SetGlobalConfig(&GlobalConfig{
		Version:  "1.0",
		Patterns: map[string]string{"PORTAL_RE": "/portal/[0-9]+"},
		RuleTemplates: map[string]Rule{
			"portal_probe": {
				Type:   MatchRegexp,
				Values: []any{"${PORTAL_RE}"},
			},
		},
		ExtractionTemplates: map[string]ExtractionNode{},
	})

	if err := engine.UpsertRule(ThreatRule{
		ID:         "upsert-managed-rule",
		Enabled:    true,
		RequireAll: false,
		Priority:   50,
		Rules: map[string]Rule{
			"Path": {Ref: "rule_templates.portal_probe"},
		},
	}, LoadOptions{}); err != nil {
		t.Fatalf("FAILED: UpsertRule: %v", err)
	}

	rule, hit, _ := engine.TreeMatch(map[string]string{"Path": "/portal/789"}, false)
	if !hit || rule.ID != "upsert-managed-rule" {
		t.Fatalf("FAILED: expected upserted rule to match, hit=%v id=%q", hit, rule.ID)
	}
	t.Log("PASSED: UpsertRule reuses global resolution and rebuilds the tree")
}

func TestRemoveRuleDeletesLiveRuleAndRebuildsTree(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path"})

	if err := engine.UpsertRule(ThreatRule{
		ID:         "remove-managed-rule",
		Enabled:    true,
		RequireAll: false,
		Priority:   50,
		Rules: map[string]Rule{
			"Path": {
				Type:   MatchContains,
				Values: []any{"remove-me"},
			},
		},
	}, LoadOptions{}); err != nil {
		t.Fatalf("FAILED: UpsertRule before RemoveRule: %v", err)
	}

	if !engine.RemoveRule("remove-managed-rule") {
		t.Fatalf("FAILED: expected RemoveRule to delete existing rule")
	}
	if _, hit, _ := engine.TreeMatch(map[string]string{"Path": "/remove-me"}, false); hit {
		t.Fatalf("FAILED: expected removed rule to stop matching")
	}
	t.Log("PASSED: RemoveRule updates the live rule set and rule tree")
}

func TestThreatRuleCacheAddDuplicateKeepsLength(t *testing.T) {
	cache := NewThreatRuleCache()
	cache.Add("duplicate", ThreatRule{ID: "duplicate", Priority: PriorityLow})
	cache.Add("duplicate", ThreatRule{ID: "duplicate", Priority: PriorityHigh})

	if got := cache.Length(); got != 1 {
		t.Fatalf("FAILED: expected duplicate Add to keep length at 1, got=%d", got)
	}
	rule, ok := cache.Get("duplicate")
	if !ok || rule.Priority != PriorityHigh {
		t.Fatalf("FAILED: expected duplicate Add to update stored rule, ok=%v rule=%+v", ok, rule)
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(priority Priority) {
			defer wg.Done()
			cache.Add("duplicate", ThreatRule{ID: "duplicate", Priority: priority})
		}(Priority(i%int(PriorityHighest) + 1))
	}
	wg.Wait()
	if got := cache.Length(); got != 1 {
		t.Fatalf("FAILED: expected concurrent duplicate Add to keep length at 1, got=%d", got)
	}
	t.Log("PASSED: ThreatRuleCache length tracks unique keys")
}

func TestGlobalConfigAccessorsReturnSnapshots(t *testing.T) {
	config := &GlobalConfig{
		Version:  "1.0",
		Patterns: map[string]string{"A": "alpha"},
		RuleTemplates: map[string]Rule{
			"contains_alpha": {
				Type:   MatchContains,
				Values: []any{"alpha"},
			},
		},
		ExtractionTemplates: map[string]ExtractionNode{
			"extract_alpha": {
				Field: "Path",
				Rules: []ExtractionRule{{
					Type:       ExtractionRegexp,
					Expression: "(alpha)",
				}},
			},
		},
	}

	engine := NewEngine()
	engine.SetGlobalConfig(config)
	config.Patterns["A"] = "mutated"
	config.RuleTemplates["contains_alpha"] = Rule{Type: MatchString, Values: []any{"mutated"}}

	first := engine.GetGlobalConfig()
	if first.Patterns["A"] != "alpha" {
		t.Fatalf("FAILED: expected SetGlobalConfig to snapshot input, got pattern=%q", first.Patterns["A"])
	}
	first.Patterns["A"] = "changed-through-getter"

	second := engine.GetGlobalConfig()
	if second.Patterns["A"] != "alpha" {
		t.Fatalf("FAILED: expected GetGlobalConfig to return a snapshot, got pattern=%q", second.Patterns["A"])
	}

	template, ok := second.GetRuleTemplate("contains_alpha")
	if !ok {
		t.Fatalf("FAILED: expected rule template")
	}
	template.Values[0] = "changed-template-copy"
	templateAgain, _ := second.GetRuleTemplate("contains_alpha")
	if templateAgain.Values[0] != "alpha" {
		t.Fatalf("FAILED: expected GetRuleTemplate to return a deep copy, got=%v", templateAgain.Values[0])
	}

	patterns := second.ListPatterns()
	patterns["A"] = "changed-pattern-copy"
	if second.Patterns["A"] != "alpha" {
		t.Fatalf("FAILED: expected ListPatterns to return a copy")
	}
	t.Log("PASSED: global config accessors do not expose mutable shared state")
}

func TestDetectDetailedReturnsDetectionOnlyMatchedRule(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path"})

	err := engine.UpsertRule(ThreatRule{
		ID:         "detailed-rule",
		Enabled:    true,
		RequireAll: false,
		Priority:   80,
		Meta: Meta{
			Title:       "Detailed rule",
			Description: "Detection metadata",
			References:  []string{"https://example.test/detailed-rule"},
		},
		Tags: []string{"type.deception"},
		Rules: map[string]Rule{
			"Path": {
				Type:   MatchString,
				Values: []any{"/portal"},
			},
		},
	}, LoadOptions{})
	if err != nil {
		t.Fatalf("FAILED: UpsertRule: %v", err)
	}

	detection, matchedRule := engine.DetectDetailed(map[string]string{"Path": "/portal"}, false)
	if !detection.Matched {
		t.Fatalf("FAILED: expected detection to match")
	}
	if matchedRule.ID != "detailed-rule" {
		t.Fatalf("FAILED: expected matched rule id %q, got %q", "detailed-rule", matchedRule.ID)
	}
	if detection.Title != "Detailed rule" || detection.Description != "Detection metadata" || !reflect.DeepEqual(detection.Tags, []string{"type.deception"}) {
		t.Fatalf("FAILED: expected detection metadata and tags, got %+v", detection)
	}

	detection.Tags[0] = "mutated-result"
	detection.References[0] = "https://example.test/mutated"
	matchedRule.Rules["Path"] = Rule{Type: MatchString, Values: []any{"/mutated"}}
	freshDetection, freshRule := engine.DetectDetailed(map[string]string{"Path": "/portal"}, false)
	if !freshDetection.Matched || !reflect.DeepEqual(freshDetection.Tags, []string{"type.deception"}) ||
		!reflect.DeepEqual(freshDetection.References, []string{"https://example.test/detailed-rule"}) {
		t.Fatalf("FAILED: caller mutation changed detection metadata: %+v", freshDetection)
	}
	if !freshRule.Match(map[string]string{"Path": "/portal"}, false) {
		t.Fatalf("FAILED: caller mutation changed the engine's matched rule: %+v", freshRule)
	}

	legacy := engine.Detect(map[string]string{"Path": "/portal"}, false)
	if legacy.RuleID != detection.RuleID || legacy.RuleID != "detailed-rule" {
		t.Fatalf("FAILED: expected Check to keep legacy detection result unchanged")
	}
	t.Log("PASSED: DetectDetailed returns detection metadata without response behavior")
}

func TestNegateChecksAllDisallowedValues(t *testing.T) {
	rule := ThreatRule{
		ID:         "notis-multi-value",
		Enabled:    true,
		RequireAll: false,
		Rules: map[string]Rule{
			"Path": {
				Type:   MatchString,
				Negate: true,
				Values: []any{"/safe", "/blocked"},
			},
		},
	}

	if rule.Match(map[string]string{"Path": "/blocked"}, false) {
		t.Fatalf("FAILED: expected negate rule to reject any disallowed value, including later values")
	}
	if !rule.Match(map[string]string{"Path": "/other"}, false) {
		t.Fatalf("FAILED: expected negate rule to pass when no disallowed values match")
	}
	t.Log("PASSED: negate evaluates all disallowed values before allowing a match")
}

func TestGenerateCacheKeyIsDelimiterSafe(t *testing.T) {
	first := generateCacheKey(map[string]string{
		"a": "b;c=d",
	}, false)
	second := generateCacheKey(map[string]string{
		"a": "b",
		"c": "d",
	}, false)

	if first == second {
		t.Fatalf("FAILED: expected delimiter-heavy event values to produce distinct cache keys")
	}
	if first == "" || second == "" {
		t.Fatalf("FAILED: expected cache keys to be non-empty")
	}
	t.Log("PASSED: cache key encoding is unambiguous for arbitrary event delimiters")
}

func TestLegacyPriorityAliasesUseCanonicalValues(t *testing.T) {
	if Low != PriorityLow {
		t.Fatalf("FAILED: expected Low=%d to equal PriorityLow=%d", Low, PriorityLow)
	}
	if Middle != PriorityMedium {
		t.Fatalf("FAILED: expected Middle=%d to equal PriorityMedium=%d", Middle, PriorityMedium)
	}
	if High != PriorityHigh {
		t.Fatalf("FAILED: expected High=%d to equal PriorityHigh=%d", High, PriorityHigh)
	}
	t.Log("PASSED: legacy priority aliases map to canonical priority values")
}

func TestUnsupportedExtractionTypeFailsRulePreparation(t *testing.T) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path"})

	err := engine.UpsertRule(ThreatRule{
		ID:         "unsupported-extraction",
		Enabled:    true,
		RequireAll: false,
		Priority:   PriorityMedium,
		Rules: map[string]Rule{
			"Path": {
				Type:   MatchContains,
				Values: []any{"/demo"},
			},
		},
		Extraction: map[string]ExtractionNode{
			"expr": {
				Field: "Path",
				Rules: []ExtractionRule{{
					Type:       ExtractionType("cel"),
					Expression: "request.Path",
				}},
			},
		},
	}, LoadOptions{})

	if err == nil || !strings.Contains(err.Error(), "unsupported extraction type") {
		t.Fatalf("FAILED: expected unsupported extraction type error, got %v", err)
	}
	t.Log("PASSED: unsupported extraction capabilities fail during rule preparation")
}
