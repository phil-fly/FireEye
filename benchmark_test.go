package fireeye

import (
	"fmt"
	"testing"
)

func benchmarkEngine(b *testing.B) *Engine {
	b.Helper()
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path", "User-Agent", "RequestBody"})
	for i := 0; i < 100; i++ {
		err := engine.UpsertRule(ThreatRule{
			ID:         fmt.Sprintf("bench-rule-%03d", i),
			Enabled:    true,
			RequireAll: false,
			Priority:   Priority(1 + i%int(PriorityHighMax)),
			Rules: map[string]Rule{
				"Path": {
					Type:   MatchContains,
					Values: []any{fmt.Sprintf("/probe/%03d", i)},
				},
			},
		}, LoadOptions{})
		if err != nil {
			b.Fatalf("UpsertRule: %v", err)
		}
	}
	return engine
}

func BenchmarkDetectContainsRule(b *testing.B) {
	engine := benchmarkEngine(b)
	event := map[string]string{"Path": "/api/probe/099"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = engine.Detect(event)
	}
}

func BenchmarkDetectAllDetailedContainsRules(b *testing.B) {
	engine := benchmarkEngine(b)
	event := map[string]string{"Path": "/api/probe/099"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = engine.DetectAllDetailed(event, 16)
	}
}

func BenchmarkGenerateCacheKey(b *testing.B) {
	event := map[string]string{
		"Method":      "POST",
		"Path":        "/api/admin",
		"RawQuery":    "id=123&debug=true",
		"RequestBody": `{"name":"demo","role":"admin"}`,
		"User-Agent":  "benchmark",
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = generateCacheKey(event, false)
	}
}

func BenchmarkRegexRuleMatch(b *testing.B) {
	rule := Rule{Type: MatchRegexp, Values: []any{`/admin/[0-9]+`}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = verifyRange(rule, "/admin/12345", false, nil)
	}
}
