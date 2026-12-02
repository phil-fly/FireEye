package fireeye

import (
	"fmt"
	"testing"
)

// BenchmarkNoCacheContainsRules mirrors a small-rule-set, unique-event
// workload (no match-result cache hits): 100 MatchContains rules over Path,
// one matching marker per event.
func BenchmarkNoCacheContainsRules(b *testing.B) {
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Path"})
	rules := make([]ThreatRule, 0, 100)
	for i := 0; i < 100; i++ {
		rules = append(rules, ThreatRule{
			ID:      fmt.Sprintf("contains-%d", i),
			Enabled: true,
			Rules: map[string]Rule{
				"Path": {Type: MatchContains, Values: []any{fmt.Sprintf("marker-%d", i)}},
			},
		})
	}
	if err := engine.ReplaceRules(RuleBundle{
		GlobalConfig: NewGlobalConfig(),
		Rules:        rules,
	}, LoadOptions{}); err != nil {
		b.Fatalf("replace rules: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		engine.Detect(map[string]string{
			"Path": fmt.Sprintf("/svc/marker-%d-%d/segment", i%100, i),
		})
	}
}
