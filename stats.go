package fireeye

import (
	"sort"
	"sync"
	"time"
)

// FieldStats tracks rule field usage.
type FieldStats struct {
	stats      map[string]int      // field name -> count
	fieldTypes map[string][]string // field name -> match types
	mu         sync.RWMutex        // protects stats
	lastUpdate time.Time           // last update time
}

// NewFieldStats creates an empty field usage tracker.
func NewFieldStats() *FieldStats {
	return &FieldStats{
		stats:      make(map[string]int),
		fieldTypes: make(map[string][]string),
	}
}

// Analyze computes field usage for a rule set.
func (fs *FieldStats) Analyze(rules map[string]ThreatRule) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	fs.stats = make(map[string]int)
	fs.fieldTypes = make(map[string][]string)
	fs.lastUpdate = time.Now()

	for _, rule := range rules {
		for _, ruleSet := range rule.matchRuleSets() {
			for field, ruleDef := range ruleSet.rules {
				fs.stats[field]++

				if _, exists := fs.fieldTypes[field]; !exists {
					fs.fieldTypes[field] = []string{string(ruleDef.Type)}
				} else if !containsString(fs.fieldTypes[field], string(ruleDef.Type)) {
					fs.fieldTypes[field] = append(fs.fieldTypes[field], string(ruleDef.Type))
				}
			}
		}
	}
}

// TopN returns the most frequently used fields with match type info.
func (fs *FieldStats) TopN(n int) []FieldStat {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	var stats []FieldStat
	for field, cnt := range fs.stats {
		stats = append(stats, FieldStat{
			Field:      field,
			Count:      cnt,
			MatchTypes: fs.fieldTypes[field],
		})
	}

	sort.Slice(stats, func(i, j int) bool {
		return stats[i].Count > stats[j].Count
	})

	if n > len(stats) {
		n = len(stats)
	}
	return stats[:n]
}

// FieldStat is one field usage summary.
type FieldStat struct {
	Field      string   // field name
	Count      int      // occurrence count
	MatchTypes []string // match types used by the field
}

// FieldInfo is returned by field inspection APIs.
type FieldInfo struct {
	Field      string   `json:"field"`       // field name
	Count      int      `json:"count"`       // occurrence count
	MatchTypes []string `json:"match_types"` // match types
	RuleIDs    []string `json:"rule_ids"`    // rule IDs using this field
}

// containsString reports whether a string appears in a slice.
func containsString(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}
