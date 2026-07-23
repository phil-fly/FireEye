package fireeye

import (
	"sync"
	"sync/atomic"

	log "github.com/sirupsen/logrus"
)

// ThreatRuleCache stores rules by ID.
type ThreatRuleCache struct {
	TruthMap sync.Map
	length   int64
}

// NewThreatRuleCache creates an empty rule cache.
func NewThreatRuleCache() *ThreatRuleCache {
	db := &ThreatRuleCache{
		TruthMap: sync.Map{},
		length:   0,
	}
	return db
}

// Add inserts or updates a rule and counts unique keys.
func (t *ThreatRuleCache) Add(key string, tableData ThreatRule) {
	if _, loaded := t.TruthMap.LoadOrStore(key, tableData); loaded {
		t.TruthMap.Store(key, tableData)
		return
	}
	atomic.AddInt64(&t.length, 1)
}

// Set stores a rule without updating the unique-key counter.
func (t *ThreatRuleCache) Set(key string, tableData ThreatRule) {
	t.TruthMap.Store(key, tableData)
}

// Get returns a rule by ID.
func (t *ThreatRuleCache) Get(key string) (ThreatRule, bool) {
	v, ok := t.TruthMap.Load(key)
	if !ok {
		return ThreatRule{}, false
	}
	return v.(ThreatRule), ok
}

// Length returns the number of counted unique rule IDs.
func (s *ThreatRuleCache) Length() int64 {
	return atomic.LoadInt64(&s.length)
}

// Del removes one rule by ID.
func (s *ThreatRuleCache) Del(key string) {
	_, ok := s.TruthMap.LoadAndDelete(key)
	if ok {
		atomic.AddInt64(&s.length, -1)
	}
}

// Scan iterates over all rules.
func (s *ThreatRuleCache) Scan(f func(key string, value ThreatRule) bool) {
	s.TruthMap.Range(func(key, value interface{}) bool {
		k := key.(string)
		item := value.(ThreatRule)
		return f(k, item)
	})
}

// Clone returns a snapshot copy of the rule cache.
func (s *ThreatRuleCache) Clone() *ThreatRuleCache {
	clone := NewThreatRuleCache()
	s.Scan(func(key string, value ThreatRule) bool {
		clone.Add(key, value)
		return true
	})
	return clone
}

// PrintName logs rule names for a priority bucket.
func (s *ThreatRuleCache) PrintName(priority Priority) {
	s.TruthMap.Range(func(key, value interface{}) bool {
		log.Infof("priority[%d]-%s-%s", priority, value.(ThreatRule).ID, value.(ThreatRule).Title)
		return true
	})
}

// Hit scans the cache and returns the first matching rule.
func (tr *ThreatRuleCache) Hit(event map[string]string, sensitivity bool) (t ThreatRule, hit bool) {
	hit = false
	tr.Scan(func(key string, v ThreatRule) bool {
		if v.Match(event, sensitivity) {
			t = v
			hit = true
			return false
		}
		return true
	})

	return
}
