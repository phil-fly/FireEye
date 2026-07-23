package fireeye

import (
	"sync"
	"sync/atomic"
)

// ruleCache stores rules by ID.
type ruleCache struct {
	truthMap sync.Map
	length   int64
}

func newRuleCache() *ruleCache {
	return &ruleCache{}
}

// Add inserts or updates a rule and counts unique keys.
func (t *ruleCache) Add(key string, tableData ThreatRule) {
	stored := cloneThreatRule(tableData)
	if _, loaded := t.truthMap.LoadOrStore(key, stored); loaded {
		t.truthMap.Store(key, stored)
		return
	}
	atomic.AddInt64(&t.length, 1)
}

// Get returns a rule by ID.
func (t *ruleCache) Get(key string) (ThreatRule, bool) {
	v, ok := t.truthMap.Load(key)
	if !ok {
		return ThreatRule{}, false
	}
	return cloneThreatRule(v.(ThreatRule)), true
}

// Length returns the number of counted unique rule IDs.
func (s *ruleCache) Length() int64 {
	return atomic.LoadInt64(&s.length)
}

// Del removes one rule by ID.
func (s *ruleCache) Del(key string) {
	_, ok := s.truthMap.LoadAndDelete(key)
	if ok {
		atomic.AddInt64(&s.length, -1)
	}
}

func (s *ruleCache) scan(f func(key string, value ThreatRule) bool) {
	s.truthMap.Range(func(key, value interface{}) bool {
		k := key.(string)
		item := value.(ThreatRule)
		return f(k, item)
	})
}

// Clone returns a snapshot copy of the rule cache.
func (s *ruleCache) Clone() *ruleCache {
	clone := newRuleCache()
	s.scan(func(key string, value ThreatRule) bool {
		clone.Add(key, value)
		return true
	})
	return clone
}
