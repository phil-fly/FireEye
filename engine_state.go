package fireeye

import (
	"fmt"
	"sort"
)

// engineState is published as one coherent snapshot. Once installed on an
// Engine, its structural fields are immutable; only index runtime counters
// and its bounded match cache continue to change under their own locks.
type engineState struct {
	ruleCachesByPriority map[Priority]*ruleCache
	priorityRuleCaches   []*priorityRuleCache
	ruleTree             *ruleTree
	primaryFields        []string
	globalConfig         *GlobalConfig
}

func newEngineState(primaryFields []string) *engineState {
	return &engineState{
		ruleCachesByPriority: make(map[Priority]*ruleCache),
		priorityRuleCaches:   make([]*priorityRuleCache, 0),
		ruleTree:             newRuleTree(),
		primaryFields:        append([]string(nil), primaryFields...),
	}
}

func (s *engineState) clone() *engineState {
	if s == nil {
		return newEngineState(nil)
	}

	clone := &engineState{
		ruleCachesByPriority: make(map[Priority]*ruleCache, len(s.ruleCachesByPriority)),
		priorityRuleCaches:   make([]*priorityRuleCache, 0, len(s.priorityRuleCaches)),
		ruleTree:             s.ruleTree,
		primaryFields:        append([]string(nil), s.primaryFields...),
		globalConfig:         cloneGlobalConfig(s.globalConfig),
	}
	for _, priorityCache := range s.priorityRuleCaches {
		cache := priorityCache.ruleCache.Clone()
		clone.ruleCachesByPriority[priorityCache.priority] = cache
		clone.priorityRuleCaches = append(clone.priorityRuleCaches, &priorityRuleCache{
			priority:  priorityCache.priority,
			ruleCache: cache,
		})
	}
	return clone
}

func (s *engineState) cloneWithSharedRuleCaches() *engineState {
	if s == nil {
		return newEngineState(nil)
	}

	clone := &engineState{
		ruleCachesByPriority: make(map[Priority]*ruleCache, len(s.ruleCachesByPriority)),
		priorityRuleCaches:   make([]*priorityRuleCache, 0, len(s.priorityRuleCaches)),
		ruleTree:             s.ruleTree,
		primaryFields:        append([]string(nil), s.primaryFields...),
		globalConfig:         cloneGlobalConfig(s.globalConfig),
	}
	for _, priorityCache := range s.priorityRuleCaches {
		clone.ruleCachesByPriority[priorityCache.priority] = priorityCache.ruleCache
		clone.priorityRuleCaches = append(clone.priorityRuleCaches, &priorityRuleCache{
			priority:  priorityCache.priority,
			ruleCache: priorityCache.ruleCache,
		})
	}
	return clone
}

func (s *engineState) rebuildRuleTree() {
	s.ruleTree = buildRuleTree(s.primaryFields, s.priorityRuleCaches)
}

func (s *engineState) ruleIDExists(ruleID string) bool {
	_, ok := s.findRuleByID(ruleID)
	return ok
}

func (s *engineState) ensureRuleCache(priority Priority) *ruleCache {
	if cache, ok := s.ruleCachesByPriority[priority]; ok {
		return cache
	}

	cache := newRuleCache()
	s.ruleCachesByPriority[priority] = cache
	s.priorityRuleCaches = append(s.priorityRuleCaches, &priorityRuleCache{
		priority:  priority,
		ruleCache: cache,
	})
	sort.Slice(s.priorityRuleCaches, func(i, j int) bool {
		return s.priorityRuleCaches[i].priority > s.priorityRuleCaches[j].priority
	})
	return cache
}

func (s *engineState) addThreatRule(rule ThreatRule) error {
	if s.ruleIDExists(rule.ID) {
		return fmt.Errorf("duplicate rule id: %s", rule.ID)
	}

	s.ensureRuleCache(rule.Priority).Add(rule.ID, rule)
	return nil
}

func (s *engineState) removeThreatRule(ruleID string) {
	for _, cache := range s.ruleCachesByPriority {
		cache.Del(ruleID)
	}
}

func (s *engineState) findRuleByID(ruleID string) (ThreatRule, bool) {
	for _, cache := range s.ruleCachesByPriority {
		if rule, ok := cache.Get(ruleID); ok {
			return rule, true
		}
	}
	return ThreatRule{}, false
}

func (t *Engine) stateSnapshot() *engineState {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.state
}
