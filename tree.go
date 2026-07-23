package fireeye

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/dlclark/regexp2"
	log "github.com/sirupsen/logrus"
)

// RuleTree indexes rules by primary fields.
//
// Deprecated: RuleTree is an implementation detail retained for v0.1 source
// compatibility. Use Engine.RuleTreeStats and Engine.RebuildRuleIndex.
type RuleTree struct {
	fieldNodes       map[string]*FieldNode
	defaultRules     map[string]ThreatRule
	defaultRulePairs []rulePriorityPair
	mu               sync.RWMutex
	ruleCount        int
	hitCounter       *sync.Map
	ruleCache        *MatchResultCache
}

// FieldNode stores rules for one indexed field.
type FieldNode struct {
	valueNodes map[string]*ValueNode
	regexRules []*RegexNode
	scanRules  []rulePriorityPair
}

// ValueNode stores exact-value rules.
type ValueNode struct {
	rules            map[string]ThreatRule
	prioritizedRules []rulePriorityPair
}

// RegexNode stores one regular expression rule.
type RegexNode struct {
	regex    *regexp2.Regexp
	rule     ThreatRule
	ruleID   string
	priority Priority
}

// rulePriorityPair keeps a rule with its priority and hotness.
type rulePriorityPair struct {
	ruleID   string
	rule     ThreatRule
	priority Priority
	hotness  int64
}

// NewRuleTree creates an empty rule tree.
//
// Deprecated: use NewEngine. Rule indexes are owned by Engine.
func NewRuleTree() *RuleTree {
	return &RuleTree{
		fieldNodes:       make(map[string]*FieldNode),
		defaultRules:     make(map[string]ThreatRule),
		defaultRulePairs: make([]rulePriorityPair, 0),
		hitCounter:       &sync.Map{},
		ruleCache:        NewMatchResultCache(defaultMatchResultCacheSize),
	}
}

func newFieldNode() *FieldNode {
	return &FieldNode{
		valueNodes: make(map[string]*ValueNode),
		regexRules: make([]*RegexNode, 0),
		scanRules:  make([]rulePriorityPair, 0),
	}
}

func newValueNode() *ValueNode {
	return &ValueNode{
		rules:            make(map[string]ThreatRule),
		prioritizedRules: make([]rulePriorityPair, 0),
	}
}

func (node *ValueNode) clone() *ValueNode {
	if node == nil {
		return nil
	}
	clone := newValueNode()
	for ruleID, rule := range node.rules {
		clone.rules[ruleID] = rule
	}
	clone.prioritizedRules = append(clone.prioritizedRules, node.prioritizedRules...)
	return clone
}

func (node *FieldNode) clone() *FieldNode {
	if node == nil {
		return nil
	}
	clone := newFieldNode()
	for value, valueNode := range node.valueNodes {
		clone.valueNodes[value] = valueNode.clone()
	}
	for _, regexNode := range node.regexRules {
		if regexNode == nil {
			continue
		}
		copied := *regexNode
		clone.regexRules = append(clone.regexRules, &copied)
	}
	clone.scanRules = append(clone.scanRules, node.scanRules...)
	return clone
}

func cloneHitCounter(src *sync.Map) *sync.Map {
	clone := &sync.Map{}
	if src == nil {
		return clone
	}
	src.Range(func(key, value interface{}) bool {
		counter := &atomic.Int64{}
		counter.Store(value.(*atomic.Int64).Load())
		clone.Store(key, counter)
		return true
	})
	return clone
}

func (tree *RuleTree) Clone() *RuleTree {
	if tree == nil {
		return nil
	}

	tree.mu.RLock()
	defer tree.mu.RUnlock()

	clone := &RuleTree{
		fieldNodes:       make(map[string]*FieldNode, len(tree.fieldNodes)),
		defaultRules:     make(map[string]ThreatRule, len(tree.defaultRules)),
		defaultRulePairs: append([]rulePriorityPair(nil), tree.defaultRulePairs...),
		ruleCount:        tree.ruleCount,
		hitCounter:       cloneHitCounter(tree.hitCounter),
		ruleCache:        tree.ruleCache.Clone(),
	}

	for fieldName, fieldNode := range tree.fieldNodes {
		clone.fieldNodes[fieldName] = fieldNode.clone()
	}
	for ruleID, rule := range tree.defaultRules {
		clone.defaultRules[ruleID] = rule
	}

	return clone
}

func ruleHotness(hitCounter *sync.Map, ruleID string) int64 {
	if hitCounter == nil {
		return 0
	}
	if value, ok := hitCounter.Load(ruleID); ok {
		return value.(*atomic.Int64).Load()
	}
	return 0
}

func makeRulePriorityPair(hitCounter *sync.Map, ruleID string, rule ThreatRule, priority Priority) rulePriorityPair {
	return rulePriorityPair{
		ruleID:   ruleID,
		rule:     rule,
		priority: priority,
		hotness:  ruleHotness(hitCounter, ruleID),
	}
}

func sortRulePairs(rules []rulePriorityPair) {
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].priority != rules[j].priority {
			return rules[i].priority > rules[j].priority
		}
		if rules[i].hotness != rules[j].hotness {
			return rules[i].hotness > rules[j].hotness
		}
		return rules[i].ruleID < rules[j].ruleID
	})
}

func selectRuleForPrimaryField(rules map[string]Rule, fieldName string) (string, Rule, bool) {
	if pattern, ok := rules[fieldName]; ok {
		return fieldName, pattern, true
	}

	for _, subField := range strings.Split(fieldName, "|") {
		subField = strings.TrimSpace(subField)
		if subField == "" {
			continue
		}
		if pattern, ok := rules[subField]; ok {
			return subField, pattern, true
		}
	}

	for ruleField, pattern := range rules {
		for _, subField := range strings.Split(ruleField, "|") {
			if strings.TrimSpace(subField) == fieldName {
				return ruleField, pattern, true
			}
		}
	}

	return "", Rule{}, false
}

func (tree *RuleTree) ensureFieldNode(fieldName string) *FieldNode {
	fieldNode, ok := tree.fieldNodes[fieldName]
	if !ok {
		fieldNode = newFieldNode()
		tree.fieldNodes[fieldName] = fieldNode
	}
	return fieldNode
}

func (tree *RuleTree) addPatternToField(fieldName, ruleID string, rule ThreatRule, priority Priority, pattern Rule) {
	fieldNode := tree.ensureFieldNode(fieldName)
	rulePair := makeRulePriorityPair(tree.hitCounter, ruleID, rule, priority)

	switch pattern.Type {
	case MatchString:
		for _, dataItem := range pattern.Values {
			patternStr, ok := dataItem.(string)
			if !ok || patternStr == "" {
				continue
			}

			valueNode, exists := fieldNode.valueNodes[patternStr]
			if !exists {
				valueNode = newValueNode()
				fieldNode.valueNodes[patternStr] = valueNode
			}

			valueNode.rules[ruleID] = rule
			valueNode.prioritizedRules = append(valueNode.prioritizedRules, rulePair)
		}
	case MatchRegexp:
		for _, dataItem := range pattern.Values {
			patternStr, ok := dataItem.(string)
			if !ok || patternStr == "" {
				continue
			}

			re, err := compileRegexPattern(patternStr)
			if err != nil {
				log.Warnf("compile regexp failed: %s, rule_id=%s, error=%v", patternStr, ruleID, err)
				continue
			}

			fieldNode.regexRules = append(fieldNode.regexRules, &RegexNode{
				regex:    re,
				rule:     rule,
				ruleID:   ruleID,
				priority: priority,
			})
		}
	default:
		fieldNode.scanRules = append(fieldNode.scanRules, rulePair)
	}
}

// BuildRuleTree builds a new indexed rule tree.
//
// Deprecated: indexes are maintained automatically. Use RebuildRuleIndex when
// an explicit rebuild is required.
func (tm *Engine) BuildRuleTree() *RuleTree {
	tree := NewRuleTree()
	primaryFields := tm.primaryFields

	for _, priorityCache := range tm.priorityRuleCaches {
		if priorityCache.ruleCache.Length() == 0 {
			continue
		}

		priority := priorityCache.priority
		priorityCache.ruleCache.Scan(func(ruleID string, rule ThreatRule) bool {
			indexed := false
			needsDefault := false

			for _, ruleSet := range rule.matchRuleSets() {
				indexedRuleFields := make(map[string]struct{})
				for _, fieldName := range primaryFields {
					ruleField, pattern, ok := selectRuleForPrimaryField(ruleSet.rules, fieldName)
					if !ok || pattern.Type == MatchExists {
						continue
					}
					tree.addPatternToField(fieldName, ruleID, rule, priority, pattern)
					indexedRuleFields[ruleField] = struct{}{}
					indexed = true
					if ruleSet.logic == GroupLogicAND {
						break
					}
				}
				if len(indexedRuleFields) == 0 || (ruleSet.logic == GroupLogicOR && len(indexedRuleFields) < len(ruleSet.rules)) {
					needsDefault = true
				}
			}

			if needsDefault || !indexed {
				rulePair := makeRulePriorityPair(tree.hitCounter, ruleID, rule, priority)
				tree.defaultRulePairs = append(tree.defaultRulePairs, rulePair)
				tree.defaultRules[ruleID] = rule
			}
			tree.ruleCount++

			return true
		})
	}

	tree.sortAllRules()

	compoundFieldCount := 0
	for fieldName := range tree.fieldNodes {
		if strings.Contains(fieldName, "|") {
			compoundFieldCount++
		}
	}

	log.Infof("rule tree built: fields=%d compound_fields=%d rules=%d default_rules=%d",
		len(tree.fieldNodes), compoundFieldCount, tree.ruleCount, len(tree.defaultRules))

	log.Debugf("loaded rule index:")
	for fieldName, fieldNode := range tree.fieldNodes {
		for value, valueNode := range fieldNode.valueNodes {
			for ruleID := range valueNode.rules {
				log.Debugf("field[%s] value[%s] -> rule_id=%s", fieldName, value, ruleID)
			}
		}
		for _, regexNode := range fieldNode.regexRules {
			log.Debugf("field[%s] regexp -> rule_id=%s", fieldName, regexNode.ruleID)
		}
		for _, rulePair := range fieldNode.scanRules {
			log.Debugf("field[%s] scan -> rule_id=%s", fieldName, rulePair.ruleID)
		}
	}
	for ruleID := range tree.defaultRules {
		log.Debugf("default rule -> rule_id=%s", ruleID)
	}

	return tree
}

// sortAllRules orders all rule lists by priority and hotness.
func (tree *RuleTree) sortAllRules() {
	sortRulePairs(tree.defaultRulePairs)

	for _, fieldNode := range tree.fieldNodes {
		for _, valueNode := range fieldNode.valueNodes {
			sortRulePairs(valueNode.prioritizedRules)
		}

		sortRulePairs(fieldNode.scanRules)

		sort.Slice(fieldNode.regexRules, func(i, j int) bool {
			if fieldNode.regexRules[i].priority != fieldNode.regexRules[j].priority {
				return fieldNode.regexRules[i].priority > fieldNode.regexRules[j].priority
			}
			leftHotness := ruleHotness(tree.hitCounter, fieldNode.regexRules[i].ruleID)
			rightHotness := ruleHotness(tree.hitCounter, fieldNode.regexRules[j].ruleID)
			if leftHotness != rightHotness {
				return leftHotness > rightHotness
			}
			return fieldNode.regexRules[i].ruleID < fieldNode.regexRules[j].ruleID
		})
	}
}

// TreeStats returns rule-tree inspection data.
//
// Deprecated: use Engine.RuleTreeStats.
func (tree *RuleTree) TreeStats() map[string]interface{} {
	tree.mu.RLock()
	defer tree.mu.RUnlock()

	fieldStats := make(map[string]map[string]int)
	for fieldName, fieldNode := range tree.fieldNodes {
		fieldStats[fieldName] = map[string]int{
			"exact_match_rules": len(fieldNode.valueNodes),
			"regexp_rules":      len(fieldNode.regexRules),
			"scan_rules":        len(fieldNode.scanRules),
		}
	}

	type ruleHitCount struct {
		ID    string
		Count int64
	}

	hotRules := make([]ruleHitCount, 0)
	tree.hitCounter.Range(func(key, value interface{}) bool {
		ruleID := key.(string)
		count := value.(*atomic.Int64).Load()
		if count > 0 {
			hotRules = append(hotRules, ruleHitCount{ID: ruleID, Count: count})
		}
		return true
	})

	sort.Slice(hotRules, func(i, j int) bool {
		return hotRules[i].Count > hotRules[j].Count
	})

	if len(hotRules) > 10 {
		hotRules = hotRules[:10]
	}

	return map[string]interface{}{
		"rule_count":       tree.ruleCount,
		"default_rules":    len(tree.defaultRules),
		"field_stats":      fieldStats,
		"hot_rules_top_10": hotRules,
	}
}

// updateHitCount increments one rule's hit counter.
func (tree *RuleTree) updateHitCount(ruleID string) {
	value, _ := tree.hitCounter.LoadOrStore(ruleID, &atomic.Int64{})
	value.(*atomic.Int64).Add(1)
}

// generateCacheKey builds a stable compact key for match-result caching.
func generateCacheKey(event map[string]string, sensitivity bool) string {
	keys := make([]string, 0, len(event))
	for key := range event {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	hash := sha256.New()
	if sensitivity {
		hash.Write([]byte{1})
	} else {
		hash.Write([]byte{0})
	}
	for _, key := range keys {
		writeCacheKeyPart(hash, key)
		writeCacheKeyPart(hash, event[key])
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func writeCacheKeyPart(hash interface{ Write([]byte) (int, error) }, value string) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	hash.Write(size[:])
	hash.Write([]byte(value))
}
