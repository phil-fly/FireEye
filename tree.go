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
)

// ruleTree indexes rules by primary fields.
type ruleTree struct {
	fieldNodes       map[string]*fieldNode
	defaultRules     map[string]ThreatRule
	defaultRulePairs []rulePriorityPair
	ruleCount        int
	hitCounter       *sync.Map
	ruleCache        *matchResultCache
}

type fieldNode struct {
	valueNodes map[string]*valueNode
	regexRules []*regexNode
	scanRules  []rulePriorityPair
}

type valueNode struct {
	rules            map[string]ThreatRule
	prioritizedRules []rulePriorityPair
}

type regexNode struct {
	regex    *regexp2.Regexp
	rule     ThreatRule
	ruleID   string
	priority Priority
}

// rulePriorityPair keeps a rule with its priority.
type rulePriorityPair struct {
	ruleID   string
	rule     ThreatRule
	priority Priority
}

func newRuleTree() *ruleTree {
	return &ruleTree{
		fieldNodes:       make(map[string]*fieldNode),
		defaultRules:     make(map[string]ThreatRule),
		defaultRulePairs: make([]rulePriorityPair, 0),
		hitCounter:       &sync.Map{},
		ruleCache:        newMatchResultCache(defaultMatchResultCacheSize),
	}
}

func newFieldNode() *fieldNode {
	return &fieldNode{
		valueNodes: make(map[string]*valueNode),
		regexRules: make([]*regexNode, 0),
		scanRules:  make([]rulePriorityPair, 0),
	}
}

func newValueNode() *valueNode {
	return &valueNode{
		rules:            make(map[string]ThreatRule),
		prioritizedRules: make([]rulePriorityPair, 0),
	}
}

func makeRulePriorityPair(ruleID string, rule ThreatRule, priority Priority) rulePriorityPair {
	return rulePriorityPair{
		ruleID:   ruleID,
		rule:     rule,
		priority: priority,
	}
}

func sortRulePairs(rules []rulePriorityPair) {
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].priority != rules[j].priority {
			return rules[i].priority > rules[j].priority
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

func (tree *ruleTree) ensureFieldNode(fieldName string) *fieldNode {
	fieldNode, ok := tree.fieldNodes[fieldName]
	if !ok {
		fieldNode = newFieldNode()
		tree.fieldNodes[fieldName] = fieldNode
	}
	return fieldNode
}

func (tree *ruleTree) addPatternToField(fieldName, ruleID string, rule ThreatRule, priority Priority, pattern Rule) {
	fieldNode := tree.ensureFieldNode(fieldName)
	rulePair := makeRulePriorityPair(ruleID, rule, priority)
	if pattern.Sensitivity {
		fieldNode.scanRules = append(fieldNode.scanRules, rulePair)
		return
	}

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
				continue
			}

			fieldNode.regexRules = append(fieldNode.regexRules, &regexNode{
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

func buildRuleTree(primaryFields []string, priorityRuleCaches []*priorityRuleCache) *ruleTree {
	tree := newRuleTree()

	for _, priorityCache := range priorityRuleCaches {
		if priorityCache.ruleCache.Length() == 0 {
			continue
		}

		priority := priorityCache.priority
		priorityCache.ruleCache.scan(func(ruleID string, rule ThreatRule) bool {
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
				rulePair := makeRulePriorityPair(ruleID, rule, priority)
				tree.defaultRulePairs = append(tree.defaultRulePairs, rulePair)
				tree.defaultRules[ruleID] = rule
			}
			tree.ruleCount++

			return true
		})
	}

	tree.sortAllRules()

	return tree
}

// sortAllRules orders rules by priority and then by stable rule ID.
func (tree *ruleTree) sortAllRules() {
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
			return fieldNode.regexRules[i].ruleID < fieldNode.regexRules[j].ruleID
		})
	}
}

func (tree *ruleTree) stats() IndexStats {
	fieldStats := make(map[string]FieldIndexStats)
	for fieldName, fieldNode := range tree.fieldNodes {
		fieldStats[fieldName] = FieldIndexStats{
			ExactMatchRules: len(fieldNode.valueNodes),
			RegexpRules:     len(fieldNode.regexRules),
			ScanRules:       len(fieldNode.scanRules),
		}
	}

	hotRules := make([]RuleHitStats, 0)
	tree.hitCounter.Range(func(key, value interface{}) bool {
		ruleID := key.(string)
		count := value.(*atomic.Int64).Load()
		if count > 0 {
			hotRules = append(hotRules, RuleHitStats{RuleID: ruleID, Count: count})
		}
		return true
	})

	sort.Slice(hotRules, func(i, j int) bool {
		if hotRules[i].Count != hotRules[j].Count {
			return hotRules[i].Count > hotRules[j].Count
		}
		return hotRules[i].RuleID < hotRules[j].RuleID
	})

	if len(hotRules) > 10 {
		hotRules = hotRules[:10]
	}

	return IndexStats{
		RuleCount:        tree.ruleCount,
		DefaultRuleCount: len(tree.defaultRules),
		Fields:           fieldStats,
		HotRules:         hotRules,
	}
}

// updateHitCount increments one rule's hit counter.
func (tree *ruleTree) updateHitCount(ruleID string) {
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
