package fireeye

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/dlclark/regexp2"

	"github.com/phil-fly/FireEye/acextract"
)

// ruleTree indexes rules by primary fields.
type ruleTree struct {
	fieldNodes       map[string]*fieldNode
	defaultRules     map[string]ThreatRule
	defaultRulePairs []rulePriorityPair
	// groupRegexCounts tracks how many regex conditions each indexed
	// (ruleID, groupIndex) pair carries. It lets the matcher skip regex
	// evaluation for groups whose value conditions have not all hit yet.
	groupRegexCounts map[string]int
	groupIsAND       map[string]bool
	// groupedConditions reports whether any group indexed more than one
	// condition. Trees where every group indexed at most one condition can
	// use the direct per-field verification fast path.
	groupedConditions bool
	ruleCount         int
	prefilterFields   int // fieldNodes with an active AC index (stats)
	hitCounter        *sync.Map
	ruleCache         *matchResultCache
}

// groupRefKey builds the groupRegexCounts map key for one rule group.
func groupRefKey(ruleID string, groupIndex int) string {
	return ruleID + "\x1f" + strconv.Itoa(groupIndex)
}

type fieldNode struct {
	valueNodes map[string]*valueNode
	regexRules []*regexNode
	scanRules  []scanRuleEntry
	// prefilter is the phase-2 AC index over regexRules. Built inside
	// buildRuleTree (before snapshot publication) and immutable afterwards;
	// nil when nothing is prefilterable or the build failed.
	prefilter *fieldPrefilter
}

// scanRuleEntry keeps the original condition pattern so non-exact conditions
// (contains/prefix/suffix/sensitivity) can be verified before being counted as
// candidates. Unmatched scan conditions must not advance group progress.
type scanRuleEntry struct {
	pair    rulePriorityPair
	pattern Rule
}

type valueNode struct {
	rules            map[string]ThreatRule
	prioritizedRules []rulePriorityPair
}

type regexNode struct {
	regex              *regexp2.Regexp
	pattern            string // original source pattern (AC extraction input)
	rule               *ThreatRule
	ruleID             string
	priority           Priority
	groupIndex         int
	groupIndexedFields int
	condKey            string
	groupKey           string
	guaranteed         bool
	groupIsAND         bool
	regexCount         int
}

// rulePriorityPair keeps a rule with its priority. groupIndex identifies the
// matched-rule group that produced this indexed entry, groupIndexedFields
// records how many primary fields of that group were indexed, and condKey
// identifies the specific condition within the group. Entries with
// groupIndexedFields == 0 always stay candidates (legacy default-bucket
// behaviour).
type rulePriorityPair struct {
	ruleID             string
	rule               *ThreatRule
	priority           Priority
	groupIndex         int
	groupIndexedFields int
	condKey            string
	// guaranteed reports that satisfying all indexed conditions of this entry's
	// group is sufficient to satisfy the group without a full rule re-check
	// (OR groups, or AND groups whose every condition is indexed).
	guaranteed bool
}

func newRuleTree() *ruleTree {
	return &ruleTree{
		fieldNodes:       make(map[string]*fieldNode),
		defaultRules:     make(map[string]ThreatRule),
		defaultRulePairs: make([]rulePriorityPair, 0),
		groupRegexCounts: make(map[string]int),
		groupIsAND:       make(map[string]bool),
		hitCounter:       &sync.Map{},
		ruleCache:        newMatchResultCache(defaultMatchResultCacheSize),
	}
}

func newFieldNode() *fieldNode {
	return &fieldNode{
		valueNodes: make(map[string]*valueNode),
		regexRules: make([]*regexNode, 0),
		scanRules:  make([]scanRuleEntry, 0),
	}
}

func newValueNode() *valueNode {
	return &valueNode{
		rules:            make(map[string]ThreatRule),
		prioritizedRules: make([]rulePriorityPair, 0),
	}
}

func makeRulePriorityPair(ruleID string, rule *ThreatRule, priority Priority) rulePriorityPair {
	return rulePriorityPair{
		ruleID:   ruleID,
		rule:     rule,
		priority: priority,
	}
}

// indexConditionKey fingerprints one rule condition (field plus values) so the
// builder can count how many groups of a rule share it.
func indexConditionKey(ruleField string, values []any) string {
	var keyBuilder strings.Builder
	keyBuilder.WriteString(ruleField)
	for _, value := range values {
		text, _ := value.(string)
		keyBuilder.WriteByte(0x1f)
		keyBuilder.WriteString(text)
	}
	return keyBuilder.String()
}

// rawValueCondition reports whether an indexed hit on the raw event value
// implies the condition holds. Negated, value-extracted, or extraction-flow
// conditions can match without such a hit and must not drive prefiltering.
func rawValueCondition(pattern Rule) bool {
	return !pattern.Negate && !pattern.ValueExtraction && len(pattern.Extraction) == 0
}

// ruleFieldCoversPrimaryField reports whether a rule condition keyed by
// ruleField (possibly compound, for example "Path|URI") can match on the given
// primary field.
func ruleFieldCoversPrimaryField(ruleField, fieldName string) bool {
	if ruleField == fieldName {
		return true
	}
	for _, subField := range strings.Split(ruleField, "|") {
		if strings.TrimSpace(subField) == fieldName {
			return true
		}
	}
	for _, subField := range strings.Split(fieldName, "|") {
		if strings.TrimSpace(subField) == ruleField {
			return true
		}
	}
	return false
}

// plannedChoice is one primary-field representation of a rule condition.
type plannedChoice struct {
	fieldName string
	pattern   Rule
	condKey   string
}

// plannedGroupIndex describes how one group of a rule can be indexed.
type plannedGroupIndex struct {
	logic           GroupLogic
	representations map[string][]plannedChoice
	totalConditions int
}

// planRuleGroupIndexes resolves, for every group of a rule, the primary-field
// representations of each raw-value condition, and counts how many groups of
// the rule share each condition. Compound conditions (for example
// "RawQuery|URI") keep one representation per sub-field so a hit on any of
// them satisfies the condition.
func planRuleGroupIndexes(primaryFields []string, ruleSets []ruleSet) ([]plannedGroupIndex, map[string]int) {
	plans := make([]plannedGroupIndex, len(ruleSets))
	conditionFreq := make(map[string]int)
	for ruleSetIndex, ruleSet := range ruleSets {
		plan := plannedGroupIndex{
			logic:           ruleSet.logic,
			representations: make(map[string][]plannedChoice),
			totalConditions: len(ruleSet.rules),
		}
		conditionKeys := make(map[string]string)
		for _, fieldName := range primaryFields {
			for ruleField, pattern := range ruleSet.rules {
				if !ruleFieldCoversPrimaryField(ruleField, fieldName) {
					continue
				}
				if pattern.Type == MatchExists || !rawValueCondition(pattern) {
					continue
				}
				condKey, known := conditionKeys[ruleField]
				if !known {
					condKey = indexConditionKey(ruleField, pattern.Values)
					conditionKeys[ruleField] = condKey
					conditionFreq[condKey]++
				}
				plan.representations[ruleField] = append(plan.representations[ruleField], plannedChoice{
					fieldName: fieldName,
					pattern:   pattern,
					condKey:   condKey,
				})
			}
		}
		plans[ruleSetIndex] = plan
	}
	return plans, conditionFreq
}

func sortRulePairs(rules []rulePriorityPair) {
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].priority != rules[j].priority {
			return rules[i].priority > rules[j].priority
		}
		return rules[i].ruleID < rules[j].ruleID
	})
}

func (tree *ruleTree) ensureFieldNode(fieldName string) *fieldNode {
	fieldNode, ok := tree.fieldNodes[fieldName]
	if !ok {
		fieldNode = newFieldNode()
		tree.fieldNodes[fieldName] = fieldNode
	}
	return fieldNode
}

func (tree *ruleTree) addPatternToField(fieldName, ruleID string, rule *ThreatRule, priority Priority, pattern Rule, groupIndex, groupIndexedFields int, condKey string, guaranteed bool) {
	fieldNode := tree.ensureFieldNode(fieldName)
	rulePair := rulePriorityPair{
		ruleID:             ruleID,
		rule:               rule,
		priority:           priority,
		groupIndex:         groupIndex,
		groupIndexedFields: groupIndexedFields,
		condKey:            condKey,
		guaranteed:         guaranteed,
	}
	if pattern.Sensitivity {
		fieldNode.scanRules = append(fieldNode.scanRules, scanRuleEntry{pair: rulePair, pattern: pattern})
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

			valueNode.rules[ruleID] = *rule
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
				regex:              re,
				pattern:            patternStr,
				rule:               rule,
				ruleID:             ruleID,
				priority:           priority,
				groupIndex:         groupIndex,
				groupIndexedFields: groupIndexedFields,
				condKey:            condKey,
				groupKey:           groupRefKey(ruleID, groupIndex),
				guaranteed:         guaranteed,
			})
		}
	default:
		fieldNode.scanRules = append(fieldNode.scanRules, scanRuleEntry{pair: rulePair, pattern: pattern})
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
			rulePtr := &rule
			indexed := false
			needsDefault := false
			plans, conditionFreq := planRuleGroupIndexes(primaryFields, rule.matchRuleSets())

			// AND groups index only the most discriminating conditions (lowest
			// group frequency) and require a hit for every indexed condition;
			// OR groups index everything and are satisfied by any single hit.
			for ruleSetIndex, plan := range plans {
				requiresAll := plan.logic == GroupLogicAND
				minFreq := 0
				if requiresAll {
					for _, choices := range plan.representations {
						freq := conditionFreq[choices[0].condKey]
						if minFreq == 0 || freq < minFreq {
							minFreq = freq
						}
					}
				}
				chosen := make([][]plannedChoice, 0, len(plan.representations))
				for _, choices := range plan.representations {
					if requiresAll && conditionFreq[choices[0].condKey] > minFreq {
						continue
					}
					chosen = append(chosen, choices)
				}
				requiredFields := len(chosen)
				if !requiresAll {
					// OR groups are satisfied by any single indexed field hit.
					requiredFields = 1
				}
				// A satisfied indexed group proves the rule matches when the group
				// is OR (any hit satisfies it) or when it is AND and every
				// condition of the group is indexed.
				guaranteed := !requiresAll || len(chosen) == plan.totalConditions
				for _, choices := range chosen {
					for _, choice := range choices {
						tree.addPatternToField(choice.fieldName, ruleID, rulePtr, priority, choice.pattern, ruleSetIndex, requiredFields, choice.condKey, guaranteed)
					}
					if choices[0].pattern.Type == MatchRegexp {
						key := groupRefKey(ruleID, ruleSetIndex)
						tree.groupRegexCounts[key]++
						tree.groupIsAND[key] = requiresAll
					}
				}
				if requiredFields > 1 {
					tree.groupedConditions = true
				}
				if len(chosen) > 0 {
					indexed = true
				}
				if len(chosen) == 0 || (!requiresAll && len(chosen) < plan.totalConditions) {
					// OR groups need the default bucket whenever any condition
					// stayed unindexed, because that condition alone can satisfy
					// the group. AND groups only need at least one indexed
					// condition as a necessary prefilter.
					needsDefault = true
				}
			}

			if needsDefault || !indexed {
				rulePair := rulePriorityPair{
					ruleID:   ruleID,
					rule:     rulePtr,
					priority: priority,
					// Default-bucket entries use a dedicated group slot so they
					// cannot merge with indexed entries of group 0.
					groupIndex: -1,
				}
				tree.defaultRulePairs = append(tree.defaultRulePairs, rulePair)
				tree.defaultRules[ruleID] = rule
			}
			tree.ruleCount++

			return true
		})
	}

	for _, fieldNode := range tree.fieldNodes {
		for _, regexNode := range fieldNode.regexRules {
			regexNode.regexCount = tree.groupRegexCounts[regexNode.groupKey]
			regexNode.groupIsAND = tree.groupIsAND[regexNode.groupKey]
		}
	}

	tree.sortAllRules()

	// Build the phase-2 AC prefilter indexes after sorting: the conds array
	// is indexed by position in fieldNode.regexRules, which is the runtime
	// iteration order (task 4.2: candidates follow the original order).
	// Failures inside degrade per-fieldNode to full regex execution.
	extractCache := make(map[string]acextract.Result)
	for _, fieldNode := range tree.fieldNodes {
		if fieldNode.prefilter = buildFieldPrefilter(fieldNode.regexRules, extractCache); fieldNode.prefilter != nil {
			tree.prefilterFields++
		}
	}

	return tree
}

// sortAllRules orders rules by priority and then by stable rule ID.
func (tree *ruleTree) sortAllRules() {
	sortRulePairs(tree.defaultRulePairs)

	for _, fieldNode := range tree.fieldNodes {
		for _, valueNode := range fieldNode.valueNodes {
			sortRulePairs(valueNode.prioritizedRules)
		}

		sort.Slice(fieldNode.scanRules, func(i, j int) bool {
			if fieldNode.scanRules[i].pair.priority != fieldNode.scanRules[j].pair.priority {
				return fieldNode.scanRules[i].pair.priority > fieldNode.scanRules[j].pair.priority
			}
			return fieldNode.scanRules[i].pair.ruleID < fieldNode.scanRules[j].pair.ruleID
		})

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
