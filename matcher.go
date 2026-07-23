package fireeye

import (
	"strings"

	log "github.com/sirupsen/logrus"
)

func (tm *Engine) collectFieldCandidates(fieldNode *FieldNode, fieldValue string, tree *RuleTree) []rulePriorityPair {
	if fieldNode == nil {
		return nil
	}

	candidatesByID := make(map[string]rulePriorityPair)

	if valueNode, ok := fieldNode.valueNodes[fieldValue]; ok {
		for _, rulePair := range valueNode.prioritizedRules {
			rulePair.hotness = ruleHotness(tree.hitCounter, rulePair.ruleID)
			candidatesByID[rulePair.ruleID] = rulePair
		}
	}

	for _, regexNode := range fieldNode.regexRules {
		matched, err := regexNode.regex.MatchString(fieldValue)
		if err != nil || !matched {
			continue
		}
		candidatesByID[regexNode.ruleID] = makeRulePriorityPair(tree.hitCounter, regexNode.ruleID, regexNode.rule, regexNode.priority)
	}

	for _, rulePair := range fieldNode.scanRules {
		rulePair.hotness = ruleHotness(tree.hitCounter, rulePair.ruleID)
		if _, exists := candidatesByID[rulePair.ruleID]; !exists {
			candidatesByID[rulePair.ruleID] = rulePair
		}
	}

	candidates := make([]rulePriorityPair, 0, len(candidatesByID))
	for _, candidate := range candidatesByID {
		candidates = append(candidates, candidate)
	}
	sortRulePairs(candidates)
	return candidates
}

func (tm *Engine) matchFieldNode(fieldName, sourceField, fieldValue string, fieldNode *FieldNode, event map[string]string, sensitivityMode bool, eventExistingFields map[string]bool, tree *RuleTree, cacheKey string, matchAttemptCount *int) (ThreatRule, bool) {
	candidates := tm.collectFieldCandidates(fieldNode, fieldValue, tree)
	for _, candidate := range candidates {
		if !tm.checkRequiredFields(candidate.rule, eventExistingFields) {
			continue
		}

		*matchAttemptCount = *matchAttemptCount + 1
		if candidate.rule.Match(event, sensitivityMode) {
			tree.updateHitCount(candidate.ruleID)
			tree.ruleCache.Store(cacheKey, candidate.rule)
			log.Debugf("field %s (event field %s) matched: rule_id=%s", fieldName, sourceField, candidate.ruleID)
			return candidate.rule, true
		}
	}

	return ThreatRule{}, false
}

// TreeMatch matches event data through the rule tree.
func (tm *Engine) TreeMatch(event map[string]string, sensitivityMode bool) (ThreatRule, bool, int) {
	tree := tm.currentRuleTree()
	if tree == nil {
		log.Warnf("rule tree is not initialized; match skipped")
		return ThreatRule{}, false, 0
	}

	tm.mu.RLock()
	primaryFields := append([]string(nil), tm.primaryFields...)
	tm.mu.RUnlock()

	cacheKey := generateCacheKey(event, sensitivityMode)
	if cachedRule, found := tree.ruleCache.Get(cacheKey); found {
		tree.updateHitCount(cachedRule.ID)
		log.Debugf("match cache hit: rule_id=%s", cachedRule.ID)
		return cachedRule, true, 1
	}

	tree.mu.RLock()
	defer tree.mu.RUnlock()

	matchAttemptCount := 0
	eventExistingFields := make(map[string]bool)
	for fieldName := range event {
		eventExistingFields[fieldName] = true
	}

	for _, fieldName := range primaryFields {
		fieldNode, nodeExists := tree.fieldNodes[fieldName]
		if !nodeExists {
			continue
		}

		if strings.Contains(fieldName, "|") {
			for _, subField := range strings.Split(fieldName, "|") {
				subField = strings.TrimSpace(subField)
				if subField == "" {
					continue
				}

				fieldValue, fieldExists := event[subField]
				if !fieldExists || fieldValue == "" {
					continue
				}

				if rule, hit := tm.matchFieldNode(fieldName, subField, fieldValue, fieldNode, event, sensitivityMode, eventExistingFields, tree, cacheKey, &matchAttemptCount); hit {
					return rule, true, matchAttemptCount
				}
			}
			continue
		}

		fieldValue, fieldExists := event[fieldName]
		if !fieldExists || fieldValue == "" {
			continue
		}

		if rule, hit := tm.matchFieldNode(fieldName, fieldName, fieldValue, fieldNode, event, sensitivityMode, eventExistingFields, tree, cacheKey, &matchAttemptCount); hit {
			return rule, true, matchAttemptCount
		}
	}

	log.Debugf("trying default rules: count=%d", len(tree.defaultRulePairs))
	for _, rulePair := range tree.defaultRulePairs {
		if !tm.checkRequiredFields(rulePair.rule, eventExistingFields) {
			log.Debugf("default rule %s requires missing fields; skipped", rulePair.ruleID)
			continue
		}

		matchAttemptCount++
		if rulePair.rule.Match(event, sensitivityMode) {
			tree.updateHitCount(rulePair.ruleID)
			tree.ruleCache.Store(cacheKey, rulePair.rule)
			log.Debugf("default rule matched: rule_id=%s", rulePair.ruleID)
			return rulePair.rule, true, matchAttemptCount
		}
	}

	log.Debugf("all rules missed: attempts=%d", matchAttemptCount)
	return ThreatRule{}, false, matchAttemptCount
}

// checkRequiredFields checks whether event data contains fields needed by a rule.
func (tm *Engine) checkRequiredFields(rule ThreatRule, existingFields map[string]bool) bool {
	if len(rule.Groups) == 0 {
		logic := GroupLogicOR
		if rule.RequireAll {
			logic = GroupLogicAND
		}
		return ruleSetHasRequiredFields(rule.Rules, logic, existingFields)
	}
	for _, group := range rule.Groups {
		if ruleSetHasRequiredFields(group.Rules, group.Logic, existingFields) {
			return true
		}
	}
	return false
}

func ruleSetHasRequiredFields(rules map[string]Rule, logic GroupLogic, existingFields map[string]bool) bool {
	if logic == GroupLogicAND {
		for fieldName, fieldRule := range rules {
			if fieldRule.Type == MatchExists && fieldRule.Negate {
				continue
			}
			if !fieldExists(fieldName, existingFields) {
				return false
			}
		}
		return true
	}

	if len(rules) == 0 {
		return true
	}

	for fieldName, fieldRule := range rules {
		if fieldRule.Type == MatchExists && fieldRule.Negate {
			return true
		}
		if fieldExists(fieldName, existingFields) {
			return true
		}
	}

	return false
}

func fieldExists(fieldName string, existingFields map[string]bool) bool {
	for _, subField := range strings.Split(fieldName, "|") {
		subField = strings.TrimSpace(subField)
		if subField != "" && existingFields[subField] {
			return true
		}
	}
	return false
}
