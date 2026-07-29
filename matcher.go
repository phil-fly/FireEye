package fireeye

import (
	"strings"
)

func (tm *Engine) collectFieldCandidates(fieldNode *fieldNode, fieldValue string, tree *ruleTree) []rulePriorityPair {
	if fieldNode == nil {
		return nil
	}

	candidatesByID := make(map[string]rulePriorityPair)

	if valueNode, ok := fieldNode.valueNodes[fieldValue]; ok {
		for _, rulePair := range valueNode.prioritizedRules {
			candidatesByID[rulePair.ruleID] = rulePair
		}
	}

	for _, regexNode := range fieldNode.regexRules {
		matched, err := regexNode.regex.MatchString(fieldValue)
		if err != nil || !matched {
			continue
		}
		candidatesByID[regexNode.ruleID] = makeRulePriorityPair(regexNode.ruleID, regexNode.rule, regexNode.priority)
	}

	for _, rulePair := range fieldNode.scanRules {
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

func (tm *Engine) matchFieldNode(fieldName, sourceField, fieldValue string, fieldNode *fieldNode, event map[string]string, sensitivityMode bool, eventExistingFields map[string]bool, tree *ruleTree, cacheKey string, matchAttemptCount *int) (ThreatRule, bool) {
	candidates := tm.collectFieldCandidates(fieldNode, fieldValue, tree)
	for _, candidate := range candidates {
		if !tm.checkRequiredFields(candidate.rule, eventExistingFields) {
			continue
		}

		*matchAttemptCount = *matchAttemptCount + 1
		if candidate.rule.match(event, sensitivityMode) {
			tree.updateHitCount(candidate.ruleID)
			tree.ruleCache.Store(cacheKey, candidate.rule)
			return candidate.rule, true
		}
	}

	return ThreatRule{}, false
}

func (tm *Engine) matchTree(event map[string]string, sensitivityMode bool) (ThreatRule, bool, int) {
	state := tm.stateSnapshot()
	if state == nil || state.ruleTree == nil {
		return ThreatRule{}, false, 0
	}
	tree := state.ruleTree
	primaryFields := state.primaryFields

	cacheKey := generateCacheKey(event, sensitivityMode)
	if cachedRule, found := tree.ruleCache.Get(cacheKey); found {
		tree.updateHitCount(cachedRule.ID)
		return cachedRule, true, 1
	}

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

	for _, rulePair := range tree.defaultRulePairs {
		if !tm.checkRequiredFields(rulePair.rule, eventExistingFields) {
			continue
		}

		matchAttemptCount++
		if rulePair.rule.match(event, sensitivityMode) {
			tree.updateHitCount(rulePair.ruleID)
			tree.ruleCache.Store(cacheKey, rulePair.rule)
			return rulePair.rule, true, matchAttemptCount
		}
	}

	return ThreatRule{}, false, matchAttemptCount
}

func (tm *Engine) matchAll(event map[string]string, sensitivityMode bool, maxMatches int) ([]ThreatRule, int, int) {
	state := tm.stateSnapshot()
	if state == nil || state.ruleTree == nil {
		return nil, 0, 0
	}
	tree := state.ruleTree
	candidatesByID := make(map[string]rulePriorityPair)
	addCandidates := func(candidates []rulePriorityPair) {
		for _, candidate := range candidates {
			candidatesByID[candidate.ruleID] = candidate
		}
	}

	for _, fieldName := range state.primaryFields {
		fieldNode, exists := tree.fieldNodes[fieldName]
		if !exists {
			continue
		}
		for _, sourceField := range strings.Split(fieldName, "|") {
			sourceField = strings.TrimSpace(sourceField)
			fieldValue, present := event[sourceField]
			if sourceField == "" || !present || fieldValue == "" {
				continue
			}
			addCandidates(tm.collectFieldCandidates(fieldNode, fieldValue, tree))
		}
	}
	addCandidates(tree.defaultRulePairs)

	candidates := make([]rulePriorityPair, 0, len(candidatesByID))
	for _, candidate := range candidatesByID {
		candidates = append(candidates, candidate)
	}
	sortRulePairs(candidates)

	existingFields := make(map[string]bool, len(event))
	for fieldName := range event {
		existingFields[fieldName] = true
	}
	retainedCapacity := len(candidates)
	if maxMatches > 0 && retainedCapacity > maxMatches {
		retainedCapacity = maxMatches
	}
	matched := make([]ThreatRule, 0, retainedCapacity)
	totalMatches := 0
	attemptedRules := 0
	for _, candidate := range candidates {
		if !tm.checkRequiredFields(candidate.rule, existingFields) {
			continue
		}
		attemptedRules++
		if !candidate.rule.match(event, sensitivityMode) {
			continue
		}
		tree.updateHitCount(candidate.ruleID)
		totalMatches++
		if maxMatches < 1 || len(matched) < maxMatches {
			matched = append(matched, candidate.rule)
		}
	}
	return matched, totalMatches, attemptedRules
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
