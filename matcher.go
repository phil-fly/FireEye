package fireeye

import (
	"strings"
)

// collectFieldCandidates gathers "free" candidates for one field: exact value
// hits and scan rules. Regex conditions are intentionally NOT evaluated here;
// the matcher evaluates them lazily once a group's value conditions have hit.
// Entries are deduplicated per (rule, group, condition) so multiple indexed
// conditions of one group that resolve to the same event field (compound
// field keys such as "Path|URI" and "Path|RawQuery") stay distinct.
func (tm *Engine) collectFieldCandidates(fieldNode *fieldNode, fieldValue string, tree *ruleTree) []rulePriorityPair {
	if fieldNode == nil {
		return nil
	}

	type entryKey struct {
		ruleID     string
		groupIndex int
		condKey    string
	}
	seen := make(map[entryKey]struct{})
	candidates := make([]rulePriorityPair, 0, 8)
	add := func(pair rulePriorityPair) {
		key := entryKey{ruleID: pair.ruleID, groupIndex: pair.groupIndex, condKey: pair.condKey}
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		candidates = append(candidates, pair)
	}

	if valueNode, ok := fieldNode.valueNodes[fieldValue]; ok {
		for _, rulePair := range valueNode.prioritizedRules {
			add(rulePair)
		}
	}

	for _, rulePair := range fieldNode.scanRules {
		add(rulePair)
	}

	return candidates
}

// groupProgress tracks how many indexed conditions of one rule group have
// produced entries for the current event. counted remembers which condition
// keys already produced a regex hit so a compound condition with multiple
// field representations is only counted once.
type groupProgress struct {
	seen     int
	required int
	counted  map[string]struct{}
}

// ruleProgress tracks candidate progress for one rule.
type ruleProgress struct {
	rule     ThreatRule
	priority Priority
	state    map[int]*groupProgress
}

// aggregateFreeCandidates merges free entries (value hits and scan rules) into
// per-rule progress. Default-bucket entries use group slot -1 with required 0
// and therefore always satisfy their rule.
func aggregateFreeCandidates(entries []rulePriorityPair) map[string]*ruleProgress {
	byID := make(map[string]*ruleProgress)
	for _, pair := range entries {
		progress, exists := byID[pair.ruleID]
		if !exists {
			progress = &ruleProgress{
				rule:     pair.rule,
				priority: pair.priority,
				state:    make(map[int]*groupProgress),
			}
			byID[pair.ruleID] = progress
		}
		gs, exists := progress.state[pair.groupIndex]
		if !exists {
			gs = &groupProgress{}
			progress.state[pair.groupIndex] = gs
		}
		gs.seen++
		if pair.groupIndexedFields > gs.required {
			gs.required = pair.groupIndexedFields
		}
	}
	return byID
}

// evaluatePendingRegex evaluates indexed regex conditions only for groups that
// can still be satisfied: their value/scan conditions have all produced hits,
// or the group has no value conditions at all. Groups whose value conditions
// failed are skipped entirely, avoiding regex evaluation for rules that cannot
// match anyway.
func (tm *Engine) evaluatePendingRegex(event map[string]string, tree *ruleTree, primaryFields []string, aggregates map[string]*ruleProgress) {
	for _, fieldName := range primaryFields {
		fieldNode, exists := tree.fieldNodes[fieldName]
		if !exists || len(fieldNode.regexRules) == 0 {
			continue
		}
		sourceFields := []string{fieldName}
		if strings.Contains(fieldName, "|") {
			sourceFields = strings.Split(fieldName, "|")
		}
		for _, sourceField := range sourceFields {
			sourceField = strings.TrimSpace(sourceField)
			if sourceField == "" {
				continue
			}
			fieldValue, present := event[sourceField]
			if !present || fieldValue == "" {
				continue
			}
			for _, regexNode := range fieldNode.regexRules {
				progress, known := aggregates[regexNode.ruleID]
				if !known {
					progress = &ruleProgress{
						rule:     regexNode.rule,
						priority: regexNode.priority,
						state:    make(map[int]*groupProgress),
					}
					aggregates[regexNode.ruleID] = progress
				}
				gs, known := progress.state[regexNode.groupIndex]
				if !known {
					gs = &groupProgress{required: regexNode.groupIndexedFields}
					progress.state[regexNode.groupIndex] = gs
				}
				if gs.seen >= gs.required {
					continue
				}
				regexConditions := tree.groupRegexCounts[regexNode.groupKey]
				if gs.seen < gs.required-regexConditions {
					continue
				}
				matched, err := regexNode.regex.MatchString(fieldValue)
				if err == nil && matched {
					if gs.counted == nil {
						gs.counted = make(map[string]struct{})
					}
					if _, duplicate := gs.counted[regexNode.condKey]; !duplicate {
						gs.counted[regexNode.condKey] = struct{}{}
						gs.seen++
					}
				}
			}
		}
	}
}

// candidatesFromProgress collects rules with at least one satisfied group and
// orders them by priority.
func candidatesFromProgress(aggregates map[string]*ruleProgress) []rulePriorityPair {
	candidates := make([]rulePriorityPair, 0, len(aggregates))
	for ruleID, progress := range aggregates {
		satisfied := false
		for _, gs := range progress.state {
			if gs.seen >= gs.required {
				satisfied = true
				break
			}
		}
		if satisfied {
			candidates = append(candidates, rulePriorityPair{
				ruleID:   ruleID,
				rule:     progress.rule,
				priority: progress.priority,
			})
		}
	}
	sortRulePairs(candidates)
	return candidates
}

func aggregateGroupCandidates(entries []rulePriorityPair) []rulePriorityPair {
	return candidatesFromProgress(aggregateFreeCandidates(entries))
}

// collectDirectCandidates gathers candidates including regex hits, deduplicated
// per rule and ordered by priority. It serves trees where every group indexed
// at most one condition: aggregation cannot filter anything there, so direct
// verification (the legacy behaviour) is cheaper. Default-bucket entries are
// merged with the same dedupe because a rule reachable through the index does
// not need a second verification slot.
func (tm *Engine) collectDirectCandidates(event map[string]string, tree *ruleTree, primaryFields []string) []rulePriorityPair {
	seen := make(map[string]struct{})
	var entries []rulePriorityPair
	appendUnique := func(pair rulePriorityPair) {
		if _, exists := seen[pair.ruleID]; exists {
			return
		}
		seen[pair.ruleID] = struct{}{}
		entries = append(entries, pair)
	}

	for _, fieldName := range primaryFields {
		fieldNode, exists := tree.fieldNodes[fieldName]
		if !exists {
			continue
		}
		sourceFields := []string{fieldName}
		if strings.Contains(fieldName, "|") {
			sourceFields = strings.Split(fieldName, "|")
		}
		for _, sourceField := range sourceFields {
			sourceField = strings.TrimSpace(sourceField)
			if sourceField == "" {
				continue
			}
			fieldValue, present := event[sourceField]
			if !present || fieldValue == "" {
				continue
			}
			if valueNode, ok := fieldNode.valueNodes[fieldValue]; ok {
				for _, rulePair := range valueNode.prioritizedRules {
					appendUnique(rulePair)
				}
			}
			for _, regexNode := range fieldNode.regexRules {
				if _, done := seen[regexNode.ruleID]; done {
					continue
				}
				matched, err := regexNode.regex.MatchString(fieldValue)
				if err == nil && matched {
					appendUnique(rulePriorityPair{
						ruleID:             regexNode.ruleID,
						rule:               regexNode.rule,
						priority:           regexNode.priority,
						groupIndex:         regexNode.groupIndex,
						groupIndexedFields: regexNode.groupIndexedFields,
						condKey:            regexNode.condKey,
					})
				}
			}
			for _, rulePair := range fieldNode.scanRules {
				appendUnique(rulePair)
			}
		}
	}
	for _, pair := range tree.defaultRulePairs {
		appendUnique(pair)
	}
	sortRulePairs(entries)
	return entries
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

	if !tree.groupedConditions {
		// Every group indexed at most one condition: aggregation cannot
		// filter anything, so verify the collected candidates directly
		// (legacy behaviour, cheapest for small rule sets).
		for _, candidate := range tm.collectDirectCandidates(event, tree, primaryFields) {
			if !tm.checkRequiredFields(candidate.rule, eventExistingFields) {
				continue
			}

			matchAttemptCount++
			if candidate.rule.match(event, sensitivityMode) {
				tree.updateHitCount(candidate.ruleID)
				tree.ruleCache.Store(cacheKey, candidate.rule)
				return candidate.rule, true, matchAttemptCount
			}
		}
		return ThreatRule{}, false, matchAttemptCount
	}

	entries := tm.collectIndexedEntries(event, tree, primaryFields)
	aggregates := aggregateFreeCandidates(entries)
	tm.evaluatePendingRegex(event, tree, primaryFields, aggregates)
	candidates := candidatesFromProgress(aggregates)
	for _, candidate := range candidates {
		if !tm.checkRequiredFields(candidate.rule, eventExistingFields) {
			continue
		}

		matchAttemptCount++
		if candidate.rule.match(event, sensitivityMode) {
			tree.updateHitCount(candidate.ruleID)
			tree.ruleCache.Store(cacheKey, candidate.rule)
			return candidate.rule, true, matchAttemptCount
		}
	}

	return ThreatRule{}, false, matchAttemptCount
}

// collectIndexedEntries gathers indexed candidate entries for every primary
// field present in the event, then appends the default bucket entries.
func (tm *Engine) collectIndexedEntries(event map[string]string, tree *ruleTree, primaryFields []string) []rulePriorityPair {
	var entries []rulePriorityPair
	for _, fieldName := range primaryFields {
		fieldNode, nodeExists := tree.fieldNodes[fieldName]
		if !nodeExists {
			continue
		}

		sourceFields := []string{fieldName}
		if strings.Contains(fieldName, "|") {
			sourceFields = strings.Split(fieldName, "|")
		}
		for _, sourceField := range sourceFields {
			sourceField = strings.TrimSpace(sourceField)
			if sourceField == "" {
				continue
			}

			fieldValue, fieldExists := event[sourceField]
			if !fieldExists || fieldValue == "" {
				continue
			}

			entries = append(entries, tm.collectFieldCandidates(fieldNode, fieldValue, tree)...)
		}
	}
	entries = append(entries, tree.defaultRulePairs...)
	return entries
}

func (tm *Engine) matchAll(event map[string]string, sensitivityMode bool, maxMatches int) ([]ThreatRule, int, int) {
	state := tm.stateSnapshot()
	if state == nil || state.ruleTree == nil {
		return nil, 0, 0
	}
	tree := state.ruleTree

	var candidates []rulePriorityPair
	if !tree.groupedConditions {
		// Simple trees verify collected candidates directly (see matchTree).
		candidates = tm.collectDirectCandidates(event, tree, state.primaryFields)
	} else {
		entries := tm.collectIndexedEntries(event, tree, state.primaryFields)
		aggregates := aggregateFreeCandidates(entries)
		tm.evaluatePendingRegex(event, tree, state.primaryFields, aggregates)
		candidates = candidatesFromProgress(aggregates)
	}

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
