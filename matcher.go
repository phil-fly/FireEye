package fireeye

import (
	"strings"
)

// scanRuleMatches verifies a non-exact indexed condition (prefix/suffix/
// substring/contains-all/sensitivity) against an event field value. Scan rules
// are only counted as candidates when their condition actually holds; counting
// unconditionally made every event materialise hundreds of bogus progress
// entries for differences that belong to unrelated rules.
func scanRuleMatches(pattern Rule, fieldValue string, sensitivityMode bool) bool {
	// ex == nil: scan rules carry no budget instrumentation, so the outcome
	// is always determined here.
	return verifyRange(pattern, fieldValue, sensitivityMode, nil) == triTrue
}

// collectFieldCandidates gathers "free" candidates for one field: exact value
// hits and scan rules whose condition actually holds. Regex conditions are
// intentionally NOT evaluated here; the matcher evaluates them lazily once a
// group's value conditions have hit.
// Entries are deduplicated per (rule, group, condition) so multiple indexed
// conditions of one group that resolve to the same event field (compound
// field keys such as "Path|URI" and "Path|RawQuery") stay distinct.
func (tm *Engine) collectFieldCandidates(fieldNode *fieldNode, fieldValue string, sensitivityMode bool, ex *matchExecution) []rulePriorityPair {
	if fieldNode == nil {
		return nil
	}
	if ex.exhausted() {
		// Budget covers the candidate collection itself (review round-2
		// P1-4): an exhausted run collects nothing new. The caller flags
		// the run incomplete at its own field-loop check.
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
			if ex.exhausted() {
				// Round-4 P1-3: an exact-value bucket may hold many rules;
				// stop appending once the budget is gone. Already-collected
				// candidates are kept, unvisited ones stay unknown (the run
				// is flagged incomplete, never a confirmed miss).
				ex.markIncomplete()
				break
			}
			add(rulePair)
		}
	}

	for _, entry := range fieldNode.scanRules {
		if ex.exhausted() {
			// Stop the scan-rule traversal mid-way once the deadline has
			// passed (review round-2 P1-4): unevaluated scan rules stay
			// unknown, so the run must be flagged incomplete.
			ex.markIncomplete()
			return candidates
		}
		if !scanRuleMatches(entry.pattern, fieldValue, sensitivityMode) {
			continue
		}
		add(entry.pair)
	}

	return candidates
}

// groupProgress tracks how many indexed conditions of one rule group have
// produced entries for the current event. counted remembers which condition
// keys already produced a regex hit so a compound condition with multiple
// field representations is only counted once.
type groupProgress struct {
	seen       int
	required   int
	guaranteed bool
	failed     bool
	counted    map[string]struct{}
}

// ruleProgress tracks candidate progress for one rule.
type ruleProgress struct {
	rule       *ThreatRule
	priority   Priority
	guaranteed bool
	state      map[int]*groupProgress
}

// aggregateFreeCandidates merges free entries (value hits and matched scan
// rules) into per-rule progress. Default-bucket entries use group slot -1 with
// required 0 and therefore always satisfy their rule.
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
		if pair.guaranteed {
			gs.guaranteed = true
		}
		if gs.seen >= gs.required && gs.guaranteed {
			progress.guaranteed = true
		}
	}
	return byID
}

// evaluatePendingRegex evaluates indexed regex conditions only for groups that
// can still be satisfied: their value/scan conditions have all produced hits,
// or the group has no value conditions at all. Groups whose value conditions
// failed are skipped entirely, avoiding regex evaluation for rules that cannot
// match anyway.
func (tm *Engine) evaluatePendingRegex(event map[string]string, tree *ruleTree, primaryFields []string, aggregates map[string]*ruleProgress, ex *matchExecution) {
	for _, fieldName := range primaryFields {
		if ex.exhausted() {
			// Budget covers field processing (review P1-5): remaining
			// fields stay unevaluated and the run is flagged incomplete.
			ex.markIncomplete()
			break
		}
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
			// Phase-2 AC prefilter: one scan per (fieldNode, value) produces
			// request-local literal presence facts; scan == nil means AC is
			// skipped or was aborted past the deadline and every regex takes
			// the original path.
			fp := fieldNode.prefilter
			var scan *fieldScan
			if fp != nil {
				scan = tm.scanFieldPrefilter(fp, fieldValue, ex)
				if ex.exhausted() {
					// The AC scan overran or was aborted past the deadline
					// (review round-2 P1-4): do not walk this field's regex
					// rules at all — each would only be budget-skipped.
					// scanFieldPrefilter has already flagged the run
					// incomplete (an aborted scan's facts are discarded).
					break
				}
			}
			for idx, regexNode := range fieldNode.regexRules {
				if ex.exhausted() {
					// Round-4 P1-2: stop the regex-node traversal itself once
					// the budget is gone. matchRegexBudgeted would return
					// errBudgetExhausted for every remaining node, so looping
					// over them only burns time proportional to the rule
					// count. Unexamined conditions stay unknown, never a
					// confirmed miss; the run is flagged incomplete.
					ex.markIncomplete()
					break
				}
				progress, known := aggregates[regexNode.ruleID]
				var gs *groupProgress
				seen := 0
				required := regexNode.groupIndexedFields
				if known {
					gs = progress.state[regexNode.groupIndex]
					if gs != nil {
						if gs.failed || gs.seen >= gs.required {
							continue
						}
						seen = gs.seen
						required = gs.required
					}
				}
				if seen < required-regexNode.regexCount {
					continue
				}
				matched, err := tm.matchRegexPrefiltered(fp, idx, scan, regexNode, fieldValue, ex)
				if err == nil && matched {
					if !known {
						progress = &ruleProgress{
							rule:     regexNode.rule,
							priority: regexNode.priority,
							state:    make(map[int]*groupProgress),
						}
						aggregates[regexNode.ruleID] = progress
					}
					if gs == nil {
						gs = &groupProgress{required: required, guaranteed: regexNode.guaranteed}
						progress.state[regexNode.groupIndex] = gs
					} else if regexNode.guaranteed {
						gs.guaranteed = true
					}
					if gs.counted == nil {
						gs.counted = make(map[string]struct{}, 1)
					}
					if _, duplicate := gs.counted[regexNode.condKey]; !duplicate {
						gs.counted[regexNode.condKey] = struct{}{}
						gs.seen++
						if gs.seen >= gs.required && gs.guaranteed {
							progress.guaranteed = true
						}
					}
					continue
				}
				if err == nil && regexNode.groupIsAND && gs != nil {
					// A true negative makes an AND group unsatisfiable; skip
					// its remaining regex conditions for this event. Errors
					// (timeout, budget skip, other match errors) leave the
					// condition unknown — they must NOT mark the group
					// failed (phase-3 contract, task-book 5.4).
					gs.failed = true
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
		guaranteed := false
		for _, gs := range progress.state {
			if gs.seen >= gs.required {
				satisfied = true
				if gs.guaranteed {
					guaranteed = true
					break
				}
			}
		}
		if satisfied {
			candidates = append(candidates, rulePriorityPair{
				ruleID:     ruleID,
				rule:       progress.rule,
				priority:   progress.priority,
				guaranteed: guaranteed,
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
func (tm *Engine) collectDirectCandidates(event map[string]string, tree *ruleTree, primaryFields []string, sensitivityMode bool, ex *matchExecution) []rulePriorityPair {
	seen := make(map[string]struct{})
	var entries []rulePriorityPair
	appendUnique := func(pair rulePriorityPair) {
		if _, exists := seen[pair.ruleID]; exists {
			return
		}
		seen[pair.ruleID] = struct{}{}
		entries = append(entries, pair)
	}

	// Phase A (round-3 P1-1): collect every O(1) exact-value hit and default
	// bucket entry across ALL fields BEFORE any budget-consuming work. These
	// are the candidates whose index evidence alone proves a hit; their
	// collection cannot be starved by an expensive AC scan on a later field,
	// so the deterministic-hit retention in matchTree always has a candidate
	// to keep even when the budget is spent (no wall-clock assumption).
	//
	// Round-4 P1-3: the bucket traversals are themselves budget-bounded. A
	// bucket can hold an unbounded number of rules, so once the deadline has
	// passed we stop appending; already-collected hits remain, unvisited ones
	// stay unknown and the run is flagged incomplete (never a confirmed miss).
	for _, fieldName := range primaryFields {
		if ex.exhausted() {
			ex.markIncomplete()
			break
		}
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
			if ex.exhausted() {
				ex.markIncomplete()
				break
			}
			fieldValue, present := event[sourceField]
			if !present || fieldValue == "" {
				continue
			}
			if valueNode, ok := fieldNode.valueNodes[fieldValue]; ok {
				for _, rulePair := range valueNode.prioritizedRules {
					if ex.exhausted() {
						ex.markIncomplete()
						break
					}
					appendUnique(rulePair)
				}
			}
		}
	}
	for _, pair := range tree.defaultRulePairs {
		if ex.exhausted() {
			ex.markIncomplete()
			break
		}
		appendUnique(pair)
	}

	// Phase B: budget-gated AC scan, regex verification and scan rules.
	for _, fieldName := range primaryFields {
		if ex.exhausted() {
			// Budget covers field processing too (review P1-5): once the
			// deadline has passed, remaining fields stay unprocessed and
			// the run is flagged incomplete.
			ex.markIncomplete()
			break
		}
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
			// Phase-2 AC prefilter (see evaluatePendingRegex).
			fp := fieldNode.prefilter
			var scan *fieldScan
			if fp != nil {
				scan = tm.scanFieldPrefilter(fp, fieldValue, ex)
				if ex.exhausted() {
					// The AC scan overran or was aborted past the deadline
					// (review round-2 P1-4): stop this field's regex
					// processing; remaining fields stay unprocessed.
					ex.markIncomplete()
					break
				}
			}
			for idx, regexNode := range fieldNode.regexRules {
				if ex.exhausted() {
					// Round-4 P1-2: same traversal-level break as the grouped
					// path — do not walk the remaining regexRules one by one
					// just to receive errBudgetExhausted from each. The run
					// is marked incomplete; unvisited rules stay unknown.
					ex.markIncomplete()
					break
				}
				if _, done := seen[regexNode.ruleID]; done {
					continue
				}
				matched, err := tm.matchRegexPrefiltered(fp, idx, scan, regexNode, fieldValue, ex)
				if err == nil && matched {
					appendUnique(rulePriorityPair{
						ruleID:             regexNode.ruleID,
						rule:               regexNode.rule,
						priority:           regexNode.priority,
						groupIndex:         regexNode.groupIndex,
						groupIndexedFields: regexNode.groupIndexedFields,
						condKey:            regexNode.condKey,
						guaranteed:         regexNode.guaranteed,
					})
				}
			}
			for _, entry := range fieldNode.scanRules {
				// Round-3 P1-3: scan-rule traversal is budget-gated too.
				if ex.exhausted() {
					ex.markIncomplete()
					break
				}
				if scanRuleMatches(entry.pattern, fieldValue, sensitivityMode) {
					appendUnique(entry.pair)
				}
			}
		}
	}
	sortRulePairs(entries)
	return entries
}

func (tm *Engine) matchTree(event map[string]string, sensitivityMode bool) (ThreatRule, bool, int, *matchExecution) {
	state := tm.stateSnapshot()
	if state == nil || state.ruleTree == nil {
		return ThreatRule{}, false, 0, &matchExecution{}
	}
	tree := state.ruleTree
	primaryFields := state.primaryFields

	// Cache-key generation is cache infrastructure, NOT rule-detection work:
	// do it BEFORE the detection budget starts (review round-3 P1-1). Hashing
	// a multi-megabyte event field inside the timed window consumed the whole
	// 25ms budget on slower CI machines before any candidate was collected,
	// dropping already-determined hits. A cache hit needs no budget at all.
	cacheKey := generateCacheKey(event, sensitivityMode)
	if cachedRule, found := tree.ruleCache.Get(cacheKey); found {
		tree.updateHitCount(cachedRule.ID)
		return cachedRule, true, 1, &matchExecution{}
	}

	// The budget clock starts only for actual detection work.
	ex := newMatchExecution(tm.GlobalBudget())
	ex.metrics = &tm.pfMetrics // full-rule regex re-checks account here (P2-2)

	matchAttemptCount := 0
	eventExistingFields := make(map[string]bool, len(event))
	for fieldName := range event {
		eventExistingFields[fieldName] = true
	}

	if !tree.groupedConditions {
		// Every group indexed at most one condition: aggregation cannot
		// filter anything, so verify the collected candidates directly
		// (legacy behaviour, cheapest for small rule sets).
		for _, candidate := range tm.collectDirectCandidates(event, tree, primaryFields, sensitivityMode, ex) {
			if candidate.guaranteed && candidate.rule.Enabled {
				// Round-3 P1-2: the candidate was ALREADY verified during
				// collection (exact hit / AC-confirmed regex / matched scan
				// rule). Decide it before the budget gate and never call
				// matchEx again: a second verification can be budget-refused
				// (MatchTimeout > remaining) and flip a confirmed hit into
				// triUnknown. This mirrors the grouped path above.
				matchAttemptCount++
				tree.updateHitCount(candidate.ruleID)
				if !ex.incomplete {
					tree.ruleCache.Store(cacheKey, *candidate.rule)
				}
				return *candidate.rule, true, matchAttemptCount, ex
			}
			if ex.exhausted() {
				// Verification-needing candidates must not start new regex
				// executions once the budget is gone; they stay unknown and
				// the run is flagged incomplete.
				ex.markIncomplete()
				continue
			}
			if !tm.checkRequiredFields(candidate.rule, eventExistingFields) {
				continue
			}

			matchAttemptCount++
			if candidate.rule.matchEx(event, sensitivityMode, ex) == triTrue {
				tree.updateHitCount(candidate.ruleID)
				if !ex.incomplete {
					// Never cache an incomplete result as a normal hit
					// (review round-2 P1-2): a later cache hit would drop
					// the Incomplete flag and permanently bypass rules that
					// timed out during the first evaluation.
					tree.ruleCache.Store(cacheKey, *candidate.rule)
				}
				return *candidate.rule, true, matchAttemptCount, ex
			}
		}
		return ThreatRule{}, false, matchAttemptCount, ex
	}

	entries := tm.collectIndexedEntriesWithSensitivity(event, tree, primaryFields, sensitivityMode, ex)
	aggregates := aggregateFreeCandidates(entries)
	tm.evaluatePendingRegex(event, tree, primaryFields, aggregates, ex)
	candidates := candidatesFromProgress(aggregates)
	for _, candidate := range candidates {
		if candidate.guaranteed && candidate.rule.Enabled {
			// Index-proven hits survive budget exhaustion (review round-2
			// P1-1, task-book 5.4): candidate.guaranteed means the indexed
			// conditions alone confirm the hit, so returning it starts no
			// regex work and is safe even after the deadline. Whatever
			// truncated the rest of the run keeps its Incomplete flag.
			matchAttemptCount++
			tree.updateHitCount(candidate.ruleID)
			if !ex.incomplete {
				tree.ruleCache.Store(cacheKey, *candidate.rule)
			}
			return *candidate.rule, true, matchAttemptCount, ex
		}
		if ex.exhausted() {
			// Budget exhausted: verification-needing candidates must not
			// start new regex executions; they stay unknown and the run is
			// flagged incomplete. Already-proven candidates were returned
			// above. Keep scanning (cheap, no regex) for a later
			// index-proven candidate.
			ex.markIncomplete()
			continue
		}
		matchAttemptCount++
		if !tm.checkRequiredFields(candidate.rule, eventExistingFields) {
			matchAttemptCount--
			continue
		}
		if candidate.rule.matchEx(event, sensitivityMode, ex) == triTrue {
			tree.updateHitCount(candidate.ruleID)
			if !ex.incomplete {
				tree.ruleCache.Store(cacheKey, *candidate.rule)
			}
			return *candidate.rule, true, matchAttemptCount, ex
		}
	}

	return ThreatRule{}, false, matchAttemptCount, ex
}

// collectIndexedEntries gathers indexed candidate entries for every primary
// field present in the event, then appends the default bucket entries.
func (tm *Engine) collectIndexedEntries(event map[string]string, tree *ruleTree, primaryFields []string) []rulePriorityPair {
	return tm.collectIndexedEntriesWithSensitivity(event, tree, primaryFields, false, nil)
}

func (tm *Engine) collectIndexedEntriesWithSensitivity(event map[string]string, tree *ruleTree, primaryFields []string, sensitivityMode bool, ex *matchExecution) []rulePriorityPair {
	var entries []rulePriorityPair
	for _, fieldName := range primaryFields {
		if ex.exhausted() {
			// Budget covers indexed entry collection too (review round-2
			// P1-4): remaining fields stay uncollected and unknown.
			ex.markIncomplete()
			break
		}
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
			if ex.exhausted() {
				ex.markIncomplete()
				break
			}

			fieldValue, fieldExists := event[sourceField]
			if !fieldExists || fieldValue == "" {
				continue
			}

			entries = append(entries, tm.collectFieldCandidates(fieldNode, fieldValue, sensitivityMode, ex)...)
		}
	}
	// Round-4 P1-3: the default bucket can be large; append it only while
	// budget remains. Entries already collected stay valid; omitted ones
	// remain unknown and the run is marked incomplete rather than reported
	// as a confirmed miss.
	for _, pair := range tree.defaultRulePairs {
		if ex.exhausted() {
			ex.markIncomplete()
			break
		}
		entries = append(entries, pair)
	}
	return entries
}

func (tm *Engine) matchAll(event map[string]string, sensitivityMode bool, maxMatches int) ([]ThreatRule, int, int, *matchExecution) {
	ex := newMatchExecution(tm.GlobalBudget())
	ex.metrics = &tm.pfMetrics // full-rule regex re-checks account here (P2-2)
	state := tm.stateSnapshot()
	if state == nil || state.ruleTree == nil {
		return nil, 0, 0, ex
	}
	tree := state.ruleTree

	var candidates []rulePriorityPair
	if !tree.groupedConditions {
		// Simple trees verify collected candidates directly (see matchTree).
		candidates = tm.collectDirectCandidates(event, tree, state.primaryFields, sensitivityMode, ex)
	} else {
		entries := tm.collectIndexedEntriesWithSensitivity(event, tree, state.primaryFields, sensitivityMode, ex)
		aggregates := aggregateFreeCandidates(entries)
		tm.evaluatePendingRegex(event, tree, state.primaryFields, aggregates, ex)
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
		if candidate.guaranteed && candidate.rule.Enabled {
			// Index-proven hits survive budget exhaustion (review round-2
			// P1-1): returning them starts no regex work, so already
			// determined results are kept even past the deadline.
			attemptedRules++
			tree.updateHitCount(candidate.ruleID)
			totalMatches++
			if maxMatches < 1 || len(matched) < maxMatches {
				matched = append(matched, *candidate.rule)
			}
			continue
		}
		if ex.exhausted() {
			// Budget exhausted: verification-needing candidates must not
			// start new regex executions; they stay unknown and the run is
			// flagged incomplete. Already-proven candidates were kept above
			// (review round-2 P1-1, task-book 5.4).
			ex.markIncomplete()
			continue
		}
		attemptedRules++
		if !tm.checkRequiredFields(candidate.rule, existingFields) {
			attemptedRules--
			continue
		}
		if candidate.rule.matchEx(event, sensitivityMode, ex) != triTrue {
			continue
		}
		tree.updateHitCount(candidate.ruleID)
		totalMatches++
		if maxMatches < 1 || len(matched) < maxMatches {
			matched = append(matched, *candidate.rule)
		}
	}
	return matched, totalMatches, attemptedRules, ex
}

// checkRequiredFields checks whether event data contains fields needed by a rule.
func (tm *Engine) checkRequiredFields(rule *ThreatRule, existingFields map[string]bool) bool {
	if rule == nil {
		return false
	}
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
