package fireeye

import (
	"sort"
	"strings"
	"testing"
	"time"
)

func TestRealworldIndexDiagnostics(t *testing.T) {
	engine := newRealworldEngine(t)
	state := engine.stateSnapshot()
	if state == nil || state.ruleTree == nil {
		t.Fatal("engine state missing")
	}
	tree := state.ruleTree
	t.Logf("total rules loaded: %d", len(loadRealworldRules(t)))
	t.Logf("default bucket rules: %d", len(tree.defaultRulePairs))
	fieldCounts := map[string][3]int{}
	for fieldName, node := range tree.fieldNodes {
		fieldCounts[fieldName] = [3]int{len(node.valueNodes), len(node.regexRules), len(node.scanRules)}
	}
	keys := make([]string, 0, len(fieldCounts))
	for k := range fieldCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c := fieldCounts[k]
		t.Logf("field %s: valueNodes=%d regexRules=%d scanRules=%d", k, c[0], c[1], c[2])
	}
	existing := map[string]bool{}
	for k := range realworldEvents()["nuclei-noise"] {
		existing[k] = true
	}
	inDefault := 0
	for _, pair := range tree.defaultRulePairs {
		if checkRequiredFieldsForTest(pair.rule, existing) {
			inDefault++
		}
	}
	t.Logf("default bucket rules with required fields present on noise event: %d", inDefault)
}

func checkRequiredFieldsForTest(rule ThreatRule, existing map[string]bool) bool {
	if len(rule.Groups) == 0 {
		logic := GroupLogicOR
		if rule.RequireAll {
			logic = GroupLogicAND
		}
		return ruleSetHasRequiredFields(rule.Rules, logic, existing)
	}
	for _, group := range rule.Groups {
		if ruleSetHasRequiredFields(group.Rules, group.Logic, existing) {
			return true
		}
	}
	return false
}

func TestRealworldAggregateCandidates(t *testing.T) {
	engine := newRealworldEngine(t)
	state := engine.stateSnapshot()
	tree := state.ruleTree
	for name, event := range realworldEvents() {
		entries := engine.collectIndexedEntries(event, tree, state.primaryFields)
		candidates := aggregateGroupCandidates(entries)
		byPriority := map[Priority]int{}
		for _, c := range candidates {
			byPriority[c.priority]++
		}
		t.Logf("event %s: entries=%d aggregated_candidates=%d priorities=%v", name, len(entries), len(candidates), byPriority)
	}
}

func TestRealworldPhaseTiming(t *testing.T) {
	engine := newRealworldEngine(t)
	state := engine.stateSnapshot()
	tree := state.ruleTree
	for name, event := range realworldEvents() {
		start := time.Now()
		entries := engine.collectIndexedEntries(event, tree, state.primaryFields)
		collectUs := time.Since(start).Microseconds()
		start = time.Now()
		aggregates := aggregateFreeCandidates(entries)
		tm := engine
		tm.evaluatePendingRegex(event, tree, state.primaryFields, aggregates)
		candidates := candidatesFromProgress(aggregates)
		aggregateUs := time.Since(start).Microseconds()
		existing := map[string]bool{}
		for k := range event {
			existing[k] = true
		}
		start = time.Now()
		matched := 0
		for _, candidate := range candidates {
			if candidate.rule.match(event, false) {
				matched++
			}
		}
		verifyUs := time.Since(start).Microseconds()
		t.Logf("event %s: collect=%dus aggregate=%dus verify=%dus (candidates=%d matched=%d)", name, collectUs, aggregateUs, verifyUs, len(candidates), matched)
	}
}

func TestRealworldCandidateCount(t *testing.T) {
	engine := newRealworldEngine(t)
	state := engine.stateSnapshot()
	tree := state.ruleTree
	for name, event := range realworldEvents() {
		existing := map[string]bool{}
		for k := range event {
			existing[k] = true
		}
		total := 0
		for _, fieldName := range state.primaryFields {
			fieldNode, ok := tree.fieldNodes[fieldName]
			if !ok {
				continue
			}
			for _, sub := range strings.Split(fieldName, "|") {
				v, present := event[strings.TrimSpace(sub)]
				if !present || v == "" {
					continue
				}
				total += len(engine.collectFieldCandidates(fieldNode, v, tree))
			}
		}
		attempts := 0
		engine.DetectDetailed(event)
		_ = attempts
		t.Logf("event %s: indexed candidates=%d + default bucket=%d", name, total, len(tree.defaultRulePairs))
	}
}
