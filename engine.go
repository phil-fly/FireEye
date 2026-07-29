package fireeye

import (
	"strings"
	"sync"
	"time"
)

// Engine owns rule loading, indexing, and detection state.
type Engine struct {
	state *engineState
	mu    sync.RWMutex
}

type priorityRuleCache struct {
	priority  Priority
	ruleCache *ruleCache
}

// NewEngine creates an empty rule engine.
func NewEngine() *Engine {
	return &Engine{
		state: newEngineState(nil),
	}
}

// Detect detects one event using value comparison for sensitive fields.
func (t *Engine) Detect(eventData map[string]string) DetectionResult {
	return t.DetectWithOptions(eventData, DetectionOptions{})
}

// DetectDetailed returns the detection result and the matched rule.
func (t *Engine) DetectDetailed(eventData map[string]string) (DetectionResult, ThreatRule) {
	return t.DetectDetailedWithOptions(eventData, DetectionOptions{})
}

// DetectWithOptions detects one event using explicit operation options.
func (t *Engine) DetectWithOptions(eventData map[string]string, opts DetectionOptions) DetectionResult {
	detection, _ := t.detect(eventData, opts.SensitiveFieldsMatchByPresence)
	return detection
}

// DetectDetailedWithOptions detects one event and returns a cloned matched rule.
func (t *Engine) DetectDetailedWithOptions(eventData map[string]string, opts DetectionOptions) (DetectionResult, ThreatRule) {
	result, matchedRule := t.detect(eventData, opts.SensitiveFieldsMatchByPresence)
	return result, cloneThreatRule(matchedRule)
}

// DetectCandidatesDetailed returns a bounded, stable list of every rule that
// fully matches the event. Returned rules are clones and can be safely mutated.
func (t *Engine) DetectCandidatesDetailed(eventData map[string]string, maxCandidates int) CandidateDetectionResult {
	return t.DetectCandidatesDetailedWithOptions(eventData, CandidateDetectionOptions{MaxCandidates: maxCandidates})
}

// DetectCandidatesDetailedWithOptions is the configurable multi-candidate API.
func (t *Engine) DetectCandidatesDetailedWithOptions(eventData map[string]string, opts CandidateDetectionOptions) CandidateDetectionResult {
	checkStartTime := time.Now()
	rules, attemptedRules := t.matchCandidates(eventData, opts.SensitiveFieldsMatchByPresence)
	processingTimeUs := time.Since(checkStartTime).Microseconds()

	result := CandidateDetectionResult{
		TotalMatches:         len(rules),
		AttemptedRules:       attemptedRules,
		ProcessingTimeMicros: processingTimeUs,
	}
	limit := len(rules)
	if opts.MaxCandidates > 0 && limit > opts.MaxCandidates {
		limit = opts.MaxCandidates
		result.Truncated = true
	}
	result.Candidates = make([]MatchCandidate, 0, limit)
	for index, rule := range rules[:limit] {
		result.Candidates = append(result.Candidates, MatchCandidate{
			Detection:   rule.buildDetectionResult(eventData, processingTimeUs, attemptedRules),
			Rule:        cloneThreatRule(rule),
			Priority:    rule.Priority,
			StableOrder: index,
		})
	}
	return result
}

func (t *Engine) detect(eventData map[string]string, sensitivityMode bool) (DetectionResult, ThreatRule) {
	var matchedRule ThreatRule
	checkStartTime := time.Now()
	matchedRule, _, matchedRulesCount := t.matchTree(eventData, sensitivityMode)
	processingTimeUs := time.Since(checkStartTime).Microseconds()

	result := matchedRule.buildDetectionResult(eventData, processingTimeUs, matchedRulesCount)
	return result, matchedRule
}

// IndexStats returns an inspection snapshot without exposing index internals.
func (tm *Engine) IndexStats() IndexStats {
	if tm == nil {
		return IndexStats{}
	}
	state := tm.stateSnapshot()
	if state == nil || state.ruleTree == nil {
		return IndexStats{}
	}
	return state.ruleTree.stats()
}

// RebuildIndex rebuilds the match index from the current rule snapshot.
func (tm *Engine) RebuildIndex() {
	if tm == nil {
		return
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	next := tm.state.cloneWithSharedRuleCaches()
	next.rebuildRuleTree()
	tm.state = next
}

// SetPrimaryFields replaces the ordered fields used to build the rule index.
func (tm *Engine) SetPrimaryFields(fields []string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	next := tm.state.cloneWithSharedRuleCaches()
	next.primaryFields = normalizePrimaryFields(fields)
	next.rebuildRuleTree()
	tm.state = next
}

// PrimaryFields returns a snapshot of the ordered index fields.
func (tm *Engine) PrimaryFields() []string {
	state := tm.stateSnapshot()
	if state == nil {
		return nil
	}
	return append([]string(nil), state.primaryFields...)
}

func normalizePrimaryFields(fields []string) []string {
	result := make([]string, 0, len(fields))
	seen := make(map[string]struct{}, len(fields))
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		if _, exists := seen[field]; exists {
			continue
		}
		seen[field] = struct{}{}
		result = append(result, field)
	}
	return result
}
