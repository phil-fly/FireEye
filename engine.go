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

// DetectAllDetailed returns a deterministic list of fully matched rules.
// A positive maxMatches limits the returned list while TotalMatches remains
// complete. Returned rules are clones and can be safely mutated.
func (t *Engine) DetectAllDetailed(eventData map[string]string, maxMatches int) MultiDetectionResult {
	return t.DetectAllDetailedWithOptions(eventData, MultiDetectionOptions{MaxMatches: maxMatches})
}

// DetectAllDetailedWithOptions is the configurable detailed multi-match API.
func (t *Engine) DetectAllDetailedWithOptions(eventData map[string]string, opts MultiDetectionOptions) MultiDetectionResult {
	checkStartTime := time.Now()
	rules, totalMatches, attemptedRules := t.matchAll(eventData, opts.SensitiveFieldsMatchByPresence, opts.MaxMatches)
	processingTimeUs := time.Since(checkStartTime).Microseconds()

	result := MultiDetectionResult{
		Matches:              make([]DetectionMatch, 0, len(rules)),
		TotalMatches:         totalMatches,
		Truncated:            totalMatches > len(rules),
		AttemptedRules:       attemptedRules,
		ProcessingTimeMicros: processingTimeUs,
	}
	for _, rule := range rules {
		result.Matches = append(result.Matches, DetectionMatch{
			Detection: rule.buildDetectionResult(eventData, processingTimeUs, attemptedRules),
			Rule:      cloneThreatRule(rule),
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
