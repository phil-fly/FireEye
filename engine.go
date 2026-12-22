package fireeye

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Engine owns rule loading, indexing, and detection state.
type Engine struct {
	state *engineState
	mu    sync.RWMutex

	// AC prefilter (phase-2): the index lives inside the published
	// engineState snapshot (fieldNode.prefilter, build-time immutable);
	// only this runtime toggle and the counters are mutable here.
	prefilterOn atomic.Bool
	pfMetrics   prefilterMetrics

	// Global budget (phase-3): soft deadline for one Detect/DetectAll call.
	// 0 (default) disables the budget entirely — behaviour identical to the
	// phase-2 engine. See resource.go for the contract.
	budgetNanos atomic.Int64
}

// SetGlobalBudget bounds one Detect/DetectAll execution with a soft deadline.
// This is a soft budget: a regex already started may run up to its own
// MatchTimeout (default 100ms), so the deadline overshoot is bounded, not
// zero. When the budget runs out, remaining regex conditions stay unknown and
// the result is flagged Incomplete — it is never reported as a confirmed
// miss. A value <= 0 disables the budget.
func (t *Engine) SetGlobalBudget(d time.Duration) {
	if d < 0 {
		d = 0
	}
	t.budgetNanos.Store(int64(d))
}

// GlobalBudget returns the currently configured budget (0 = disabled).
func (t *Engine) GlobalBudget() time.Duration {
	return time.Duration(t.budgetNanos.Load())
}

// ResetMatchCache drops every cached positive detection result. The next
// detection re-evaluates from the full index. Useful for cache-isolated
// measurements and for callers that must guarantee a fresh evaluation.
func (t *Engine) ResetMatchCache() {
	if t == nil {
		return
	}
	state := t.stateSnapshot()
	if state != nil && state.ruleTree != nil {
		state.ruleTree.ruleCache.reset()
	}
}

// prefilterMetrics are the phase-2 observation counters (task 4.7). All are
// monotonic since engine creation and safe for concurrent use. Metric
// scopes follow review round-2 P2-1: originalRegexEligibleCount is the
// denominator of the full reduction rate R (it includes unextractable,
// no-literal and fallback-path regexes that totalRegexChecks excludes).
type prefilterMetrics struct {
	acOutputCount              atomic.Int64 // automaton raw output events
	uniqueLiteralHitCount      atomic.Int64 // distinct leaf-presence facts set
	uniqueCandidateCount       atomic.Int64 // regexNodes that must execute after cond eval
	acExcludedCount            atomic.Int64 // regexNodes skipped by cond=false
	totalRegexChecks           atomic.Int64 // regexNodes consulted with a usable AC condition (prefilterable)
	originalRegexEligibleCount atomic.Int64 // regex conditions the original path would execute (all matchRegexPrefiltered calls)
	regexExecutedCount         atomic.Int64 // regex conditions that actually entered regexp2
	regexExecutedNanos         atomic.Int64 // cumulative time spent inside regexp2 on the indexed path
	acScanNanos                atomic.Int64 // cumulative time spent inside AC automaton scans
}

// PrefilterStats returns a snapshot of the AC prefilter counters.
type PrefilterStats struct {
	ACOutputCount         int64 `json:"ac_output_count"`
	UniqueLiteralHitCount int64 `json:"unique_literal_hit_count"`
	UniqueCandidateCount  int64 `json:"unique_candidate_count"`
	ACExcludedCount       int64 `json:"ac_excluded_count"`
	// TotalRegexChecks counts regex conditions with a usable compiled AC
	// condition (prefilterable opportunities). Use OriginalRegexEligibleCount
	// as the denominator of the full reduction rate.
	TotalRegexChecks           int64 `json:"total_regex_checks"`
	OriginalRegexEligibleCount int64 `json:"original_regex_eligible_count"`
	RegexExecutedCount         int64 `json:"regex_executed_count"`
	RegexExecutedNanos         int64 `json:"regex_executed_nanos"`
	ACScanNanos                int64 `json:"ac_scan_nanos"`
	Enabled                    bool  `json:"enabled"`
}

func (t *Engine) PrefilterStats() PrefilterStats {
	return PrefilterStats{
		ACOutputCount:              t.pfMetrics.acOutputCount.Load(),
		UniqueLiteralHitCount:      t.pfMetrics.uniqueLiteralHitCount.Load(),
		UniqueCandidateCount:       t.pfMetrics.uniqueCandidateCount.Load(),
		ACExcludedCount:            t.pfMetrics.acExcludedCount.Load(),
		TotalRegexChecks:           t.pfMetrics.totalRegexChecks.Load(),
		OriginalRegexEligibleCount: t.pfMetrics.originalRegexEligibleCount.Load(),
		RegexExecutedCount:         t.pfMetrics.regexExecutedCount.Load(),
		RegexExecutedNanos:         t.pfMetrics.regexExecutedNanos.Load(),
		ACScanNanos:                t.pfMetrics.acScanNanos.Load(),
		Enabled:                    t.prefilterOn.Load(),
	}
}

// SetPrefilterEnabled toggles the AC prefilter at runtime. Disabling it
// falls back to the original regex path for every fieldNode (used for
// before/after verification and benchmarks).
func (t *Engine) SetPrefilterEnabled(enabled bool) {
	t.prefilterOn.Store(enabled)
}

type priorityRuleCache struct {
	priority  Priority
	ruleCache *ruleCache
}

// NewEngine creates an empty rule engine.
func NewEngine() *Engine {
	e := &Engine{
		state: newEngineState(nil),
	}
	e.prefilterOn.Store(true)
	return e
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
	rules, totalMatches, attemptedRules, ex := t.matchAll(eventData, opts.SensitiveFieldsMatchByPresence, opts.MaxMatches)
	processingTimeUs := time.Since(checkStartTime).Microseconds()

	result := MultiDetectionResult{
		Matches:              make([]DetectionMatch, 0, len(rules)),
		TotalMatches:         totalMatches,
		Truncated:            totalMatches > len(rules),
		AttemptedRules:       attemptedRules,
		ProcessingTimeMicros: processingTimeUs,
		Incomplete:           ex.incomplete,
		TimeoutCount:         int(ex.timeoutRegexCount),
		SkippedRegexCount:    int(ex.skippedRegexCount),
		OtherErrorCount:      int(ex.otherErrorCount),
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
	matchedRule, _, matchedRulesCount, ex := t.matchTree(eventData, sensitivityMode)
	processingTimeUs := time.Since(checkStartTime).Microseconds()

	result := matchedRule.buildDetectionResult(eventData, processingTimeUs, matchedRulesCount)
	result.Incomplete = ex.incomplete
	result.TimeoutCount = int(ex.timeoutRegexCount)
	result.SkippedRegexCount = int(ex.skippedRegexCount)
	result.OtherErrorCount = int(ex.otherErrorCount)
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
