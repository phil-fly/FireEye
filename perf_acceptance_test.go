package fireeye

import (
	"runtime"
	"sort"
	"syscall"
	"testing"
	"time"
)

// perf_acceptance_test.go delivers the phase-3 performance acceptance data
// that the PR review round 2 (P2-2) found missing: regex-time-weighted
// reduction rate R_t, latency percentiles p50/p95/p99, AC scan cost,
// CPU and memory footprint, and automaton memory. It runs against the
// local real-corpus fixture (skipped when absent — it is a local
// acceptance tool, the CI gate is TestCICorpusPrefilterEquivalence).
//
// Run: go test -run TestPerformanceAcceptance -v .

type latencySamples []float64 // microseconds

func (s latencySamples) pct(p float64) float64 {
	if len(s) == 0 {
		return 0
	}
	sorted := append(latencySamples(nil), s...)
	sort.Float64s(sorted)
	idx := int(p/100*float64(len(sorted)-1) + 0.5)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

type perfEventResult struct {
	name       string
	offP50     float64
	offP95     float64
	offP99     float64
	onP50      float64
	onP95      float64
	onP99      float64
	speedupP50 float64
}

// TestPerformanceAcceptance produces the acceptance report per event over
// the real corpus with cache-cold iterations (ResetMatchCache outside the
// timed section).
func TestPerformanceAcceptance(t *testing.T) {
	rules, ok := loadRealworldRulesOptional(t)
	if !ok {
		t.Skip("performance acceptance needs the local real-corpus fixture")
	}
	events := realworldEvents()
	const iterations = 300

	build := func(on bool) *Engine {
		engine := NewEngine()
		engine.SetPrimaryFields([]string{"Method", "Path", "URI", "RawQuery", "RequestBody"})
		if err := engine.ReplaceRules(RuleBundle{
			GlobalConfig: NewGlobalConfig(),
			Rules:        rules,
		}, LoadOptions{}); err != nil {
			t.Fatalf("replace rules: %v", err)
		}
		engine.SetPrefilterEnabled(on)
		return engine
	}
	engines := map[bool]*Engine{false: build(false), true: build(true)}

	// Automaton memory footprint: states, output entries, byte estimate.
	var states, outEntries, acBytes int64
	for _, fn := range engines[true].stateSnapshot().ruleTree.fieldNodes {
		if fn.prefilter == nil {
			continue
		}
		for _, a := range []*acAutomaton{fn.prefilter.sensitive, fn.prefilter.folded} {
			if a == nil {
				continue
			}
			states += int64(len(a.trans))
			for _, o := range a.out {
				outEntries += int64(len(o))
			}
			// Rough estimate per state: fail link 4B + out slice header 24B
			// + map header ~50B + per transition entry ~50B.
			for _, m := range a.trans {
				acBytes += 4 + 24 + 50 + 50*int64(len(m))
			}
		}
	}

	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	ruBefore := getrusageNow()

	// Regex-time counters are engine-lifetime CUMULATIVE values, not
	// per-event deltas. Snapshot them ONCE before the workload and ONCE
	// after; the difference is the total regexp2 time for all events
	// (review round-3 P2-2: summing per-event snapshots double-counted).
	// Event iteration order therefore cannot affect the aggregate.
	regexNanosOffBefore := engines[false].PrefilterStats().RegexExecutedNanos
	regexNanosOnBefore := engines[true].PrefilterStats().RegexExecutedNanos

	results := make([]perfEventResult, 0, len(events))
	for name, event := range events {
		samples := map[bool]latencySamples{false: nil, true: nil}
		for _, on := range []bool{false, true} {
			engine := engines[on]
			for i := 0; i < iterations; i++ {
				engine.ResetMatchCache()
				start := time.Now()
				engine.Detect(event)
				samples[on] = append(samples[on], float64(time.Since(start).Microseconds()))
			}
		}
		results = append(results, perfEventResult{
			name:   name,
			offP50: samples[false].pct(50), offP95: samples[false].pct(95), offP99: samples[false].pct(99),
			onP50: samples[true].pct(50), onP95: samples[true].pct(95), onP99: samples[true].pct(99),
			speedupP50: samples[false].pct(50) / samples[true].pct(50),
		})
	}
	ruAfter := getrusageNow()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	stOn := engines[true].PrefilterStats()
	stOff := engines[false].PrefilterStats()
	totalRegexOff := stOff.RegexExecutedNanos - regexNanosOffBefore
	totalRegexOn := stOn.RegexExecutedNanos - regexNanosOnBefore
	rt := 1.0
	if totalRegexOff > 0 {
		rt = 1 - float64(totalRegexOn)/float64(totalRegexOff)
	}
	rFull := 0.0
	if stOn.OriginalRegexEligibleCount > 0 {
		rFull = float64(stOn.ACExcludedCount) / float64(stOn.OriginalRegexEligibleCount)
	}
	coverage := 0.0
	if stOn.OriginalRegexEligibleCount > 0 {
		coverage = float64(stOn.TotalRegexChecks) / float64(stOn.OriginalRegexEligibleCount)
	}

	t.Logf("=== Performance acceptance (real corpus, %d rules, cache-cold x%d) ===", len(rules), iterations)
	for _, r := range results {
		t.Logf("%-14s p50 off=%9.0fµs on=%8.0fµs (%5.1fx)  p95 off=%9.0f on=%8.0f  p99 off=%9.0f on=%8.0f",
			r.name, r.offP50, r.onP50, r.speedupP50, r.offP95, r.onP95, r.offP99, r.onP99)
	}
	t.Logf("R_t (regex-time weighted reduction) = %.1f%% (regex %dµs off -> %dµs on)",
		100*rt, totalRegexOff/1000, totalRegexOn/1000)
	t.Logf("R_full (full-denominator execution reduction) = %.1f%%  coverage = %.1f%% (eligible=%d prefilterable=%d excluded=%d executed=%d)",
		100*rFull, 100*coverage, stOn.OriginalRegexEligibleCount, stOn.TotalRegexChecks, stOn.ACExcludedCount, stOn.RegexExecutedCount)
	t.Logf("AC scan cost: %dµs total (%.1f%% of on-path regex time)", stOn.ACScanNanos/1000,
		100*float64(stOn.ACScanNanos)/float64(max64(totalRegexOn, 1)))
	t.Logf("CPU: user+sys %.2fs;  RSS proxy (runtime Sys): %.1f MB -> %.1f MB",
		(ruAfter - ruBefore).Seconds(), float64(before.Sys)/(1<<20), float64(after.Sys)/(1<<20))
	t.Logf("Automaton: %d states, %d output entries, estimated %.1f MB across %d fieldNode indexes",
		states, outEntries, float64(acBytes)/(1<<20), countPrefilterFieldNodes(engines[true]))
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func countPrefilterFieldNodes(engine *Engine) int {
	n := 0
	for _, fn := range engine.stateSnapshot().ruleTree.fieldNodes {
		if fn.prefilter != nil {
			n++
		}
	}
	return n
}

func getrusageNow() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Sec)*time.Second + time.Duration(ru.Utime.Usec)*time.Microsecond +
		time.Duration(ru.Stime.Sec)*time.Second + time.Duration(ru.Stime.Usec)*time.Microsecond
}
