package fireeye

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime/pprof"
	"testing"
)

func runCPUProfile(f *os.File, body func()) error {
	if err := pprof.StartCPUProfile(f); err != nil {
		return err
	}
	defer pprof.StopCPUProfile()
	body()
	return nil
}

// realworldBenchFixturePath points to a Manager-format deception rule library
// export (page items of /rules/by-tag-type/<tag>). The benchmark is skipped
// when the fixture file is absent so CI stays green.
const realworldBenchFixturePath = "/tmp/fe-rules-2303.json"

type benchLibraryItem struct {
	RuleID    string `json:"rule_id"`
	And       bool   `json:"and"`
	Enabled   bool   `json:"enabled"`
	Priority  any    `json:"priority"`
	EventType string `json:"event_type"`
	Groups    []struct {
		Logic string `json:"logic"`
		Rules map[string]struct {
			Type   string `json:"type"`
			Data   []any  `json:"data"`
			Negate bool   `json:"negate"`
		} `json:"rules"`
	} `json:"groups"`
}

// loadRealworldRulesOptional reads the local real-corpus fixture without
// skipping (review round-2 P1-3): tests that must run regardless of the
// fixture call this and decide on ok themselves. Only tests whose entire
// purpose is the real corpus may use the skipping loadRealworldRules.
func loadRealworldRulesOptional(t testing.TB) ([]ThreatRule, bool) {
	t.Helper()
	raw, err := os.ReadFile(realworldBenchFixturePath)
	if err != nil {
		t.Logf("real-corpus fixture %s not available: %v", realworldBenchFixturePath, err)
		return nil, false
	}
	var items []benchLibraryItem
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	rules := make([]ThreatRule, 0, len(items))
	for _, item := range items {
		groups := make([]RuleGroup, 0, len(item.Groups))
		for _, g := range item.Groups {
			fieldRules := make(map[string]Rule, len(g.Rules))
			for field, fr := range g.Rules {
				fieldRules[field] = Rule{
					Type:   MatchType(fr.Type),
					Values: fr.Data,
					Negate: fr.Negate,
				}
			}
			groups = append(groups, RuleGroup{Logic: GroupLogic(g.Logic), Rules: fieldRules})
		}
		rules = append(rules, ThreatRule{
			ID:         item.RuleID,
			Enabled:    item.Enabled,
			RequireAll: item.And,
			EventType:  item.EventType,
			Groups:     groups,
		})
	}
	return rules, true
}

// loadRealworldRules loads the real-corpus fixture and skips the test when
// it is absent. NEVER use it to gate tests that must also run in CI —
// Skipf ends the test outright (review round-2 P1-3).
func loadRealworldRules(t testing.TB) []ThreatRule {
	t.Helper()
	rules, ok := loadRealworldRulesOptional(t)
	if !ok {
		t.Skipf("fixture %s not available", realworldBenchFixturePath)
	}
	return rules
}

func newRealworldEngine(tb testing.TB) *Engine {
	tb.Helper()
	rules := loadRealworldRules(tb)
	engine := NewEngine()
	engine.SetPrimaryFields([]string{"Method", "Path", "URI", "RawQuery", "RequestBody"})
	if err := engine.ReplaceRules(RuleBundle{
		GlobalConfig: NewGlobalConfig(),
		Rules:        rules,
	}, LoadOptions{}); err != nil {
		tb.Fatalf("replace rules: %v", err)
	}
	return engine
}

func realworldEvents() map[string]map[string]string {
	return map[string]map[string]string{
		"sql-scan": {
			"Method":     "GET",
			"Path":       "/index.php",
			"URI":        "http://192.168.65.3:18091/index.php",
			"RawQuery":   "id=1%20union%20select%201,2,3--",
			"Host":       "192.168.65.3:18091",
			"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
		},
		"wp-probe": {
			"Method":     "GET",
			"Path":       "/wp-content/plugins/infusionsoft/readme.txt",
			"URI":        "http://192.168.65.3:18091/wp-content/plugins/infusionsoft/readme.txt",
			"RawQuery":   "",
			"Host":       "192.168.65.3:18091",
			"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
		},
		"wp-exploit": {
			"Method":     "GET",
			"Path":       "/wp-admin/admin-post.php",
			"URI":        "http://192.168.65.3:18091/wp-admin/admin-post.php",
			"RawQuery":   "page=mainwp-setup&step=purchase_extension",
			"Host":       "192.168.65.3:18091",
			"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
		},
		"nuclei-noise": {
			"Method":     "GET",
			"Path":       "/zzh7sk1i3y-no-match-path/aaaa/bbbb",
			"URI":        "http://192.168.65.3:18091/zzh7sk1i3y-no-match-path/aaaa/bbbb",
			"RawQuery":   "q=zzh7sk1i3y=\\\\x27\\\\x2d\\\\x2d&x=yk60rnn9qc",
			"Host":       "192.168.65.3:18091",
			"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
		},
	}
}

func TestRealworldEngineSanity(t *testing.T) {
	engine := newRealworldEngine(t)
	events := realworldEvents()
	matchedWp := false
	for _, name := range []string{"wp-probe", "wp-exploit"} {
		result, rule := engine.DetectDetailed(events[name])
		if result.Matched {
			matchedWp = true
			t.Logf("%s matched rule id=%s", name, rule.ID)
		}
	}
	if !matchedWp {
		t.Fatal("expected at least one wp event to match")
	}
	for name, event := range events {
		result, _ := engine.DetectDetailed(event)
		t.Logf("%s matched=%v elapsed_us=%d", name, result.Matched, result.ProcessingTimeMicros)
	}
}

func benchPrefilterOn(b testing.TB, engine *Engine) {
	if os.Getenv("FIREEYE_BENCH_PREFILTER") == "off" {
		engine.SetPrefilterEnabled(false)
	}
}

func BenchmarkRealworldDetect(b *testing.B) {
	engine := newRealworldEngine(b)
	benchPrefilterOn(b, engine)
	events := realworldEvents()
	for name, event := range events {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				engine.Detect(event)
			}
		})
	}
}

// BenchmarkRealworldDetectCold measures full cold evaluations: the
// positive-result cache is reset outside the timed section before every
// iteration, so a matching event is never measured as a cache hit
// (review 三.3).
func BenchmarkRealworldDetectCold(b *testing.B) {
	engine := newRealworldEngine(b)
	benchPrefilterOn(b, engine)
	events := realworldEvents()
	for name, event := range events {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				engine.ResetMatchCache()
				b.StartTimer()
				engine.Detect(event)
			}
		})
	}
}

func BenchmarkRealworldDetectSequential(b *testing.B) {
	engine := newRealworldEngine(b)
	events := realworldEvents()
	names := make([]string, 0, len(events))
	for name := range events {
		names = append(names, name)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		engine.Detect(events[names[i%len(names)]])
	}
}

func TestRealworldEngineProfileDump(t *testing.T) {
	if os.Getenv("FIREEYE_PROFILE_OUT") == "" {
		t.Skip("set FIREEYE_PROFILE_OUT=<dir> to dump CPU/mem profiles")
	}
	outDir := os.Getenv("FIREEYE_PROFILE_OUT")
	engine := newRealworldEngine(t)
	events := realworldEvents()
	names := make([]string, 0, len(events))
	for name := range events {
		names = append(names, name)
	}
	for i := 0; i < 2000; i++ {
		engine.Detect(events[names[i%len(names)]])
	}
	cpuFile := fmt.Sprintf("%s/cpu.prof", outDir)
	if err := dumpCPUProfile(engine, events, names, cpuFile); err != nil {
		t.Fatalf("cpu profile: %v", err)
	}
	t.Logf("profiles written to %s", outDir)
}

func dumpCPUProfile(engine *Engine, events map[string]map[string]string, names []string, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return runCPUProfile(f, func() {
		for i := 0; i < 30000; i++ {
			engine.Detect(events[names[i%len(names)]])
		}
	})
}
