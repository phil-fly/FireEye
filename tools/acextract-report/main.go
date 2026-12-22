// Command acextract-report produces the phase-1 analysis report over the
// real deception rule library fixture:
//
//   - regexp2 compile-entry audit facts (constants, verified by tests)
//   - extraction report: safe-prefilter ratio, fallback reason distribution,
//     syntax node-kind distribution, literal frequency
//   - Top-N slowest regexes under the production compile options
//     (regexp2.RE2 + MatchTimeout 100ms) with catastrophic-backtracking
//     annotation and timeout ledger
//   - estimated regex-evaluation reduction per benchmark event (R and
//     time-weighted R_t), computed on the attach-all model documented below
//
// Usage:
//
//	go run ./tools/acextract-report -fixture /tmp/fe-rules-2303.json -out /tmp/ac-report
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dlclark/regexp2"

	"github.com/phil-fly/FireEye/acextract"
)

// primaryFields must match the Manager deployment (realworld_bench_test.go).
var primaryFields = []string{"Method", "Path", "URI", "RawQuery", "RequestBody"}

// benchEvents mirrors realworldEvents(): the payload corpus used for
// reduction estimates and per-regex timing probes.
var benchEvents = map[string]map[string]string{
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
		"Method":   "GET",
		"Path":     "/zzh7sk1i3y-no-match-path/aaaa/bbbb",
		"URI":      "http://192.168.65.3:18091/zzh7sk1i3y-no-match-path/aaaa/bbbb",
		"RawQuery": "q=zzh7sk1i3y=\\\\x27\\\\x2d\\\\x2d&x=yk60rnn9qc",
		"Host":     "192.168.65.3:18091",
	},
}

// stressInputs are extra timing probes for catastrophic-backtracking and
// high-AC-output scenarios.
var stressInputs = []string{
	strings.Repeat("a", 200),
	strings.Repeat("ab", 100),
	strings.Repeat("abcdefgh", 40),
	strings.Repeat("SELECT UNION DROP -- ", 20),
	"../../../../../etc/passwd%00",
	"<script>alert(1)</script>",
	strings.Repeat("q8wZ9Er2Tt1vLp0xKm3nB7cVd4Fg6h", 10),
}

type patternTiming struct {
	Pattern    string  `json:"pattern"`
	MaxMicros  int64   `json:"max_micros"`
	SumMicros  int64   `json:"sum_micros"`
	Runs       int     `json:"runs"`
	Timeouts   int     `json:"timeouts"`
	ExtractFB  string  `json:"extract_fallback"`
	Literals   int     `json:"literal_count"`
	AvgMicros  float64 `json:"avg_micros"`
}

type eventEstimate struct {
	Event         string             `json:"event"`
	Field         string             `json:"field"`
	Attachments   int                `json:"attachments"`  // (field, pattern) regex evaluations the original path would make
	Skippable     int                `json:"skippable"`    // AST=false on this value
	SkippedMicros float64            `json:"skipped_micros"`
	TotalMicros   float64            `json:"total_micros"`
}

type report struct {
	// audit facts
	Regexp2Version    string `json:"regexp2_version"`
	CompileOptions    string `json:"compile_options"`
	MatchTimeoutMS    int64  `json:"match_timeout_ms"`
	CompileEntry      string `json:"compile_entry"`
	ParserProvenance  string `json:"parser_provenance"`
	// extraction
	RuleCount          int            `json:"rule_count"`
	DistinctPatterns   int            `json:"distinct_patterns"`
	Extractable        int            `json:"extractable"`
	ExtractableRatio   float64        `json:"extractable_ratio"`
	Fallbacks          map[string]int `json:"fallbacks"`
	NodeKinds          map[string]int `json:"node_kinds"`
	LiteralTop         map[string]int `json:"literal_top"`
	MaxLiteralRunes    int            `json:"max_literal_runes"`
	// timing
	TimedPatterns  int             `json:"timed_patterns"`
	TimeoutLedger  int             `json:"timeout_ledger"`
	TopN           []patternTiming `json:"top_n"`
	TimeoutVerified bool           `json:"timeout_100ms_verified"`
	// reduction estimates
	EventEstimates []eventEstimate `json:"event_estimates"`
	R              float64         `json:"estimated_R_overall"`
	Rt             float64         `json:"estimated_Rt_overall"`
	RSubset        float64         `json:"estimated_R_extractable_subset"`
	RtSubset       float64         `json:"estimated_Rt_extractable_subset"`
	AllAttachments int             `json:"all_attachments"`
}

func nodeKindName(k int32) string {
	names := map[int32]string{
		0: "Onerep", 1: "Notonerep", 2: "Setrep", 3: "Oneloop", 4: "Notoneloop",
		5: "Setloop", 6: "Onelazy", 7: "Notonelazy", 8: "Setlazy", 9: "One",
		10: "Notone", 11: "Set", 12: "Multi", 13: "Ref", 14: "Bol", 15: "Eol",
		16: "Boundary", 17: "Nonboundary", 18: "Beginning", 19: "Start",
		20: "EndZ", 21: "End", 22: "Nothing", 23: "Empty", 24: "Alternate",
		25: "Concatenate", 26: "Loop", 27: "Lazyloop", 28: "Capture", 29: "Group",
		30: "Require", 31: "Prevent", 32: "Greedy", 33: "Testref", 34: "Testgroup",
		41: "ECMABoundary", 42: "NonECMABoundary",
	}
	if n, ok := names[k]; ok {
		return n
	}
	return fmt.Sprintf("Kind%d", k)
}

func main() {
	fixture := flag.String("fixture", "/tmp/fe-rules-2303.json", "rule library fixture (bench format)")
	outDir := flag.String("out", "/tmp/ac-report", "output directory")
	topN := flag.Int("top", 30, "top-N slowest patterns to report")
	flag.Parse()

	items, err := acextract.LoadFixture(*fixture)
	if err != nil {
		fatalf("load fixture: %v", err)
	}

	// ---- enumerate all MatchRegexp conditions with their rule field ----
	type attach struct{ pattern string; field string }
	seenPattern := map[string]bool{}
	var patterns []string
	var attachments []attach
	for _, item := range items {
		for _, g := range item.Groups {
			for field, fr := range g.Rules {
				if fr.Type != "regexp" {
					continue
				}
				for _, v := range fr.Data {
					s, ok := v.(string)
					if !ok || s == "" {
						continue
					}
					if !seenPattern[s] {
						seenPattern[s] = true
						patterns = append(patterns, s)
					}
					// Attach-all model: a compound rule field ("Path|URI")
					// evaluates its regex against every covered primary
					// field value (mirrors evaluatePendingRegex /
					// collectDirectCandidates source-field splitting).
					for _, pf := range primaryFields {
						if fieldCovers(field, pf) {
							attachments = append(attachments, attach{s, pf})
						}
					}
				}
			}
		}
	}

	// ---- extraction pass with node-kind audit ----
	nodeKinds := map[string]int{}
	literalFreq := map[string]int{}
	fallbacks := map[string]int{}
	asts := map[string]*acextract.BoolExpr{}
	extractOpts := []acextract.ExtractOption{
		acextract.WithNodeKindCounter(func(kind int32) { nodeKinds[nodeKindName(kind)]++ }),
	}
	maxLit := 0
	var extractable int
	for _, p := range patterns {
		res := acextract.Extract(p, extractOpts...)
		if res.Fallback != acextract.FallbackNone {
			fallbacks[string(res.Fallback)]++
			continue
		}
		extractable++
		asts[p] = res.AST
		for _, l := range res.Literals {
			literalFreq[l]++
			if n := len([]rune(l)); n > maxLit {
				maxLit = n
			}
		}
	}

	// ---- timing pass: production compile options ----
	compileRej := map[string]bool{}
	timings := map[string]*patternTiming{}
	for _, p := range patterns {
		re, err := regexp2.Compile(p, regexp2.RE2)
		if err != nil {
			compileRej[p] = true
			continue
		}
		re.MatchTimeout = 100 * time.Millisecond
		pt := &patternTiming{Pattern: p}
		if ast, ok := asts[p]; ok {
			pt.Literals = len(acextract.Literals(ast))
		} else {
			pt.ExtractFB = "fallback"
		}
		probe := func(val string) {
			if val == "" {
				return
			}
			start := time.Now()
			_, err := re.MatchString(val)
			d := time.Since(start)
			pt.Runs++
			pt.SumMicros += d.Microseconds()
			if d.Microseconds() > pt.MaxMicros {
				pt.MaxMicros = d.Microseconds()
			}
			if err != nil && strings.HasPrefix(err.Error(), "match timeout after") {
				pt.Timeouts++
			}
		}
		for _, ev := range benchEvents {
			for _, pf := range primaryFields {
				probe(ev[pf])
			}
		}
		for _, s := range stressInputs {
			probe(s)
		}
		pt.AvgMicros = float64(pt.SumMicros) / float64(max(1, pt.Runs))
		timings[p] = pt
	}

	// Top-N by max duration
	var top []patternTiming
	for _, pt := range timings {
		top = append(top, *pt)
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].MaxMicros != top[j].MaxMicros {
			return top[i].MaxMicros > top[j].MaxMicros
		}
		return top[i].SumMicros > top[j].SumMicros
	})
	if len(top) > *topN {
		top = top[:*topN]
	}

	// ---- reduction estimates per event/field ----
	// Overall reduction uses ALL regex attachments as the denominator
	// (non-extractable patterns still execute on the original path).
	var totalAttach, totalSkip int
	var allAttach int
	var totalMicros, skippedMicros, allMicros float64
	var estimates []eventEstimate
	for evName, ev := range benchEvents {
		for _, pf := range primaryFields {
			val := ev[pf]
			if val == "" {
				continue
			}
			est := eventEstimate{Event: evName, Field: pf}
			for _, a := range attachments {
				if a.field != pf {
					continue
				}
				est.Attachments++
				allAttach++
				t := timings[a.pattern]
				micros := 20.0 // default per-run estimate when unmeasured
				if t != nil {
					micros = t.AvgMicros
				}
				est.TotalMicros += micros
				allMicros += micros
				if ast, ok := asts[a.pattern]; ok && !acextract.Evaluate(ast, val) {
					est.Skippable++
					totalSkip++
					est.SkippedMicros += micros
					skippedMicros += micros
				}
			}
			totalAttach += est.Attachments
			totalMicros += est.TotalMicros
			if est.Attachments > 0 {
				estimates = append(estimates, est)
			}
		}
	}

	// ---- 100ms timeout effectiveness verification ----
	timeoutOK := verifyTimeout()

	rep := report{
		Regexp2Version:   "github.com/dlclark/regexp2 v1.11.4",
		CompileOptions:   "regexp2.RE2 (0x0200) only; MatchTimeout set post-compile",
		MatchTimeoutMS:   100,
		CompileEntry:     "rule.go compileRegexPattern (single entry; regexCache)",
		ParserProvenance: "acextract/regexsyntax = vendored regexp2 v1.11.4/syntax copy, parsed with RegexOptions RE2 (identical interpretation)",
		RuleCount:        len(items),
		DistinctPatterns: len(patterns),
		Extractable:      extractable,
		ExtractableRatio: float64(extractable) / float64(max(1, len(patterns))),
		Fallbacks:        fallbacks,
		NodeKinds:        nodeKinds,
		LiteralTop:       topLiterals(literalFreq, 50),
		MaxLiteralRunes:  maxLit,
		TimedPatterns:    len(timings),
		TopN:             top,
		TimeoutVerified:  timeoutOK,
		EventEstimates:   estimates,
	}
	rep.AllAttachments = allAttach
	if allAttach > 0 {
		rep.R = float64(totalSkip) / float64(allAttach)
	}
	if allMicros > 0 {
		rep.Rt = skippedMicros / allMicros
	}
	// extractable-subset metrics (what the AC filter achieves on the
	// population it is allowed to filter)
	if totalAttach > 0 {
		rep.RSubset = float64(totalSkip) / float64(totalAttach)
	}
	if totalMicros > 0 {
		rep.RtSubset = skippedMicros / totalMicros
	}

	_ = compileRej // reported only via fallbacks (parse_error)

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatalf("mkdir: %v", err)
	}
	writeJSON(filepath.Join(*outDir, "report.json"), rep)
	writeMD(filepath.Join(*outDir, "report.md"), &rep, len(compileRej))
	fmt.Printf("report written to %s (patterns=%d extractable=%d R=%.1f%% Rt=%.1f%%)\n",
		*outDir, len(patterns), extractable, rep.R*100, rep.Rt*100)
}

func verifyTimeout() bool {
	re, err := regexp2.Compile("x(x+)+y", regexp2.RE2)
	if err != nil {
		return false
	}
	re.MatchTimeout = 100 * time.Millisecond
	start := time.Now()
	_, err = re.MatchString(strings.Repeat("x", 300) + "!")
	return err != nil && strings.HasPrefix(err.Error(), "match timeout after") && time.Since(start) < time.Second
}

func fieldCovers(ruleField, primary string) bool {
	if ruleField == primary {
		return true
	}
	for _, sub := range strings.Split(ruleField, "|") {
		if strings.TrimSpace(sub) == primary {
			return true
		}
	}
	return false
}

func topLiterals(freq map[string]int, n int) map[string]int {
	type kv struct{ k string; v int }
	var l []kv
	for k, v := range freq {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v })
	out := map[string]int{}
	for i, e := range l {
		if i >= n {
			break
		}
		out[e.k] = e.v
	}
	return out
}

func writeJSON(path string, v any) {
	f, err := os.Create(path)
	if err != nil {
		fatalf("create %s: %v", path, err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fatalf("encode: %v", err)
	}
}

func writeMD(path string, rep *report, compileRejects int) {
	var b strings.Builder
	fmt.Fprintf(&b, "# AC 预筛阶段一提取报告（自动生成）\n\n")
	fmt.Fprintf(&b, "- 规则数: %d；去重 regex 模式数: %d；生产编译拒绝: %d\n", rep.RuleCount, rep.DistinctPatterns, compileRejects)
	fmt.Fprintf(&b, "- 可安全预筛模式: %d (%.1f%%)\n", rep.Extractable, rep.ExtractableRatio*100)
	fmt.Fprintf(&b, "- 编译选项: %s；超时: %dms（生效验证: %v）\n\n", rep.CompileOptions, rep.MatchTimeoutMS, rep.TimeoutVerified)
	b.WriteString("## 回退原因分布\n\n| 原因 | 数量 |\n|---|---|\n")
	for _, e := range sortedKeys(rep.Fallbacks) {
		fmt.Fprintf(&b, "| %s | %d |\n", e.k, e.v)
	}
	b.WriteString("\n## 语法节点类型分布\n\n| 节点 | 数量 |\n|---|---|\n")
	for _, e := range sortedKeys(rep.NodeKinds) {
		fmt.Fprintf(&b, "| %s | %d |\n", e.k, e.v)
	}
	b.WriteString("\n## 高频字面量 Top-50\n\n| 字面量 | 出现次数 |\n|---|---|\n")
	for _, e := range sortedKeys(rep.LiteralTop) {
		fmt.Fprintf(&b, "| `%s` | %d |\n", e.k, e.v)
	}
	b.WriteString("\n## 耗时 Top-N（含灾难性回溯标注）\n\n| 模式 | max(ms) | avg(ms) | runs | 超时次数 | 提取状态 |\n|---|---|---|---|---|---|\n")
	for _, pt := range rep.TopN {
		flag := ""
		if pt.Timeouts > 0 {
			flag = "疑似灾难性回溯(超时)"
		} else if pt.MaxMicros > 10000 {
			flag = "高耗时"
		}
		st := "可预筛"
		if pt.ExtractFB != "" {
			st = "回退"
		}
		fmt.Fprintf(&b, "| `%s` | %.1f | %.3f | %d | %d | %s %s |\n", pt.Pattern, float64(pt.MaxMicros)/1000, pt.AvgMicros/1000, pt.Runs, pt.Timeouts, st, flag)
	}
	b.WriteString("\n## 基准事件预估削减（attach-all 模型，见报告正文注意事项）\n\n| 事件 | 字段 | 评估次数 | 可跳过 | 跳过耗时(µs) | 总耗时(µs) |\n|---|---|---|---|---|---|\n")
	for _, e := range rep.EventEstimates {
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %.0f | %.0f |\n", e.Event, e.Field, e.Attachments, e.Skippable, e.SkippedMicros, e.TotalMicros)
	}
	fmt.Fprintf(&b, "\n- R（次数削减率）= %.1f%%；R_t（耗时加权削减率）= %.1f%%\n", rep.R*100, rep.Rt*100)
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		fatalf("write %s: %v", path, err)
	}
}

// sortedKeys returns a map as a deterministic sorted key list.
func sortedKeys(m map[string]int) []struct {
	k string
	v int
} {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]struct {
		k string
		v int
	}, 0, len(keys))
	for _, k := range keys {
		out = append(out, struct {
			k string
			v int
		}{k, m[k]})
	}
	return out
}

func totalSkipVar(rep *report) int {
	n := 0
	for _, e := range rep.EventEstimates {
		n += e.Skippable
	}
	return n
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "acextract-report: "+format+"\n", args...)
	os.Exit(1)
}
