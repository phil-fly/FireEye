# FireEye Rule Engine

FireEye is a detection-only Go package for rule matching over arbitrary `map[string]string` events. It parses, validates, loads, and evaluates reusable rules; callers own alerting, blocking, routing, response generation, and every other post-detection action.

## Install

```bash
go get github.com/phil-fly/FireEye@latest
```

Import the package as `fireeye`:

```go
import fireeye "github.com/phil-fly/FireEye"
```

## Basic Usage

```go
engine := fireeye.NewEngine()
engine.SetPrimaryFields([]string{"Method", "Path", "URI", "RawQuery", "RequestBody"})

err := engine.UpsertRule(fireeye.ThreatRule{
    ID:         "admin-path-probe",
    Enabled:    true,
    RequireAll: false,
    Priority:   fireeye.PriorityHigh,
    Meta: fireeye.Meta{
        Title:       "Admin Path Probe",
        Description: "Detects requests probing admin paths.",
    },
    Rules: map[string]fireeye.Rule{
        "Path": {
            Type: fireeye.MatchContains,
            Values: []any{"/admin"},
        },
    },
}, fireeye.LoadOptions{})
if err != nil {
    panic(err)
}

result := engine.Detect(map[string]string{
	"Method": "GET",
	"Path":   "/admin/login",
})
```

## Rule Sources

Rules can be loaded from:

- In-memory YAML or JSON via `DecodeRuleBundle` and `ReplaceRules`
- A local rule directory via `rulefile.DirectoryProvider`
- A caller-managed `RuleProvider` via `LoadFromProvider`
- Runtime updates via `UpsertRule` and `RemoveRule`

YAML rules may use global pattern variables and rule or extraction templates from `_global_*.yml` / `_global_*.yaml` files.

## Metadata Input

The core engine accepts arbitrary K-V metadata:

```go
event := map[string]string{
    "src_ip": "10.0.0.1",
    "path":   "/login",
    "agent":  "curl/8.0",
}
```

For web traffic, `httpfields.Parse`, `httpfields.Read`, and
`httpfields.FromRequest` convert HTTP requests into the same K-V shape using
fields such as `Method`, `URI`, `Path`, `RawQuery`, headers, form values, and
`RequestBody`.

Directory-backed loading is explicit and keeps filesystem state out of Engine:

```go
provider := rulefile.NewDirectoryProvider("./rules")
if err := engine.LoadFromProvider(ctx, provider, fireeye.LoadOptions{}); err != nil {
    return err
}
```

Use `rulewatch.Run(ctx, engine, provider, opts)` when the directory should be
reloaded. It blocks until cancellation, debounces changes, and retains the last
good engine snapshot when a reload fails.

One logical rule may contain multiple `groups`. Groups are OR alternatives to
each other. Each group must declare `logic: AND` or `logic: OR`, and every field
matcher in `groups[].rules` uses the same matcher, extraction, template, index,
cache, and sensitivity behavior as top-level `rules`:

```yaml
groups:
  - logic: AND
    rules:
      Method:
        type: string
        data: [GET]
      Path:
        type: string
        data: [/first]
  - logic: AND
    rules:
      Method:
        type: string
        data: [POST]
      Path:
        type: string
        data: [/second]
```

Use `type: exists` without `data` to match field presence. With `notIs: true`,
the matcher succeeds only when every candidate field in a compound key such as
`Header:A|Header:B` is absent.

`DecodeRuleBundle` accepts either one rule or a `rules:` bundle. Decoding is
strict: legacy `candidates`, `deception_response`, and other unknown fields are
errors rather than silently ignored configuration.

`Detect` returns a neutral `DetectionResult` containing the parent rule ID,
metadata, tags, extracted fields, and detection state. `DetectDetailed` also
returns the matched parent rule. `DetectAllDetailed` returns a caller-limited,
deterministically ordered set of every fully matched rule when post-detection
policy needs more than the single engine winner. None of these APIs selects or
executes an action.

## Public API Boundary

The stable business-facing API includes:

- `ThreatRule.Validate` for complete rule validation and `Rule.Validate` for a
  single field rule;
- `ThreatRule.ExtractFields` for running configured extraction flows without
  constructing a detection result;
- `Engine.Detect` and `Engine.DetectDetailed` for the deterministic single
  winner, and `Engine.DetectAllDetailed` for detailed multi-match detection;
- `Engine.DetectWithOptions` and `Engine.DetectDetailedWithOptions` when
  sensitive-field behavior should be explicit at the call site, plus
  `Engine.DetectAllDetailedWithOptions` for the same behavior across all
  matches;
- `Engine.IndexStats` for a typed index statistics snapshot and
  `Engine.RebuildIndex` for an explicit rebuild when operational tooling
  needs one;
- `ThreatRule.HasExplicitPriority` for checking whether decoded YAML or JSON
  supplied `priority`.

Indexes are maintained automatically by `NewEngine`, `UpsertRule`,
`ReplaceRules`, `RemoveRule`, and primary-field updates. The rule tree,
capability validators, extraction handler, detection-result builder, and the
stored explicit-priority flag are implementation details.

`DetectionOptions.SensitiveFieldsMatchByPresence` makes a sensitive field
predicate match when that field exists without comparing configured values.
`Detect(event)` uses normal value comparison. Call `DetectWithOptions` only
when presence matching is required.

Multi-match results are ordered by priority descending and RuleID ascending.
A positive `MaxMatches` limits retained and returned matches; `TotalMatches`
still reports the complete count and `Truncated` reports overflow. Values less
than one return every match. Source-file order and final policy selection remain
caller responsibilities.

## Legacy Rule Migration

The repository-local Go CLI converts older FireEye files without adding legacy
aliases to `DecodeRuleBundle`. Always run a validation-only pass first:

```bash
go run ./tools/fireeye_rule_migrate \
  -input ../truth-rule/rule \
  -output ../truth-rule/rule-v0.1.0 \
  -dry-run
```

Remove `-dry-run` to write the separately validated output. Directory mode
reads only top-level `.yml`, `.yaml`, and `.json` rule files, copies top-level
`_global_*.yml` and `_global_*.yaml` files unchanged, and ignores subdirectories.
Existing destination files require `-force`; input and output paths must differ,
and an output directory cannot be nested under the input directory.

The tool converts top-level `rules + and` and legacy `candidates` to explicit
groups while preserving metadata, matchers, extraction, priority, and document
boundaries. It reports and removes only these recognized post-detection fields:
`deception_response`, `response`, `route`, `action`, `alert`, and `block`. Every
other unknown field is an error. See [docs/usage.md](docs/usage.md) for the full
migration contract.

Validate migrated `exp` samples separately from schema migration:

```bash
go run ./tools/fireeye_rule_exp_verify \
  -input ../truth-rule/rule-v0.1.0 \
  -report ../truth-rule/rule-v0.1.0-exp-report.json
```

The verifier reports transport parsing, isolated parent-rule matching, and
full-snapshot rule selection independently. This prevents a malformed sample or
an overlapping higher-priority rule from being mislabeled as the same failure.
The external dataset test is opt-in:

```bash
FIREEYE_RULE_EXP_DIR="$(cd ../truth-rule/rule-v0.1.0 && pwd)" \
  go test ./tools/fireeye_rule_exp_verify -run TestExternalRuleExpressions -v
```

See [the 2026-07-20 reference report](docs/rule-exp-verification-2026-07-20.md)
for the current 1,514-rule baseline.

## AC Prefilter (Lossless Regex Prescreening)

FireEye ships an optional Aho-Corasick based prefilter that skips regex
evaluation when the field value provably cannot match. It is a **lossless
filter, not a second detection engine**: it can only prove that a regex *cannot*
match, never that it does. Every excluded regex has a static necessary-condition
proof; anything that cannot be proven safe falls back to the original regex
path.

Guarantees:

- **Match equivalence.** For any event, `Detect`/`matchAll` results, rule
  progress state, and error classification are identical with the prefilter on
  or off. An AC exclusion is equivalent to the regex returning `(false, nil)`.
- **Folded-literal soundness.** Case-insensitive (`(?i)`) literals are indexed
  as `unicode.ToLower`-folded variants scanned against a folded copy of the
  input. This mirrors regexp2 v1.11.4 exactly (both the parser and the runner
  fold rune-by-rune with the same function), so folding introduces no gap.
- **Conservative leaves.** Literals shorter than 2 bytes, longer than 64 bytes,
  over the per-field pattern budget, on non-UTF-8-clean regex sources, or on
  any unprovable node kind are treated as "may exist" (never used to exclude).
- **Unsafe input fallback.** Values that are not valid UTF-8 skip the AC scan
  entirely and run the original regex path.
- **Atomic snapshot.** Indexes are built during rule-tree construction and
  published read-only with the engine snapshot; a failed build disables the
  prefilter for the affected field instead of blocking rule loading.
- **Original execution order.** Candidate regexes still run in the original
  `regexNode` order; only misses are skipped.

Runtime controls:

```go
engine.SetPrefilterEnabled(false) // full fallback to the original path
stats := engine.PrefilterStats()  // ACOutputCount, UniqueLiteralHitCount,
                                  // UniqueCandidateCount, ACExcludedCount,
                                  // TotalRegexChecks (prefilterable),
                                  // OriginalRegexEligibleCount,
                                  // RegexExecutedCount / RegexExecutedNanos,
                                  // ACScanNanos
```

Metric scopes (important for reduction-rate math): `TotalRegexChecks` counts
only regex conditions with a usable compiled AC condition (prefilterable
opportunities). `OriginalRegexEligibleCount` counts every regex condition the
original path would have executed — including unextractable, no-literal and
fallback regexes — and is the correct denominator for the full reduction
rate `R = ACExcludedCount / OriginalRegexEligibleCount`. `RegexExecutedCount`
and `RegexExecutedNanos` count **every** entry into regexp2 — both the indexed
fast path and the full-rule `verifyOK` re-check — and are engine-lifetime
cumulative values; measure a workload as a before/after difference, never as
a sum of per-event snapshots. `R_t = 1 - ΔRegexExecutedNanos(on) /
ΔRegexExecutedNanos(off)`.

Note: an AC-excluded regex is not executed, so it cannot emit its per-regex
match-timeout observation. Match results are unaffected.

### Global Budget (Resource Protection)

The engine optionally bounds one `Detect`/`DetectAll` call with a **soft
deadline** derived from the monotonic clock:

```go
engine.SetGlobalBudget(500 * time.Millisecond) // 0 disables (default)
```

- **Detection budget ≠ request-level resource ceiling.** `GlobalBudget` bounds
  the *detection* phase (preprocessing, candidate collection, regex
  evaluation), not the total CPU/memory of a `Detect`/`DetectAll` call. In
  particular the event's SHA256 cache key is computed *before* the budget
  starts — cache infrastructure is not detection work — and is therefore not
  bounded by `GlobalBudget`. For very large events (e.g. a 64 MB field whose
  hash alone costs tens of ms) consider an input-size limit at the caller, or
  disabling the positive cache, so hashing cannot bypass the budget's intent.
  This is an explicit, documented boundary rather than a hidden omission.
- A regex whose configured `MatchTimeout` exceeds the remaining budget is
  never started; regexes already started may run up to their own
  `MatchTimeout` (default 100ms), which bounds the deadline overshoot.
  The budget covers **all** field preprocessing: UTF-8 validation,
  rune-wise case folding, the AC byte scans, scan-rule traversal and regex
  evaluation each poll the deadline every 4 KiB (per rule for scan rules)
  and abort promptly. Case folding streams from the input string into an
  incrementally grown buffer, and the AC automaton scans the string by index
  — neither copies the whole field before the first deadline check, so an
  aborted pass allocates only about one chunk regardless of field size.
  Any aborted preprocessing discards its partial literal-presence bitmap —
  it can never be used to prove a literal absent. Candidate pre-collection
  (exact-value buckets and the default bucket) is also budget-bounded: once
  the deadline passes, already-collected hits are kept, unvisited candidates
  stay unknown, and the run is flagged incomplete. Overshoot is therefore
  bounded by the last started regex's `MatchTimeout` plus at most one 4 KiB
  processing window, not by a fixed time allowance.
- When the budget runs out, remaining regex conditions stay **unknown**: the
  result is flagged `Incomplete` and must never be counted as a confirmed
  miss. Already-determined matches are kept: candidates proven by their
  index evidence alone (`guaranteed`) are returned even past the deadline,
  because returning them starts no regex work — and they are never
  re-verified by a full rule check that a tight remaining budget could
  refuse. Exact-value hits for every field are collected before any AC
  scan, so a confirmed hit cannot be starved by an expensive later field.
  The counters distinguish the causes: `TimeoutCount` (regex RAN and hit
  its own timeout), `SkippedRegexCount` (regex never started, budget too
  small), `OtherErrorCount` (non-timeout match errors).
- Incomplete results never enter the positive result cache: a detection
  that returned `Incomplete=true` is re-evaluated on the next identical
  event instead of being served as a "complete" cached hit.
- A regex that hits its own single-regex timeout likewise flags
  `Incomplete` — timeouts are never silently folded into a normal miss, a
  timed-out condition can neither confirm a match nor poison an AND group,
  and `Negate` inverts only determined outcomes (an unknown negated regex
  never becomes a confirmed hit).
- Shared `regexp2` instances are never mutated by the budget mechanism.

### Equivalence Test Coverage

`prefilter_test.go` verifies on/off equivalence over an adversarial event
corpus covering 11 classes, each targeting a specific soundness trap:

| # | Class | Example | Trap it guards against |
|---|-------|---------|------------------------|
| 1 | Case variants | `ABC` vs `abc` pattern `(?i)abc` | Folded-literal indexing |
| 2 | Turkish dotted capital İ | `İstanbul` | `ToLower(İ)=='i'`, fold asymmetry |
| 3 | Long s ſ | `ſ` vs pattern `(?i)s` | regexp2 does *not* match ſ; Go SimpleFold would |
| 4 | Kelvin sign K (U+212A) | pattern `(?i)k` | ToLower(K)==k in regexp2 |
| 5 | Fullwidth characters | `ＡＢＣ` | ToLower leaves fullwidth; no normalization allowed |
| 6 | Precomposed vs combining | `é` (U+00E9) vs `e\u0301` | Unicode normalization must never happen |
| 7 | Illegal UTF-8 | `string([]byte{0xff})` | Byte-level AC would diverge from rune semantics |
| 8 | U+FFFD replacement char | pattern containing U+FFFD | Never indexed; forces original path |
| 9 | Order mismatch | `def...abc` vs `abc.*def` | Contiguity of concatenation claims |
| 10 | Long repetition floods | `strings.Repeat("a", 500)` | AC output volume / fail-chain cost |
| 11 | Empty and absent fields | `""`, missing key | Skip semantics and zero-length scans |

The same classes feed the randomized differential tests in `acextract/`
(167k+ random pattern/input pairs, 49k+ real-rule corpus pairs, zero
counterexamples).

Equivalence tests run on **two fresh engines** (identical rules, isolated
positive-result caches), so the AC-enabled run never rides the off run's
cache. CI additionally runs a mandatory (never-skipped) equivalence gate
over a committed synthetic corpus (`testdata/ci-rules-corpus.json`, SHA256
pinned in `ci_corpus_test.go`); the real 2,303-rule fixture stays a local
opt-in extra because it may contain customer-sensitive detection logic.

**Performance acceptance boundary:** a green CI run proves the regression
suite, race/equivalence gates and static analysis — it does **not** reproduce
the performance figures below. `TestPerformanceAcceptance` skips when the
2,303-rule real fixture is absent, so `R_t`, latency percentiles, CPU/RSS and
automaton-memory numbers are **local opt-in measurements**, not CI-asserted
results. `R_t = 99.2%` (report §25) was measured locally with that fixture;
treat it as a local acceptance record rather than a CI guarantee.

## Development

```bash
go test ./...
go test -race ./...
go test ./... -cover
go test -bench=. ./...
```

See [docs/usage.md](docs/usage.md) for API details, performance notes, and best practices.

## Stability

FireEye currently uses `v0.x` semantic versions. The documented core contract
centers on `Engine`, `ThreatRule`, `RuleGroup`, `Rule`, `RuleBundle`, and
`DetectionResult` plus the business-facing methods listed above.

`v0.2.0` intentionally removes the `v0.1` compatibility wrappers and moves
HTTP, filesystem, and watcher behavior into focused subpackages. It also
replaces mutable tree/cache exposure with typed snapshots. These breaking
`v0.x` changes are recorded in the changelog.

## Security

Report suspected vulnerabilities through the repository's private GitHub
security advisory flow. See [SECURITY.md](SECURITY.md) for scope and reporting
details.

## License

FireEye is available under the [MIT License](LICENSE).
