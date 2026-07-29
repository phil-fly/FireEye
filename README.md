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
