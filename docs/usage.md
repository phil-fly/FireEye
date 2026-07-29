# Usage Guide

## Package Boundary

FireEye exposes one core package and three focused adapters:

```go
import fireeye "github.com/phil-fly/FireEye"
import "github.com/phil-fly/FireEye/httpfields"
import "github.com/phil-fly/FireEye/rulefile"
import "github.com/phil-fly/FireEye/rulewatch"
```

The stable public contract centers on `Engine`, `ThreatRule`, `RuleGroup`,
`Rule`, `RuleBundle`, and `DetectionResult`. The package is detection-only: it
does not model or execute responses, routes, actions, alerts, or blocking.

Stable operation-level entry points are `ThreatRule.Validate`, `Rule.Validate`,
`ThreatRule.ExtractFields`, `ThreatRule.HasExplicitPriority`, `Engine.Detect`,
`Engine.DetectDetailed`, `Engine.DetectAllDetailed`, `Engine.IndexStats`, and
`Engine.RebuildIndex`. Internal capability checks, extraction dispatch,
detection-result assembly, mutable rule-tree objects, and decoded priority
presence state are not part of the stable contract.

Cache implementations, priority buckets, field nodes, match-result caches, and
filesystem watcher adapters are also internal implementation details. They may
change without preserving their concrete representation.

## Decode, Load, Detect

Use `DecodeRuleBundle` when rule data is already in memory:

```go
bundle, err := fireeye.DecodeRuleBundle(ruleYAML)
if err != nil {
    return err
}

engine := fireeye.NewEngine()
engine.SetPrimaryFields([]string{"Method", "Path", "URI", "RawQuery"})
if err := engine.ReplaceRules(bundle, fireeye.LoadOptions{}); err != nil {
    return err
}

result := engine.Detect(event)
```

The decoder accepts a single YAML/JSON rule or a bundle whose top-level `rules`
value is a sequence. It preserves whether priority was explicitly set, rejects
multiple YAML documents, and uses strict known-field decoding. Errors for invalid
group structure include paths such as `rules[1].groups[0].rules`.

Use `rule.HasExplicitPriority()` to inspect that decoded presence state. It
distinguishes an omitted value from an explicitly supplied value, including in
mixed rule bundles. The state is read-only and follows the rule through engine
snapshot cloning.

For file-owned rules, use `rulefile.Read` or a
`rulefile.DirectoryProvider`. For caller-owned sources, use `RuleProvider` and
`LoadFromProvider`. Runtime
updates use `UpsertRule`, `ReplaceRules`, and `RemoveRule`. All engine loading
paths clone caller data and prepare rules through the same validation, template
resolution, regexp compilation, indexing, and cache pipeline.

Global config loading is strict. If any matching `_global_*.yml` or
`_global_*.yaml` file cannot be read or decoded,
`rulefile.LoadGlobalConfig` returns a
path-aware error and directory-backed loading does not publish a partial rule
snapshot.

## Rule Shape

A `ThreatRule` must define exactly one of:

- top-level `rules`, using `and: true` for AND semantics and OR otherwise;
- `groups`, where groups are OR alternatives and each group explicitly declares
  `logic: AND` or `logic: OR`.

```yaml
id: multi-shape-web-request
meta:
  title: Multi-shape web request
  author: example
enabled: true
priority: 50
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
tags: [type.multi-shape]
```

The parent rule owns the ID, priority, metadata, tags, result, and statistics.
Group fields are never flattened, so `GET /second` cannot match by combining
values from different groups.

## Matchers

Supported match types are `string`, `regexp`, `startswith`, `endswith`,
`contains`, `contains_all`, and `exists`. Compound field keys use `FieldA|FieldB`.

Every matcher except `exists` requires at least one string `data` value.
Numeric, boolean, mapping, and sequence values are rejected during validation
instead of becoming silent non-matches.

Use `Rule.Validate()` when validating one field matcher independently. It uses
the same capability and regexp compilation logic as complete
`ThreatRule.Validate()`; callers do not need access to internal capability
validators.

`exists` checks map key presence, not whether the value is non-empty:

- `type: exists`: any target field present means match;
- `type: exists, notIs: true`: all target fields absent means match;
- `data` is not required;
- sensitivity mode does not change field presence.

Negated value matchers retain deny-list semantics: if any configured value
matches, the field predicate fails. Regular expressions have a finite match
timeout; a timeout is a non-match.

## Extraction

Rule field preprocessing uses `value_extraction` and `extractionflow`. Detection
output extraction uses the parent `extraction` map. Supported extraction types
are `base64`, `regexp`, `urldecode`, and `gjson`. Group rules and top-level rules
share the same extraction implementation and global templates.

`ThreatRule.ExtractFields(event)` runs only output extraction and returns the
named values. It is the supported entry point for replay or enrichment flows
that already know the relevant rule. `Detect` and `DetectDetailed` continue to
own `DetectionResult` construction.

## Detection Results

`Detect` returns the matched parent `RuleID`, metadata, tags, extracted fields,
processing time, and attempted-rule count. `DetectDetailed` additionally returns
a cloned matched `ThreatRule` for callers that need full detection context.

Use `DetectAllDetailed` when caller-owned policy must inspect every rule that
actually matches rather than only the first deterministic winner:

```go
result := engine.DetectAllDetailed(event, 64)
if result.Truncated {
    return fmt.Errorf("too many matches: %d", result.TotalMatches)
}
for _, match := range result.Matches {
    // Apply caller-owned policy using match.Detection and match.Rule.
}
```

Matches are ordered by priority descending and RuleID ascending. The slice
position is the ordering contract; source-file order is not. A positive limit
bounds retained and returned rules while the engine still evaluates all
reachable candidates to produce complete `TotalMatches` and `Truncated`
values. Values less than one explicitly request every match.

Detailed multi-match detection deep-clones every returned rule and does not use
the single-winner result cache. It therefore costs more than `Detect` and should
be used only when the caller genuinely needs multiple matches. Every fully
matched rule increments its observational hit counter, including matches
omitted from a truncated result.

The package stops at this boundary. A tag such as `type.deception` is returned as
ordinary metadata and does not trigger response generation or any business
action.

Prefer the options-based API when sensitive fields are involved:

```go
result := engine.DetectWithOptions(event, fireeye.DetectionOptions{
    SensitiveFieldsMatchByPresence: true,
})
```

Use `DetectAllDetailedWithOptions` with `MultiDetectionOptions` when the same
sensitive-field behavior is required for multi-match detection.

With this option disabled, sensitive fields compare configured values like any
other matcher. With it enabled, a sensitive predicate matches by field
presence. The index preserves this behavior by treating sensitive predicates
as scan candidates; indexing never changes detection semantics.

## Rule Index Inspection

`Engine.IndexStats()` returns a typed statistics snapshot without exposing the
mutable index implementation. The engine maintains the index automatically
when it is created, rules are added/replaced/removed, or primary fields change.
Operational tools may call `Engine.RebuildIndex()` to request an explicit
rebuild; normal loading code does not need it.

The `v0.1` capability, result-builder, mutable tree, cache, directory, HTTP,
and watcher compatibility APIs are removed in `v0.2.0`. Use the semantic core
APIs and focused adapter packages described above.

## Legacy Rule Migration CLI

`tools/fireeye_rule_migrate` is an offline compatibility boundary. The root Go
package remains strict and does not accept `candidates` or post-detection fields.

```bash
go run ./tools/fireeye_rule_migrate \
  -input /path/to/legacy-rules \
  -output /path/to/current-rules \
  -dry-run
```

Normalization is deterministic:

- top-level `rules` becomes one group;
- each `candidates[]` entry becomes one group in source order;
- `and: true` becomes `logic: AND`, while false or omitted `and` becomes
  `logic: OR`;
- existing `groups` are preserved;
- configuring more than one of `rules`, `candidates`, or `groups` is an error;
- single rules remain single documents, bundles remain bundles, and YAML/JSON
  encoding is preserved.

Output is a canonical typed rewrite; source comments and layout are not
preserved. Source files remain untouched for comparison or rollback.

The CLI preserves typed detection metadata, matchers, extraction, priority,
tags, and expressions. It intentionally removes only `deception_response`,
`response`, `route`, `action`, `alert`, and `block`, emitting one warning per
field and counting them in the summary. Any other unknown field fails migration.

All selected files are converted in memory first. Generated documents are
round-tripped through `DecodeRuleBundle`, then the combined rule snapshot is
installed into a temporary Engine using source `_global_*.yml` and
`_global_*.yaml` templates. Schema errors, unsupported matchers or extraction
types, invalid regexps, unresolved templates, invalid explicit priorities, and
duplicate IDs therefore fail before output paths are created.

Directory mode is non-recursive and copies global files byte-for-byte. Source
files are never modified. The output must be distinct and outside an input
directory. Destination files are protected unless `-force` is supplied, writes
use same-directory temporary files and atomic replacement, and `-dry-run`
performs the same discovery, conversion, validation, and destination preflight
without writing.

## Expression Verification

`tools/fireeye_rule_exp_verify` measures whether migrated `exp` examples can be
used as HTTP events and whether they exercise the expected rule:

```bash
go run ./tools/fireeye_rule_exp_verify \
  -input /absolute/path/to/current-rules \
  -report /absolute/path/to/expression-report.json
```

Each expression is classified independently:

- `unsupported`: the sample is not HTTP-like or has no unambiguous rule method;
- `parse-failed`: transport normalization completed, but `httpfields.Parse` rejected
  the request;
- `self-missed`: the parsed event did not match an Engine containing only its
  parent rule;
- `self-matched`: the parent matched but the full Engine unexpectedly returned
  no rule;
- `selected-as-self`: the full Engine returned the parent rule;
- `selected-as-other`: the full Engine returned another rule; the JSON fields
  show whether the parent also self-matched and both priorities.

Normalization is limited to HTTP framing: template placeholders receive
deterministic example values, absolute URLs become origin-form targets, missing
HTTP versions and Host headers are added, request-target whitespace is encoded,
and Content-Length is recomputed. Every applied normalization is listed in the
JSON record. Rule matcher data is never rewritten.

The report contains expression-level and rule-level totals. Isolated self-match
is the primary correctness signal. Full-snapshot selection is reference data:
priority and overlap can legitimately select another rule. Equal-priority ties
use RuleID ascending so repeated runs are reproducible.

The real rule set remains external to the Go module. Run its opt-in integration
test with an absolute path:

```bash
FIREEYE_RULE_EXP_DIR="/absolute/path/to/current-rules" \
  go test ./tools/fireeye_rule_exp_verify -run TestExternalRuleExpressions -v
```

No match-rate threshold is enforced yet. The heterogeneous `exp` values include
single requests, incomplete multipart bodies, path-only examples, directives,
and multi-step workflows. Use the generated data to repair the source corpus
before promoting a stable threshold to a required test contract.

## Performance

Configure primary fields that commonly appear in events. AND rule sets need one
safe primary index. OR rule sets index every available primary alternative and
also enter the default index when an alternative, including `not exists`, cannot
be represented safely by a value index. Match-result cache keys include event
contents and sensitivity mode in a deterministic digest.
