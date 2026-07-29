# Changelog

## Unreleased (v0.2.0)

### Added

- `httpfields` for converting raw and parsed HTTP requests into engine events.
- `rulefile` for strict rule/config file IO and complete directory snapshots.
- `rulewatch.Run` for context-owned, debounced directory reloads that preserve
  the last good engine snapshot after reload errors.
- `DetectionOptions`, `DetectWithOptions`, and `DetectDetailedWithOptions` for
  named sensitive-field behavior.
- `DetectAllDetailed`, `DetectAllDetailedWithOptions`,
  `MultiDetectionOptions`, and `MultiDetectionResult` for deterministic,
  caller-limited detailed multi-match detection.
- Typed `IndexStats`, `FieldIndexStats`, and `RuleHitStats` snapshots.
- Offline rule migration and expression verification tools.
- Unit, race, vet, and external-module verification gates.

### Changed

- **Breaking:** the root package now owns only rule models, decoding,
  preparation, indexing, matching, Engine state, and the `RuleProvider`
  contract. HTTP, filesystem, and watcher concerns moved to subpackages.
- **Breaking:** `RuleProvider.Load`, `DecodeRuleBundle`, and
  `rulefile.Read` return `RuleBundle` values. Empty snapshots are valid and
  loading failures are represented only by `error`.
- **Breaking:** `LoadOptions.SkipSensitive` is now
  `LoadOptions.SkipSensitiveRules`.
- **Breaking:** `Detect(event, bool)` and `DetectDetailed(event, bool)` are now
  default `Detect(event)` / `DetectDetailed(event)` calls. Use the options
  variants for sensitive-field presence matching.
- **Breaking:** `RuleTreeStats` and `RebuildRuleIndex` are now the typed
  `IndexStats` and `RebuildIndex` APIs.
- **Breaking from the untagged prototype:** `DetectCandidatesDetailed`,
  `CandidateDetectionOptions`, `CandidateDetectionResult`, and
  `MatchCandidate` are replaced by `DetectAllDetailed`,
  `MultiDetectionOptions`, `MultiDetectionResult`, and `DetectionMatch`.
- **Breaking:** unused `DetectionResult.Event` was removed and
  `ProcessingTimeUs` was renamed to the Go-idiomatic `ProcessingTimeMicros`;
  its JSON field remains `processing_time_us`.
- Engine mutations publish coherent copy-on-write snapshots. Provider and
  preparation failures never publish partial state.
- New engines use no protocol-specific index fields. Callers may configure
  optimization fields with `SetPrimaryFields`; otherwise all rules use the
  correct full-scan path.
- Rule preparation no longer guesses event types from titles/tags or raises
  priorities for vulnerability tags. Priority `0` defaults to medium, values
  outside 1..100 fail validation, and classification remains caller policy.
- Rule selection is deterministic: priority descending, then RuleID ascending.
  Runtime hit counts remain observational and never change match semantics.
- Multi-match detection uses the same deterministic order, reports complete
  match totals and truncation, retains only the caller-limited match prefix,
  and leaves source ordering and final policy selection to callers.
- Directory loading is deterministic and strict. All matching files must load
  successfully before a snapshot is returned.
- Rule and match caches own stored rule data, regexp caching is bounded at
  4,096 entries, and regexp matching has a finite timeout.
- Non-`exists` matchers require at least one string value.
- Unresolved `${VARIABLE}` placeholders fail rule preparation with a
  deterministic field path instead of becoming silent non-matches.
- The core package no longer uses a process-global logger.

### Removed

- Root filesystem APIs: `SetRuleDirectory`, `RuleDirectory`, `LoadRules`,
  `LoadRuleFile`, `LoadRawRuleFile`, `LoadRawRuleFileBundle`,
  `SaveRuleToFile`, `LoadGlobalConfig`, and `IsRuleFile`.
- Root HTTP/HTML response parsing APIs, including `RawHTTPToMap`,
  `RequestParser`, and `ResponseParser`.
- Engine-owned watcher lifecycle APIs and watcher sentinel errors.
- Mutable/cache/tree implementation exports: `ThreatRuleCache`,
  `MatchResultCache`, `PriorityRuleCache`, `RuleTree`, `FieldNode`,
  `ValueNode`, `RegexNode`, `GetPriorityRuleCaches`, `GetRuleTree`,
  `BuildRuleTree`, `InitRuleTree`, `TreeMatch`, and `MatchPool`.
- Duplicate or presentation-oriented APIs: `AddThreatRule`, `DetectJSON`,
  `RulesJSON`, `FieldStatsJSON`, `LogRuleStats`, `GetFieldList`,
  `SetGlobalConfig`, and `GetGlobalConfig`.
- Compatibility helpers `ValidateCapabilities`, `BuildDetectionResult`,
  `CompileRegexps`, `Results`, `Print`, `MatchAnd`, `MatchOr`, and the legacy
  `Low`, `Middle`, and `High` priority aliases.
- `RuleBundle.LoadErrors`; Provider errors are returned directly and retain
  their error chains.

### Migration

- Use `rulefile.NewDirectoryProvider` with `Engine.LoadFromProvider` for local
  directories, and `rulewatch.Run` for live reloads.
- Use `rulefile.Read`, `rulefile.ReadRule`, and `rulefile.WriteRule` for files.
- Use `httpfields.Parse`, `httpfields.Read`, or `httpfields.FromRequest` for
  HTTP events.
- Pass and return `RuleBundle` by value.
- Use `IndexStats` and `RebuildIndex` for index inspection and maintenance.
- For detailed multi-match detection, iterate `MultiDetectionResult.Matches`;
  use each `DetectionMatch.Rule.Priority` and the slice index instead of the
  removed duplicate priority and stable-order fields.
- Use `Rule.Validate`, `ThreatRule.Validate`, `ThreatRule.ExtractFields`, and
  `DetectionResult.JSON` instead of compatibility or presentation wrappers.

## v0.1.0 - 2026-07-17

### Added

- Public `RuleGroup` and `GroupLogic` contract using `groups[].logic` plus
  `groups[].rules`.
- `MatchExists` with compound-field and negated existence semantics.
- Strict `DecodeRuleBundle([]byte)` support for single YAML/JSON rules and rule
  bundles.
- Package contract tests and a generic grouped-rule example.

### Changed

- Group rules share top-level validation, templates, extraction flow, regexp
  timeout, indexing, caching, matching, cloning, statistics, and persistence.
- FireEye is explicitly detection-only; `DetectionResult` is the package's
  responsibility boundary.

### Removed

- Unpublished `RuleCandidate`, `ThreatRule.Candidates`, and `candidates` schema.
- `DeceptionResponse`, response template rendering, response validation, and
  the `deception_response` schema.
- Response-oriented generated debugging rule assets.

### Migration

Replace each candidate with a group, map `and: true` to `logic: AND` and
`and: false` to `logic: OR`, and rename the parent field from `candidates` to
`groups`. Remove response fields and perform post-detection behavior in the
calling application.
