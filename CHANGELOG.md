# Changelog

## Unreleased (v0.2.0)

### Added

- MIT licensing, package-level documentation, an external-package example, and
  a security reporting policy for public distribution.
- CI gates for unit, race, vet, and clean external-module verification.
- A guarded allowlist exporter for generating the public `FireEye` repository
  from the `FireEye-dev` source of truth.
- Stable business-facing APIs for single-field validation (`Rule.Validate`),
  output extraction (`ThreatRule.ExtractFields`), rule-index statistics and
  rebuilds (`Engine.RuleTreeStats`, `Engine.RebuildRuleIndex`), and decoded
  priority presence (`ThreatRule.HasExplicitPriority`).
- `tools/fireeye_rule_migrate`, an offline Go CLI that converts legacy
  `rules + and`, `candidates`, and current `groups` documents into canonical
  RuleGroup YAML or JSON without weakening the public decoder.
- `tools/fireeye_rule_exp_verify`, an offline verifier that classifies `exp`
  parsing, isolated self-match, full-snapshot selection, and overlap outcomes.
- Whole-snapshot migration validation, dry-run, overwrite protection, atomic
  file replacement, and unchanged global-template copying.

### Changed

- Installation guidance now uses `@latest`; the next public release candidate
  is `v0.2.0` and the existing `v0.1.0` tag remains immutable.
- Equal-priority, equal-hotness rule ordering now uses RuleID ascending as a
  deterministic final tie-break.

### Deprecated

- `Rule.ValidateCapabilities`, `ThreatRule.ValidateCapabilities`,
  `ThreatRule.BuildDetectionResult`, `Engine.GetRuleTree`, and
  `Engine.InitRuleTree` remain as `v0.1` source-compatibility wrappers. New code
  must use the business-facing APIs listed above.

### Removed

- **Breaking:** `ThreatRule.PriorityExplicit` is no longer a mutable exported
  field. `v0.2.0` stores decoded YAML/JSON presence internally and exposes the
  read-only `ThreatRule.HasExplicitPriority()` method instead.

### Migration

- Replace capability-only calls with `Rule.Validate` or complete
  `ThreatRule.Validate`, extraction-via-result calls with `ExtractFields`,
  `GetRuleTree().TreeStats()` with `RuleTreeStats`, `InitRuleTree` with
  `RebuildRuleIndex` only where an explicit rebuild is intended, and direct
  `PriorityExplicit` reads with `HasExplicitPriority`.

## v0.1.0 - 2026-07-17

### Added

- Public `RuleGroup` and `GroupLogic` contract using `groups[].logic` plus
  `groups[].rules`.
- `MatchExists` with compound-field and negated existence semantics.
- Strict `DecodeRuleBundle([]byte)` support for single YAML/JSON rules and rule
  bundles.
- Package contract tests and a generic grouped-rule example.

### Changed

- Group rules now share top-level validation, templates, extractionflow, regexp
  timeout, indexing, caching, matching, cloning, statistics, and persistence.
- FireEye is explicitly detection-only; `DetectionResult` is the package's
  responsibility boundary.

### Removed

- Unpublished `RuleCandidate`, `ThreatRule.Candidates`, and `candidates` schema.
- `DeceptionResponse`, response template rendering, response validation, and the
  `deception_response` schema.
- Response-oriented generated debugging rule assets.

### Migration

Replace each candidate with a group, map `and: true` to `logic: AND` and
`and: false` to `logic: OR`, and rename the parent field from `candidates` to
`groups`. Remove response fields and perform post-detection behavior in the
calling application.
