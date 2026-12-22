package fireeye

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dlclark/regexp2"
)

// Rule defines one field matching rule.
type Rule struct {
	Ref             string           `json:"$ref,omitempty" yaml:"$ref,omitempty"` // template reference, for example rule_templates.name
	Sensitivity     bool             `json:"sensitivity,omitempty" default:"false" yaml:"sensitivity,omitempty"`
	ValueExtraction bool             `json:"value_extraction,omitempty" default:"false" yaml:"value_extraction,omitempty"`
	Extraction      []ExtractionRule `json:"extractionflow,omitempty" yaml:"extractionflow,omitempty"`
	Type            MatchType        `json:"type" yaml:"type"`
	Values          []any            `json:"data,omitempty" yaml:"data,omitempty"`
	Negate          bool             `json:"notIs,omitempty" yaml:"notIs,omitempty"`
}

// ExtractionRule defines one extraction step.
type ExtractionRule struct {
	Type       ExtractionType `json:"type" yaml:"type"` // regexp base64
	Expression string         `json:"data,omitempty" yaml:"data,omitempty"`
}

// ExtractionNode defines a named extraction flow.
type ExtractionNode struct {
	Ref   string           `json:"$ref,omitempty" yaml:"$ref,omitempty"` // template reference, for example extraction_templates.name
	Field string           `json:"field" yaml:"field"`
	Rules []ExtractionRule `json:"rules" yaml:"rules"`
}

// Meta contains rule metadata.
type Meta struct {
	Title       string   `json:"title" yaml:"title"`                                                // display name
	Author      string   `json:"author,omitempty" yaml:"author,omitempty"`                          // rule author
	Description string   `json:"description,omitempty" default:"nil." yaml:"description,omitempty"` // description
	Remediation string   `json:"remediation,omitempty" default:"nil." yaml:"remediation,omitempty"` // remediation guidance
	References  []string `json:"references,omitempty" yaml:"references,omitempty"`                  // references
}

// RuleGroup is one alternative field-rule set within a logical threat rule.
type RuleGroup struct {
	Logic GroupLogic      `json:"logic" yaml:"logic"`
	Rules map[string]Rule `json:"rules" yaml:"rules"`
}

// ThreatRule is the complete rule definition.
type ThreatRule struct {
	ID string `json:"id,omitempty" yaml:"id,omitempty"`

	Meta `json:"meta" yaml:"meta"` // rule metadata

	Enabled     bool                      `json:"enabled" yaml:"enabled"`                                             // enabled state
	RequireAll  bool                      `json:"and,omitempty" yaml:"and,omitempty"`                                 // AND semantics when true
	Priority    Priority                  `json:"priority,omitempty" default:"middle" yaml:"priority,omitempty"`      // priority
	Sensitivity bool                      `json:"sensitivity,omitempty" default:"false" yaml:"sensitivity,omitempty"` // sensitivity flag
	Rules       map[string]Rule           `json:"rules,omitempty" yaml:"rules,omitempty"`                             // field matching rules
	Groups      []RuleGroup               `json:"groups,omitempty" yaml:"groups,omitempty"`                           // alternative field-rule sets
	Extraction  map[string]ExtractionNode `json:"extraction,omitempty" yaml:"extraction,omitempty"`                   // extraction flows

	Source      string   `json:"source,omitempty" yaml:"source,omitempty"`         // rule source
	System      string   `json:"system,omitempty" yaml:"system,omitempty"`         // matching system
	Level       string   `json:"level,omitempty" yaml:"level,omitempty"`           // threat level
	Tags        []string `json:"tags,omitempty" yaml:"tags,omitempty"`             // tags
	EventType   string   `json:"event_type,omitempty" yaml:"event_type,omitempty"` // event type
	Expressions []string `json:"exp,omitempty" yaml:"exp,omitempty"`               // expressions

	priorityExplicit bool
}

// DetectionResult is the structured result of one detection run.
type DetectionResult struct {
	Matched              bool              `json:"matched"`
	Title                string            `json:"title"`
	Description          string            `json:"description,omitempty"`
	References           []string          `json:"references,omitempty"`
	Level                string            `json:"level,omitempty"`
	Remediation          string            `json:"remediation,omitempty"`
	EventType            string            `json:"event_type,omitempty"`
	Tags                 []string          `json:"tags,omitempty"`
	RuleID               string            `json:"rule_id,omitempty"`
	ExtractedFields      map[string]string `json:"extracted_fields,omitempty"`
	ProcessingTimeMicros int64             `json:"processing_time_us"`
	AttemptedRules       int               `json:"attempted_rules"`
	// Incomplete reports that not every applicable regex condition was
	// evaluated: the global budget ran out or a regex execution timed out
	// (or failed with another match error). An incomplete result must never
	// be counted as a confirmed miss (phase-3 contract).
	Incomplete bool `json:"incomplete,omitempty"`
	// TimeoutCount reports regexes that RAN and hit their single-regex
	// MatchTimeout. Budget skips (regex never started) are reported by
	// SkippedRegexCount, not here.
	TimeoutCount int `json:"timeout_count,omitempty"`
	// SkippedRegexCount reports regex conditions never started because the
	// global budget could not cover their MatchTimeout.
	SkippedRegexCount int `json:"skipped_regex_count,omitempty"`
	// OtherErrorCount reports regex executions that failed with a
	// non-timeout match error.
	OtherErrorCount int `json:"other_error_count,omitempty"`
}

// JSON returns an indented JSON representation of the result.
func (r DetectionResult) JSON() string {
	resultsJSON, err := json.Marshal(r)
	if err != nil {
		errorResult := map[string]string{
			"error": "serialize result: " + err.Error(),
		}
		resultsJSON, _ = json.Marshal(errorResult)
	}

	var formattedJSON bytes.Buffer
	err = json.Indent(&formattedJSON, resultsJSON, "", "    ")
	if err != nil {
		return string(resultsJSON)
	}

	return formattedJSON.String()
}

func (t *ThreatRule) compileRegexps() error {
	for _, key := range sortedRuleFieldNames(t.Rules) {
		rule := t.Rules[key]
		if err := rule.compileRegexps(); err != nil {
			return fmt.Errorf("rules.%s: compile regexp: %w", key, err)
		}
		t.Rules[key] = rule
	}
	for groupIndex := range t.Groups {
		for _, key := range sortedRuleFieldNames(t.Groups[groupIndex].Rules) {
			rule := t.Groups[groupIndex].Rules[key]
			if err := rule.compileRegexps(); err != nil {
				return fmt.Errorf("groups[%d].rules.%s: compile regexp: %w", groupIndex, key, err)
			}
			t.Groups[groupIndex].Rules[key] = rule
		}
	}
	return nil
}

// Validate checks the complete public rule contract.
func (t *ThreatRule) Validate() error {
	if err := t.validateStructure(); err != nil {
		return err
	}
	if err := t.validateCapabilities(); err != nil {
		return err
	}
	return t.compileRegexps()
}

func (t *ThreatRule) validateStructure() error {
	if t == nil {
		return fmt.Errorf("rule is nil")
	}
	if strings.TrimSpace(t.ID) == "" {
		return fmt.Errorf("id is required")
	}
	if len(t.Rules) > 0 && len(t.Groups) > 0 {
		return fmt.Errorf("rules and groups cannot both be configured")
	}
	if len(t.Rules) == 0 && len(t.Groups) == 0 {
		return fmt.Errorf("rules or groups is required")
	}
	for groupIndex, group := range t.Groups {
		if group.Logic == "" {
			return fmt.Errorf("groups[%d].logic is required", groupIndex)
		}
		if group.Logic != GroupLogicAND && group.Logic != GroupLogicOR {
			return fmt.Errorf("groups[%d].logic must be %q or %q", groupIndex, GroupLogicAND, GroupLogicOR)
		}
		if len(group.Rules) == 0 {
			return fmt.Errorf("groups[%d].rules is required", groupIndex)
		}
	}
	return nil
}

func (t *ThreatRule) validateCapabilities() error {
	if t == nil {
		return fmt.Errorf("rule is nil")
	}

	if err := t.validateStructure(); err != nil {
		return err
	}

	for _, fieldName := range sortedRuleFieldNames(t.Rules) {
		rule := t.Rules[fieldName]
		if err := rule.validateCapabilities(); err != nil {
			return fmt.Errorf("rules.%s: %w", fieldName, err)
		}
	}
	for groupIndex, group := range t.Groups {
		for _, fieldName := range sortedRuleFieldNames(group.Rules) {
			rule := group.Rules[fieldName]
			if err := rule.validateCapabilities(); err != nil {
				return fmt.Errorf("groups[%d].rules.%s: %w", groupIndex, fieldName, err)
			}
		}
	}

	for name, node := range t.Extraction {
		if node.Ref != "" {
			return fmt.Errorf("extraction.%s: unresolved extraction reference %q", name, node.Ref)
		}
		for i, rule := range node.Rules {
			if err := validateExtractionType(rule.Type); err != nil {
				return fmt.Errorf("extraction.%s.rules[%d]: %w", name, i, err)
			}
		}
	}

	return nil
}

func sortedRuleFieldNames(rules map[string]Rule) []string {
	fields := make([]string, 0, len(rules))
	for field := range rules {
		fields = append(fields, field)
	}
	sort.Strings(fields)
	return fields
}

type ruleSet struct {
	logic GroupLogic
	rules map[string]Rule
}

func (t ThreatRule) matchRuleSets() []ruleSet {
	if len(t.Groups) > 0 {
		sets := make([]ruleSet, len(t.Groups))
		for index, group := range t.Groups {
			sets[index] = ruleSet{logic: group.Logic, rules: group.Rules}
		}
		return sets
	}
	logic := GroupLogicOR
	if t.RequireAll {
		logic = GroupLogicAND
	}
	return []ruleSet{{logic: logic, rules: t.Rules}}
}

// Validate checks one field rule, including supported capabilities and regexp syntax.
func (r Rule) Validate() error {
	if err := r.validateCapabilities(); err != nil {
		return err
	}
	return r.compileRegexps()
}

func (r Rule) validateCapabilities() error {
	if r.Ref != "" {
		return fmt.Errorf("unresolved rule reference %q", r.Ref)
	}
	switch r.Type {
	case MatchString, MatchRegexp, MatchStartsWith, MatchEndsWith, MatchContains, MatchContainsAll, MatchExists:
	default:
		return fmt.Errorf("unsupported match type %q", r.Type)
	}
	for i, rule := range r.Extraction {
		if err := validateExtractionType(rule.Type); err != nil {
			return fmt.Errorf("extractionflow[%d]: %w", i, err)
		}
	}
	if r.Type != MatchExists && len(r.Values) == 0 {
		return fmt.Errorf("match values are required for type %q", r.Type)
	}
	for index, value := range r.Values {
		if _, ok := value.(string); !ok {
			return fmt.Errorf("data[%d] must be string, got %T", index, value)
		}
	}

	return nil
}

func validateExtractionType(extractionType ExtractionType) error {
	switch extractionType {
	case ExtractionBase64Decode, ExtractionRegexp, ExtractionURLDecode, ExtractionGJSON:
		return nil
	default:
		return fmt.Errorf("unsupported extraction type %q", extractionType)
	}
}

func (t *ThreatRule) buildDetectionResult(event map[string]string, processingTimeMicros int64, attemptedRules int) DetectionResult {
	result := DetectionResult{
		Matched:              t.ID != "",
		ProcessingTimeMicros: processingTimeMicros,
		AttemptedRules:       attemptedRules,
	}

	if t.ID == "" {
		result.Title = "No threat detected"
		return result
	}

	result.Title = t.Title
	result.Description = t.Description
	result.References = append([]string(nil), t.References...)
	result.Level = t.Level
	result.Remediation = t.Remediation
	result.EventType = t.EventType
	result.Tags = append([]string(nil), t.Tags...)
	result.RuleID = t.ID

	extractedFields := t.ExtractFields(event)
	if len(extractedFields) > 0 {
		result.ExtractedFields = extractedFields
	}

	return result
}

// ExtractFields runs this rule's configured extraction flows against an event.
func (t *ThreatRule) ExtractFields(event map[string]string) map[string]string {
	if t == nil {
		return nil
	}
	return extractionHandle(event, t.Extraction)
}

// HasExplicitPriority reports whether priority was present in decoded YAML or JSON.
func (t *ThreatRule) HasExplicitPriority() bool {
	return t != nil && t.priorityExplicit
}

// regexCache stores compiled regular expressions.
var regexCache = sync.Map{}

const maxCompiledRegexCacheEntries int64 = 4096

var regexCacheSize atomic.Int64

// RegexMatchTimeout limits regexp2 matching to avoid pathological rule matches.
const RegexMatchTimeout = 100 * time.Millisecond

func compileRegexPattern(pattern string) (*regexp2.Regexp, error) {
	if cached, ok := regexCache.Load(pattern); ok {
		return cached.(*regexp2.Regexp), nil
	}

	re, err := regexp2.Compile(pattern, regexp2.RE2)
	if err != nil {
		return nil, fmt.Errorf("failed to compile regexp %q: %w", pattern, err)
	}
	re.MatchTimeout = RegexMatchTimeout

	if regexCacheSize.Add(1) > maxCompiledRegexCacheEntries {
		regexCacheSize.Add(-1)
		return re, nil
	}
	actual, loaded := regexCache.LoadOrStore(pattern, re)
	if loaded {
		regexCacheSize.Add(-1)
		return actual.(*regexp2.Regexp), nil
	}
	return re, nil
}

func (r *Rule) compileRegexps() error {
	if r.Type != MatchRegexp {
		return nil
	}

	for _, pattern := range r.Values {
		patternStr, ok := pattern.(string)
		if !ok {
			return fmt.Errorf("regexp pattern must be string, got %T", pattern)
		}

		if _, err := compileRegexPattern(patternStr); err != nil {
			return err
		}
	}
	return nil
}
