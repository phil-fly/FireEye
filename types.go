package fireeye

// MatchType identifies how a rule compares field values.
type MatchType string

const (
	MatchString      MatchType = "string"       // exact string match
	MatchRegexp      MatchType = "regexp"       // regular expression match
	MatchStartsWith  MatchType = "startswith"   // prefix match
	MatchEndsWith    MatchType = "endswith"     // suffix match
	MatchContains    MatchType = "contains"     // substring match
	MatchContainsAll MatchType = "contains_all" // all configured substrings must be present
	MatchExists      MatchType = "exists"       // field-presence match
)

// GroupLogic identifies how rules inside one RuleGroup are combined.
type GroupLogic string

const (
	GroupLogicAND GroupLogic = "AND"
	GroupLogicOR  GroupLogic = "OR"
)

// ExtractionType identifies a supported extraction step.
type ExtractionType string

const (
	ExtractionBase64Decode ExtractionType = "base64"    // Base64 decode
	ExtractionRegexp       ExtractionType = "regexp"    // regular expression extraction
	ExtractionURLDecode    ExtractionType = "urldecode" // URL decode
	ExtractionGJSON        ExtractionType = "gjson"     // JSON path extraction
)

// Priority is the rule priority range, from 1 to 100.
type Priority int

// Canonical priority values.
const (
	PriorityLowest  Priority = 1   // lowest priority
	PriorityLow     Priority = 25  // low priority
	PriorityMedium  Priority = 50  // medium priority
	PriorityHigh    Priority = 75  // high priority
	PriorityHighest Priority = 100 // highest priority

	// Priority band boundaries.
	PriorityLowMax    Priority = 24  // maximum low-priority value
	PriorityMediumMax Priority = 74  // maximum medium-priority value
	PriorityHighMax   Priority = 100 // maximum high-priority value
)

// DetectionOptions controls one detection operation.
type DetectionOptions struct {
	// SensitiveFieldsMatchByPresence makes a sensitive field predicate match
	// when the field exists, without comparing its configured values.
	SensitiveFieldsMatchByPresence bool
}

// CandidateDetectionOptions controls one multi-candidate detection operation.
type CandidateDetectionOptions struct {
	DetectionOptions

	// MaxCandidates limits the returned candidate slice. Values less than one
	// return every match. TotalMatches always reports the complete match count.
	MaxCandidates int
}

// MatchCandidate is one fully matched rule and its isolated detection result.
type MatchCandidate struct {
	Detection   DetectionResult `json:"detection"`
	Rule        ThreatRule      `json:"rule"`
	Priority    Priority        `json:"priority"`
	StableOrder int             `json:"stable_order"`
}

// CandidateDetectionResult reports all returned matches and overflow state.
type CandidateDetectionResult struct {
	Candidates           []MatchCandidate `json:"candidates"`
	TotalMatches         int              `json:"total_matches"`
	Truncated            bool             `json:"truncated"`
	AttemptedRules       int              `json:"attempted_rules"`
	ProcessingTimeMicros int64            `json:"processing_time_us"`
}

// IndexStats is a read-only snapshot of the engine's match index.
type IndexStats struct {
	RuleCount        int                        `json:"rule_count"`
	DefaultRuleCount int                        `json:"default_rule_count"`
	Fields           map[string]FieldIndexStats `json:"fields"`
	HotRules         []RuleHitStats             `json:"hot_rules"`
}

// FieldIndexStats describes the index entries for one event field.
type FieldIndexStats struct {
	ExactMatchRules int `json:"exact_match_rules"`
	RegexpRules     int `json:"regexp_rules"`
	ScanRules       int `json:"scan_rules"`
}

// RuleHitStats reports one rule's in-process match count.
type RuleHitStats struct {
	RuleID string `json:"rule_id"`
	Count  int64  `json:"count"`
}
