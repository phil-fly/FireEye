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

// Legacy priority aliases.
const (
	Low    Priority = PriorityLow
	Middle Priority = PriorityMedium
	High   Priority = PriorityHigh
)
