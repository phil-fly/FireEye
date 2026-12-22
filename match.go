package fireeye

import (
	"strings"
	"time"

	"github.com/dlclark/regexp2"
)

// triState is the three-valued outcome of one condition (review P0-3). A
// condition whose regex timed out, was skipped by the budget, or failed with
// another match error is triUnknown: it must propagate upward unchanged and
// may never be inverted by Negate or folded into a normal miss.
type triState int

const (
	triFalse   triState = iota // determined: condition does not hold
	triTrue                    // determined: condition holds
	triUnknown                 // undetermined: regex not decided (timeout/skip/error)
)

func boolToTri(b bool) triState {
	if b {
		return triTrue
	}
	return triFalse
}

func (t *ThreatRule) match(val map[string]string, sensitivityMode bool) bool {
	return t.matchEx(val, sensitivityMode, nil) == triTrue
}

// matchEx is match with a phase-3 execution context and tri-state outcome.
// ex may be nil (no budget instrumentation). triUnknown means at least one
// regex condition of this rule was not decided; the caller must not confirm
// a match from it (and the execution has already been flagged incomplete).
func (t *ThreatRule) matchEx(val map[string]string, sensitivityMode bool, ex *matchExecution) triState {
	if !t.Enabled {
		return triFalse
	}
	if len(t.Groups) == 0 {
		logic := GroupLogicOR
		if t.RequireAll {
			logic = GroupLogicAND
		}
		return matchRuleSet(t.Rules, logic, val, sensitivityMode, ex)
	}
	anyUnknown := false
	for _, group := range t.Groups {
		switch matchRuleSet(group.Rules, group.Logic, val, sensitivityMode, ex) {
		case triTrue:
			return triTrue
		case triUnknown:
			anyUnknown = true
		}
	}
	if anyUnknown {
		return triUnknown
	}
	return triFalse
}

// verifyOK checks one candidate value against one event value.
func verifyOK(rule Rule, ruleValue any, data string, ex *matchExecution) triState {
	asString := func(v any) (string, bool) {
		str, ok := v.(string)
		return str, ok
	}

	switch rule.Type {
	case MatchString:
		if value, ok := asString(ruleValue); ok && value == data {
			return triTrue
		}
	case MatchStartsWith:
		if value, ok := asString(ruleValue); ok && strings.HasPrefix(data, value) {
			return triTrue
		}
	case MatchEndsWith:
		if value, ok := asString(ruleValue); ok && strings.HasSuffix(data, value) {
			return triTrue
		}
	case MatchContains:
		if value, ok := asString(ruleValue); ok && strings.Contains(data, value) {
			return triTrue
		}
	case MatchRegexp:
		var re *regexp2.Regexp
		switch v := ruleValue.(type) {
		case string:
			compiled, err := compileRegexPattern(v)
			if err != nil {
				return triFalse
			}
			re = compiled
		case *regexp2.Regexp:
			re = v
		}
		if re == nil {
			return triFalse
		}
		if ex != nil && (ex.exhausted() || re.MatchTimeout > ex.remaining()) {
			// Soft-budget clamp: never start a regex whose MatchTimeout
			// exceeds the remaining budget (task-book 5.2). The condition
			// stays unknown and the result is flagged incomplete.
			ex.skippedRegexCount++
			ex.markIncomplete()
			return triUnknown
		}

		start := time.Now()
		ok, err := re.MatchString(data)
		if ex != nil && ex.metrics != nil {
			// Full-rule verification also enters regexp2 (review round-3
			// P2-2): account it in the SAME engine counters so R_t covers
			// every regexp2 execution, not just the indexed fast path.
			ex.metrics.regexExecutedCount.Add(1)
			ex.metrics.regexExecutedNanos.Add(int64(time.Since(start)))
		}
		if err != nil {
			if ex != nil {
				if isMatchTimeoutError(err) {
					ex.timeoutRegexCount++
				} else {
					ex.otherErrorCount++
				}
				ex.markIncomplete()
			}
			return triUnknown
		}
		return boolToTri(ok)

	default:
	}

	return triFalse
}

// containsAll checks whether all substrings appear in a field value.
func containsAll(fieldValue string, substrings []interface{}) bool {
	fieldValueLower := strings.ToLower(fieldValue)
	for _, substr := range substrings {
		if str, ok := substr.(string); ok {
			if !strings.Contains(fieldValueLower, strings.ToLower(str)) {
				return false
			}
		} else {
			return false
		}
	}
	return true
}

// verifyRange checks field data against all configured rule values. A
// Negate=true condition inverts only DETERMINED outcomes; an unknown result
// propagates as triUnknown (review P0-3: a timed-out or budget-skipped regex
// must never be inverted into a confirmed match).
func verifyRange(rule Rule, data string, sensitivityMode bool, ex *matchExecution) triState {
	if sensitivityMode && rule.Sensitivity {
		return triTrue
	}

	if rule.ValueExtraction {
		data = valueExtractionHandle(data, rule.Extraction)
	}

	if rule.Type == MatchContainsAll {
		// containsAll is a pure substring computation: always determined.
		// Mirrors the original bool mapping exactly.
		if containsAll(data, rule.Values) {
			return boolToTri(!rule.Negate)
		}
		return boolToTri(rule.Negate)
	}

	sawUnknown := false
	for _, v := range rule.Values {
		st := verifyOK(rule, v, data, ex)
		if st == triUnknown {
			sawUnknown = true
			continue
		}
		if st == triTrue {
			// A determined value match: Negate inverts a determined result.
			if rule.Negate {
				return triFalse
			}
			return triTrue
		}
	}
	if sawUnknown {
		return triUnknown
	}
	if rule.Negate {
		return triTrue
	}
	return triFalse
}

func matchRuleSet(rules map[string]Rule, logic GroupLogic, val map[string]string, sensitivityMode bool, ex *matchExecution) triState {
	if logic == GroupLogicAND {
		sawUnknown := false
		for rk, rV := range rules {
			st := matchField(rk, rV, val, sensitivityMode, ex)
			if st == triFalse {
				// A determined negative fails the AND group.
				return triFalse
			}
			if st == triUnknown {
				sawUnknown = true
			}
		}
		if sawUnknown {
			return triUnknown
		}
		return triTrue
	}

	sawUnknown := false
	for rk, rV := range rules {
		st := matchField(rk, rV, val, sensitivityMode, ex)
		if st == triTrue {
			return triTrue
		}
		if st == triUnknown {
			sawUnknown = true
		}
	}
	if sawUnknown {
		return triUnknown
	}
	return triFalse
}

func matchField(rk string, rV Rule, val map[string]string, sensitivityMode bool, ex *matchExecution) triState {
	eventKeys := strings.Split(rk, "|")
	if rV.Type == MatchExists {
		exists := false
		for _, eventKey := range eventKeys {
			if _, ok := val[strings.TrimSpace(eventKey)]; ok {
				exists = true
				break
			}
		}
		if rV.Negate {
			return boolToTri(!exists)
		}
		return boolToTri(exists)
	}

	sawUnknown := false
	for _, v := range eventKeys {
		eventValue, ok := val[strings.TrimSpace(v)]
		if !ok {
			continue
		}
		st := verifyRange(rV, eventValue, sensitivityMode, ex)
		if st == triTrue {
			return triTrue
		}
		if st == triUnknown {
			sawUnknown = true
		}
	}
	if sawUnknown {
		return triUnknown
	}
	return triFalse
}
