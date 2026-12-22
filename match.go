package fireeye

import (
	"strings"

	"github.com/dlclark/regexp2"
)

func (t *ThreatRule) match(val map[string]string, sensitivityMode bool) bool {
	return t.matchEx(val, sensitivityMode, nil)
}

// matchEx is match with a phase-3 execution context. ex may be nil (no
// budget instrumentation); it is only used for observation, never to change
// match semantics.
func (t *ThreatRule) matchEx(val map[string]string, sensitivityMode bool, ex *matchExecution) bool {
	if !t.Enabled {
		return false
	}
	if len(t.Groups) == 0 {
		logic := GroupLogicOR
		if t.RequireAll {
			logic = GroupLogicAND
		}
		return matchRuleSet(t.Rules, logic, val, sensitivityMode, ex)
	}
	for _, group := range t.Groups {
		if matchRuleSet(group.Rules, group.Logic, val, sensitivityMode, ex) {
			return true
		}
	}
	return false
}

// verifyOK checks one candidate value against one event value.
func verifyOK(rule Rule, ruleValue any, data string, ex *matchExecution) bool {
	asString := func(v any) (string, bool) {
		str, ok := v.(string)
		return str, ok
	}

	switch rule.Type {
	case MatchString:
		if value, ok := asString(ruleValue); ok && value == data {
			return true
		}
	case MatchStartsWith:
		if value, ok := asString(ruleValue); ok && strings.HasPrefix(data, value) {
			return true
		}
	case MatchEndsWith:
		if value, ok := asString(ruleValue); ok && strings.HasSuffix(data, value) {
			return true
		}
	case MatchContains:
		if value, ok := asString(ruleValue); ok && strings.Contains(data, value) {
			return true
		}
	case MatchRegexp:
		var re *regexp2.Regexp
		switch v := ruleValue.(type) {
		case string:
			compiled, err := compileRegexPattern(v)
			if err != nil {
				return false
			}
			re = compiled
		case *regexp2.Regexp:
			re = v
		}
		if re == nil {
			return false
		}
		if ex != nil && (ex.exhausted() || re.MatchTimeout > ex.remaining()) {
			// Soft-budget clamp: never start a regex whose MatchTimeout
			// exceeds the remaining budget (task-book 5.2). The condition
			// stays unknown and the result is flagged incomplete.
			ex.skippedRegexCount++
			ex.markIncomplete()
			return false
		}

		ok, err := re.MatchString(data)
		if err != nil {
			if ex != nil {
				if isMatchTimeoutError(err) {
					ex.timeoutRegexCount++
				} else {
					ex.otherErrorCount++
				}
				ex.markIncomplete()
			}
			return false
		}

		if ok {
			return true
		}

	default:
	}

	return false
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

// verifyRange checks field data against all configured rule values.
func verifyRange(rule Rule, data string, sensitivityMode bool, ex *matchExecution) bool {
	if sensitivityMode && rule.Sensitivity {
		return true
	}

	if rule.ValueExtraction {
		data = valueExtractionHandle(data, rule.Extraction)
	}

	if rule.Type == MatchContainsAll {
		if containsAll(data, rule.Values) {
			return !rule.Negate
		}
		return rule.Negate
	}

	for _, v := range rule.Values {
		matched := verifyOK(rule, v, data, ex)
		if matched && !rule.Negate {
			return true
		}
		if matched && rule.Negate {
			return false
		}
	}
	return rule.Negate
}

func matchRuleSet(rules map[string]Rule, logic GroupLogic, val map[string]string, sensitivityMode bool, ex *matchExecution) bool {
	if logic == GroupLogicAND {
		for rk, rV := range rules {
			if !matchField(rk, rV, val, sensitivityMode, ex) {
				return false
			}
		}
		return true
	}

	for rk, rV := range rules {
		if matchField(rk, rV, val, sensitivityMode, ex) {
			return true
		}
	}
	return false
}

func matchField(rk string, rV Rule, val map[string]string, sensitivityMode bool, ex *matchExecution) bool {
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
			return !exists
		}
		return exists
	}

	for _, v := range eventKeys {
		eventValue, ok := val[strings.TrimSpace(v)]
		if !ok {
			continue
		}
		if ret := verifyRange(rV, eventValue, sensitivityMode, ex); ret {
			return true
		}
	}
	return false
}
