package fireeye

import (
	"strings"

	"github.com/dlclark/regexp2"
	log "github.com/sirupsen/logrus"
)

// Match evaluates a threat rule against event data.
func (t *ThreatRule) Match(val map[string]string, sensitivityMode bool) bool {
	if !t.Enabled {
		return false
	}
	log.Debugf("matching rule: id=%s title=%s require_all=%v groups=%d", t.ID, t.Title, t.RequireAll, len(t.Groups))

	if len(t.Groups) == 0 {
		logic := GroupLogicOR
		if t.RequireAll {
			logic = GroupLogicAND
		}
		return matchRuleSet(t.Rules, logic, val, sensitivityMode)
	}
	for _, group := range t.Groups {
		if matchRuleSet(group.Rules, group.Logic, val, sensitivityMode) {
			return true
		}
	}
	return false
}

// verifyOK checks one candidate value against one event value.
func verifyOK(rule Rule, ruleValue any, data string) bool {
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

		ok, err := re.MatchString(data)
		if err != nil {
			return false
		}

		if ok {
			return true
		}

	default:
		log.Infof("unknown match type=%v data=%v", rule.Type, rule.Values)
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
func verifyRange(rule Rule, data string, sensitivityMode bool) bool {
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
		matched := verifyOK(rule, v, data)
		if matched && !rule.Negate {
			return true
		}
		if matched && rule.Negate {
			return false
		}
	}
	return rule.Negate
}

// MatchAnd applies AND matching semantics.
func (t *ThreatRule) MatchAnd(val map[string]string, sensitivityMode bool) bool {
	return matchRuleSet(t.Rules, GroupLogicAND, val, sensitivityMode)
}

func matchRuleSet(rules map[string]Rule, logic GroupLogic, val map[string]string, sensitivityMode bool) bool {
	if logic == GroupLogicAND {
		for rk, rV := range rules {
			if !matchField(rk, rV, val, sensitivityMode) {
				return false
			}
		}
		return true
	}

	for rk, rV := range rules {
		if matchField(rk, rV, val, sensitivityMode) {
			return true
		}
	}
	return false
}

func matchField(rk string, rV Rule, val map[string]string, sensitivityMode bool) bool {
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
		if ret := verifyRange(rV, eventValue, sensitivityMode); ret {
			return true
		}
	}
	return false
}

// MatchOr applies OR matching semantics.
func (t *ThreatRule) MatchOr(val map[string]string, sensitivityMode bool) bool {
	return matchRuleSet(t.Rules, GroupLogicOR, val, sensitivityMode)
}
