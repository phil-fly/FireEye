package fireeye

import (
	"strings"
	"testing"
)

func TestRealworldRegexHitBreakdown(t *testing.T) {
	engine := newRealworldEngine(t)
	state := engine.stateSnapshot()
	tree := state.ruleTree
	for name, event := range realworldEvents() {
		for _, fieldName := range state.primaryFields {
			fieldNode, ok := tree.fieldNodes[fieldName]
			if !ok {
				continue
			}
			sourceFields := []string{fieldName}
			if strings.Contains(fieldName, "|") {
				sourceFields = strings.Split(fieldName, "|")
			}
			for _, sub := range sourceFields {
				v, present := event[strings.TrimSpace(sub)]
				if !present || v == "" {
					continue
				}
				regexHits := 0
				for _, rn := range fieldNode.regexRules {
					if matched, _ := rn.regex.MatchString(v); matched {
						regexHits++
					}
				}
				if regexHits > 0 || len(fieldNode.scanRules) > 0 {
					t.Logf("event %s field %s: regexRules=%d hits=%d scanRules=%d", name, fieldName, len(fieldNode.regexRules), regexHits, len(fieldNode.scanRules))
				}
			}
		}
	}
}
