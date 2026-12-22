package acextract

import (
	"encoding/json"
	"os"
)

// fixtureItem mirrors realworld_bench_test.go's benchLibraryItem: the
// Manager-format deception rule library export.
type fixtureItem struct {
	RuleID    string `json:"rule_id"`
	And       bool   `json:"and"`
	Enabled   bool   `json:"enabled"`
	Priority  any    `json:"priority"`
	EventType string `json:"event_type"`
	Groups    []struct {
		Logic string `json:"logic"`
		Rules map[string]struct {
			Type   string `json:"type"`
			Data   []any  `json:"data"`
			Negate bool   `json:"negate"`
		} `json:"rules"`
	} `json:"groups"`
}

// LoadFixture reads the rule library fixture.
func LoadFixture(path string) ([]fixtureItem, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var items []fixtureItem
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	return items, nil
}

// loadFixtureRegexPatterns returns every distinct MatchRegexp pattern string
// in the fixture (deduplicated).
func loadFixtureRegexPatterns(path string) ([]string, error) {
	items, err := LoadFixture(path)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, item := range items {
		for _, g := range item.Groups {
			for _, fr := range g.Rules {
				if fr.Type != "regexp" {
					continue
				}
				for _, v := range fr.Data {
					if s, ok := v.(string); ok && s != "" && !seen[s] {
						seen[s] = true
						out = append(out, s)
					}
				}
			}
		}
	}
	return out, nil
}
