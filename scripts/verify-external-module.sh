#!/usr/bin/env bash

set -euo pipefail

module_input="${1:-.}"
module_root="$(cd "$module_input" && pwd)"
consumer_root="$(mktemp -d "${TMPDIR:-/tmp}/fireeye-consumer.XXXXXX")"

cleanup() {
	rm -rf "$consumer_root"
}
trap cleanup EXIT

cd "$consumer_root"
go mod init example.com/fireeye-consumer >/dev/null
go mod edit -require=github.com/phil-fly/FireEye@v0.0.0
go mod edit -replace=github.com/phil-fly/FireEye="$module_root"

cat >main.go <<'EOF'
package main

import (
	"fmt"

	fireeye "github.com/phil-fly/FireEye"
	"github.com/phil-fly/FireEye/httpfields"
	"github.com/phil-fly/FireEye/rulefile"
	"github.com/phil-fly/FireEye/rulewatch"
)

func main() {
	bundle, err := fireeye.DecodeRuleBundle([]byte(`
id: external-consumer-check
meta:
  title: External consumer check
enabled: true
priority: 75
rules:
  Path:
    type: contains
    data: [/admin]
`))
	if err != nil {
		panic(err)
	}
	if !bundle.Rules[0].HasExplicitPriority() {
		panic("decoded priority was not marked explicit")
	}
	bundle.Rules = append(bundle.Rules, fireeye.ThreatRule{
		ID:       "external-consumer-overlap",
		Enabled:  true,
		Priority: fireeye.PriorityMedium,
		Rules: map[string]fireeye.Rule{
			"Path": {Type: fireeye.MatchContains, Values: []any{"/admin"}},
		},
	})
	if err := (fireeye.Rule{Type: fireeye.MatchRegexp, Values: []any{`^/admin`}}).Validate(); err != nil {
		panic(err)
	}

	extractionRule := fireeye.ThreatRule{Extraction: map[string]fireeye.ExtractionNode{
		"token": {
			Field: "Body",
			Rules: []fireeye.ExtractionRule{{Type: fireeye.ExtractionGJSON, Expression: "token"}},
		},
	}}
	if extracted := extractionRule.ExtractFields(map[string]string{"Body": `{"token":"secret"}`}); len(extracted) != 1 || extracted["token"] != "secret" {
		panic(fmt.Sprintf("unexpected extraction result: %#v", extracted))
	}

	engine := fireeye.NewEngine()
	if err := engine.ReplaceRules(bundle, fireeye.LoadOptions{}); err != nil {
		panic(err)
	}

	event, err := httpfields.Parse("GET /admin/login HTTP/1.1\r\nHost: example.test\r\n\r\n")
	if err != nil {
		panic(err)
	}
	if !rulefile.IsRuleFile("rule.yml") {
		panic("rulefile adapter rejected a supported extension")
	}
	_ = rulewatch.Options{}

	result := engine.Detect(event)
	if !result.Matched || result.RuleID != "external-consumer-check" {
		panic(fmt.Sprintf("unexpected detection result: matched=%t rule_id=%q", result.Matched, result.RuleID))
	}
	matches := engine.DetectAllDetailed(event, 1)
	if matches.TotalMatches != 2 || !matches.Truncated || len(matches.Matches) != 1 || matches.Matches[0].Rule.ID != "external-consumer-check" {
		panic(fmt.Sprintf("unexpected multi-detection result: %#v", matches))
	}
	if stats := engine.IndexStats(); stats.RuleCount != 2 {
		panic(fmt.Sprintf("unexpected rule tree stats: %#v", stats))
	}
	engine.RebuildIndex()
	if result := engine.Detect(map[string]string{"Path": "/admin/login"}); !result.Matched {
		panic("detection failed after index rebuild")
	}
	fmt.Println(result.RuleID)
}
EOF

go mod tidy
result="$(go run .)"
if [[ "$result" != "external-consumer-check" ]]; then
	printf 'unexpected external consumer output: %s\n' "$result" >&2
	exit 1
fi

printf 'external module verification passed: %s\n' "$result"
