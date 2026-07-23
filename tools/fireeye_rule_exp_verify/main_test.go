package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	fireeye "github.com/phil-fly/FireEye"
	"github.com/phil-fly/FireEye/httpfields"
	"github.com/phil-fly/FireEye/rulefile"
)

func TestNormalizeExpressionProducesParseableHTTPEvents(t *testing.T) {
	rule := expressionRule("normalize", 50, "/admin", nil)
	tests := []struct {
		name       string
		expression string
		wantMethod string
		wantPath   string
		wantBody   string
	}{
		{
			name:       "versionless base URL",
			expression: "GET {{BaseURL}}/admin?token={{nonce}}",
			wantMethod: "GET",
			wantPath:   "/admin",
		},
		{
			name:       "path only infers method",
			expression: "/admin",
			wantMethod: "GET",
			wantPath:   "/admin",
		},
		{
			name: "repairs body framing",
			expression: "POST /admin HTTP/1.1\n" +
				"Host: {{Hostname}}\n" +
				"Content-Type: application/x-www-form-urlencoded\n" +
				"Content-Length: 999\n\n" +
				"name=test",
			wantMethod: "POST",
			wantPath:   "/admin",
			wantBody:   "name=test",
		},
		{
			name:       "encodes request target spaces",
			expression: "GET\u00a0/admin?q=SELECT 1 HTTP/1.1",
			wantMethod: "GET",
			wantPath:   "/admin",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			testRule := rule
			if strings.HasPrefix(test.expression, "POST") {
				testRule = expressionRule("normalize", 50, "/admin", []string{"POST"})
			}
			normalized, err := normalizeExpression(testRule, test.expression)
			if err != nil {
				t.Fatalf("normalizeExpression: %v", err)
			}
			event, err := httpfields.Parse(normalized.rawRequest)
			if err != nil {
				t.Fatalf("parse HTTP request: %v\n%s", err, normalized.rawRequest)
			}
			if event["Method"] != test.wantMethod || event["Path"] != test.wantPath || event["RequestBody"] != test.wantBody {
				t.Fatalf("unexpected event: %#v\nrequest:\n%s", event, normalized.rawRequest)
			}
			if event["Host"] == "" {
				t.Fatalf("expected normalized Host header: %#v", event)
			}
		})
	}
}

func TestNormalizeExpressionRejectsUnsupportedSamples(t *testing.T) {
	rule := expressionRule("unsupported", 50, "/", nil)
	_, err := normalizeExpression(rule, "@timeout: 10s\nHost: example.test")
	if err == nil || !strings.Contains(err.Error(), "does not start with an HTTP request") {
		t.Fatalf("expected unsupported expression error, got %v", err)
	}
}

func TestVerifyRuleExpressionsClassifiesPrioritySelection(t *testing.T) {
	ruleDirectory := t.TempDir()
	writeExpressionRule(t, ruleDirectory, "a-high.yml", expressionRule("high", 90, "/admin", nil), []string{"GET /admin"})
	writeExpressionRule(t, ruleDirectory, "b-low.yml", expressionRule("low", 50, "/admin", nil), []string{"GET /admin"})
	writeExpressionRule(t, ruleDirectory, "c-miss.yml", expressionRule("miss", 40, "/expected", nil), []string{"GET /other"})
	writeExpressionRule(t, ruleDirectory, "d-unsupported.yml", expressionRule("unsupported", 30, "/", nil), []string{"@timeout: 10s\nHost: example.test"})

	report, err := verifyRuleExpressions(verifyOptions{inputDirectory: ruleDirectory})
	if err != nil {
		t.Fatalf("verifyRuleExpressions: %v", err)
	}
	summary := report.Summary
	if summary.Files != 4 || summary.Rules != 4 || summary.RulesWithExpressions != 4 || summary.Expressions != 4 {
		t.Fatalf("unexpected source totals: %+v", summary)
	}
	if summary.TestableExpressions != 3 || summary.UnsupportedExpressions != 1 || summary.ParseFailedExpressions != 0 {
		t.Fatalf("unexpected parse totals: %+v", summary)
	}
	if summary.SelfMatchedExpressions != 2 || summary.SelfMissedExpressions != 1 {
		t.Fatalf("unexpected self-match totals: %+v", summary)
	}
	if summary.FullMatchedExpressions != 2 || summary.FullUnmatchedExpressions != 1 || summary.SelectedSelfExpressions != 1 || summary.SelectedOtherExpressions != 1 || summary.ShadowedExpressions != 1 {
		t.Fatalf("unexpected full-snapshot totals: %+v", summary)
	}
	if summary.RulesTestable != 3 || summary.RulesSelfMatched != 2 || summary.RulesFullMatched != 2 || summary.RulesSelectedSelf != 1 || summary.RulesSelectedOther != 1 {
		t.Fatalf("unexpected rule totals: %+v", summary)
	}

	results := make(map[string]expressionValidation)
	for _, result := range report.Expressions {
		results[result.RuleID] = result
	}
	if results["high"].Outcome != "selected-as-self" || results["high"].SelectedRuleID != "high" {
		t.Fatalf("high-priority rule was not selected: %+v", results["high"])
	}
	if results["low"].Outcome != "selected-as-other" || results["low"].SelectedRuleID != "high" || !results["low"].SelfMatched {
		t.Fatalf("low-priority overlap was not classified as shadowed: %+v", results["low"])
	}
	if results["miss"].Outcome != "self-missed" || results["unsupported"].Outcome != "unsupported" {
		t.Fatalf("miss or unsupported outcome is incorrect: miss=%+v unsupported=%+v", results["miss"], results["unsupported"])
	}
}

func TestWriteReportRefusesOverwriteWithoutForce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	report := verificationReport{InputDirectory: "/rules", Summary: verificationSummary{Rules: 1}}
	if err := writeReport(path, report, false); err != nil {
		t.Fatalf("writeReport: %v", err)
	}
	if err := writeReport(path, report, false); err == nil || !strings.Contains(err.Error(), "use -force") {
		t.Fatalf("expected overwrite refusal, got %v", err)
	}
	report.Summary.Rules = 2
	if err := writeReport(path, report, true); err != nil {
		t.Fatalf("forced writeReport: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var decoded verificationReport
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Unmarshal report: %v", err)
	}
	if decoded.Summary.Rules != 2 {
		t.Fatalf("forced report did not replace destination: %+v", decoded)
	}
}

func TestExternalRuleExpressions(t *testing.T) {
	ruleDirectory := strings.TrimSpace(os.Getenv(externalRuleDirectoryEnv))
	if ruleDirectory == "" {
		t.Skipf("set %s to run the external rule expression dataset", externalRuleDirectoryEnv)
	}
	report, err := verifyRuleExpressions(verifyOptions{inputDirectory: ruleDirectory})
	if err != nil {
		t.Fatalf("verifyRuleExpressions: %v", err)
	}
	if report.Summary.Rules == 0 || report.Summary.RulesWithExpressions == 0 {
		t.Fatalf("external dataset contains no expression-bearing rules: %+v", report.Summary)
	}
	if err := validateSummary(report.Summary); err != nil {
		t.Fatalf("invalid external dataset summary: %v", err)
	}
	summaryJSON, err := json.Marshal(report.Summary)
	if err != nil {
		t.Fatalf("Marshal summary: %v", err)
	}
	t.Logf("external expression summary: %s", summaryJSON)
}

func expressionRule(id string, priority fireeye.Priority, path string, methods []string) fireeye.ThreatRule {
	if len(methods) == 0 {
		methods = []string{"GET"}
	}
	methodValues := make([]any, len(methods))
	for index, method := range methods {
		methodValues[index] = method
	}
	return fireeye.ThreatRule{
		ID:       id,
		Enabled:  true,
		Priority: priority,
		Meta:     fireeye.Meta{Title: id},
		Groups: []fireeye.RuleGroup{{
			Logic: fireeye.GroupLogicAND,
			Rules: map[string]fireeye.Rule{
				"Method": {Type: fireeye.MatchString, Values: methodValues},
				"Path":   {Type: fireeye.MatchString, Values: []any{path}},
			},
		}},
	}
}

func writeExpressionRule(t *testing.T, directory, name string, rule fireeye.ThreatRule, expressions []string) {
	t.Helper()
	rule.Expressions = expressions
	if err := rulefile.WriteRule(filepath.Join(directory, name), rule); err != nil {
		t.Fatalf("WriteRule: %v", err)
	}
}
