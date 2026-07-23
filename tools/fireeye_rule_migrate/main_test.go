package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	fireeye "github.com/phil-fly/FireEye"
	"github.com/phil-fly/FireEye/rulefile"
)

func TestMigrateLegacySingleRulePreservesDetectionFields(t *testing.T) {
	root := t.TempDir()
	inputPath := filepath.Join(root, "legacy.yml")
	outputPath := filepath.Join(root, "current.yml")
	writeTestFile(t, inputPath, `id: legacy-and
meta:
  title: Legacy AND rule
  author: test
  description: preserved
  remediation: update
  references: [https://example.test/reference]
enabled: true
and: true
priority: 75
sensitivity: true
rules:
  Method:
    type: string
    data: [GET]
  Path:
    type: startswith
    data: [/admin]
extraction:
  identifier:
    field: Path
    rules:
      - type: regexp
        data: /admin/([0-9]+)
source: legacy-source
system: web
level: high
tags: [attack.Exploit]
event_type: Service Probing
exp: [GET /admin/1]
`)

	summary, err := migrateRules(migrationOptions{inputPath: inputPath, outputPath: outputPath})
	if err != nil {
		t.Fatalf("migrateRules: %v", err)
	}
	if summary.inputFiles != 1 || summary.inputRules != 1 || summary.generatedGroups != 1 || summary.writtenFiles != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	data := readTestFile(t, outputPath)
	if bytes.Contains(data, []byte("\nand:")) || bytes.Contains(data, []byte("\nrules:")) {
		t.Fatalf("legacy top-level rule-set fields remain in output:\n%s", data)
	}
	bundle, err := fireeye.DecodeRuleBundle(data)
	if err != nil {
		t.Fatalf("DecodeRuleBundle: %v", err)
	}
	if len(bundle.Rules) != 1 {
		t.Fatalf("expected one rule, got %d", len(bundle.Rules))
	}
	rule := bundle.Rules[0]
	if rule.ID != "legacy-and" || rule.Title != "Legacy AND rule" || rule.Author != "test" || rule.Description != "preserved" || rule.Remediation != "update" {
		t.Fatalf("metadata was not preserved: %+v", rule)
	}
	if rule.Source != "legacy-source" || rule.System != "web" || rule.Level != "high" || rule.EventType != "Service Probing" || !rule.Sensitivity {
		t.Fatalf("detection fields were not preserved: %+v", rule)
	}
	if len(rule.Groups) != 1 || rule.Groups[0].Logic != fireeye.GroupLogicAND || len(rule.Groups[0].Rules) != 2 {
		t.Fatalf("legacy rules were not converted to one AND group: %+v", rule.Groups)
	}
	if len(rule.Extraction) != 1 || len(rule.Tags) != 1 || len(rule.Expressions) != 1 || len(rule.References) != 1 {
		t.Fatalf("slice or extraction fields were not preserved: %+v", rule)
	}
}

func TestMigrateBundleNormalizesCandidatesAndPreservesGroups(t *testing.T) {
	root := t.TempDir()
	inputPath := filepath.Join(root, "legacy-bundle.yaml")
	outputPath := filepath.Join(root, "current-bundle.yaml")
	writeTestFile(t, inputPath, `rules:
  - id: legacy-or
    meta: {title: Legacy OR}
    enabled: true
    and: false
    rules:
      Path:
        type: string
        data: [/legacy]
  - id: candidates
    meta: {title: Candidates}
    enabled: true
    candidates:
      - and: true
        rules:
          Method:
            type: string
            data: [POST]
          Path:
            type: string
            data: [/first]
      - and: false
        rules:
          Path:
            type: string
            data: [/second]
  - id: current-groups
    meta: {title: Current groups}
    enabled: true
    groups:
      - logic: AND
        rules:
          Method:
            type: string
            data: [PUT]
`)

	summary, err := migrateRules(migrationOptions{inputPath: inputPath, outputPath: outputPath})
	if err != nil {
		t.Fatalf("migrateRules: %v", err)
	}
	if summary.inputRules != 3 || summary.generatedGroups != 4 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	bundle, err := fireeye.DecodeRuleBundle(readTestFile(t, outputPath))
	if err != nil {
		t.Fatalf("DecodeRuleBundle: %v", err)
	}
	if len(bundle.Rules) != 3 {
		t.Fatalf("bundle boundary was not preserved: %+v", bundle)
	}
	if bundle.Rules[0].Groups[0].Logic != fireeye.GroupLogicOR {
		t.Fatalf("and: false did not become OR: %+v", bundle.Rules[0].Groups)
	}
	if got := bundle.Rules[1].Groups; len(got) != 2 || got[0].Logic != fireeye.GroupLogicAND || got[1].Logic != fireeye.GroupLogicOR {
		t.Fatalf("candidate order or logic changed: %+v", got)
	}
	if got := bundle.Rules[2].Groups; len(got) != 1 || got[0].Logic != fireeye.GroupLogicAND {
		t.Fatalf("current groups were not preserved: %+v", got)
	}
}

func TestMigrateReportsAndRemovesRecognizedHandlingFields(t *testing.T) {
	root := t.TempDir()
	inputPath := filepath.Join(root, "handling.yml")
	outputPath := filepath.Join(root, "current.yml")
	writeTestFile(t, inputPath, `id: handling
meta: {title: Handling fields}
enabled: true
rules:
  Path:
    type: string
    data: [/]
deception_response: {status: 200}
response: literal
route: decoy
action: block
alert: true
block: null
`)

	summary, err := migrateRules(migrationOptions{inputPath: inputPath, outputPath: outputPath})
	if err != nil {
		t.Fatalf("migrateRules: %v", err)
	}
	if len(summary.removedFields) != len(recognizedHandlingFields) {
		t.Fatalf("expected %d removed fields, got %+v", len(recognizedHandlingFields), summary.removedFields)
	}
	for index, field := range recognizedHandlingFields {
		if summary.removedFields[index].ruleID != "handling" || summary.removedFields[index].field != field {
			t.Fatalf("unexpected removed field report: %+v", summary.removedFields)
		}
	}
	output := string(readTestFile(t, outputPath))
	for _, field := range recognizedHandlingFields {
		if strings.Contains(output, field+":") {
			t.Fatalf("handling field %q remains in output:\n%s", field, output)
		}
	}
}

func TestMigrateRejectsUnknownOrAmbiguousFieldsWithoutOutput(t *testing.T) {
	tests := []struct {
		name    string
		extra   string
		wantErr string
	}{
		{name: "unknown", extra: "unexpected_field: true\n", wantErr: "field unexpected_field not found"},
		{name: "ambiguous", extra: "groups:\n  - logic: AND\n    rules:\n      Method: {type: string, data: [GET]}\n", wantErr: "ambiguous rule-set fields"},
		{name: "priority", extra: "priority: 101\n", wantErr: "priority must be in range 1..100"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			inputPath := filepath.Join(root, "legacy.yml")
			outputPath := filepath.Join(root, "current.yml")
			writeTestFile(t, inputPath, `id: invalid
meta: {title: Invalid}
enabled: true
rules:
  Path:
    type: string
    data: [/]
`+test.extra)

			_, err := migrateRules(migrationOptions{inputPath: inputPath, outputPath: outputPath})
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("expected error containing %q, got %v", test.wantErr, err)
			}
			if _, statErr := os.Stat(outputPath); !os.IsNotExist(statErr) {
				t.Fatalf("output was created after validation failure: %v", statErr)
			}
		})
	}
}

func TestMigrateDirectoryCopiesGlobalConfigAndIgnoresSubdirectories(t *testing.T) {
	root := t.TempDir()
	inputDir := filepath.Join(root, "legacy")
	outputDir := filepath.Join(root, "current")
	if err := os.MkdirAll(filepath.Join(inputDir, "graphify-out"), 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	globalData := `version: "1.0"
rule_templates:
  admin_path:
    type: string
    data: [/admin]
`
	writeTestFile(t, filepath.Join(inputDir, "_global_templates.yml"), globalData)
	writeTestFile(t, filepath.Join(inputDir, "templated.yml"), `id: templated
meta: {title: Templated}
enabled: true
and: true
rules:
  Path:
    $ref: rule_templates.admin_path
`)
	writeTestFile(t, filepath.Join(inputDir, "graphify-out", "ignored.yml"), "not: a rule\n")

	summary, err := migrateRules(migrationOptions{inputPath: inputDir, outputPath: outputDir})
	if err != nil {
		t.Fatalf("migrateRules: %v", err)
	}
	if summary.inputFiles != 1 || summary.globalFiles != 1 || summary.writtenFiles != 2 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if got := string(readTestFile(t, filepath.Join(outputDir, "_global_templates.yml"))); got != globalData {
		t.Fatalf("global config was not copied unchanged:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(outputDir, "graphify-out")); !os.IsNotExist(err) {
		t.Fatalf("unrelated subdirectory was copied: %v", err)
	}
	engine := fireeye.NewEngine()
	provider := rulefile.NewDirectoryProvider(outputDir)
	if err := engine.LoadFromProvider(t.Context(), provider, fireeye.LoadOptions{}); err != nil {
		t.Fatalf("generated directory does not load with its global config: %v", err)
	}
}

func TestMigrateInvalidSnapshotDoesNotCreateDirectoryOutput(t *testing.T) {
	tests := []struct {
		name       string
		firstRule  string
		secondRule string
		wantErr    string
	}{
		{
			name: "missing template",
			firstRule: `id: templated
meta: {title: Templated}
enabled: true
rules:
  Path: {$ref: rule_templates.missing}
`,
			secondRule: validLegacyRule("valid"),
			wantErr:    "unresolved rule reference",
		},
		{
			name:       "duplicate id",
			firstRule:  validLegacyRule("duplicate"),
			secondRule: validLegacyRule("duplicate"),
			wantErr:    "duplicate rule id",
		},
		{
			name: "unsupported matcher",
			firstRule: `id: unsupported
meta: {title: Unsupported}
enabled: true
rules:
  Path: {type: unsupported, data: [/]}
`,
			secondRule: validLegacyRule("valid"),
			wantErr:    "unsupported match type",
		},
		{
			name: "invalid regexp",
			firstRule: `id: invalid-regexp
meta: {title: Invalid regexp}
enabled: true
rules:
  Path: {type: regexp, data: ['[']}
`,
			secondRule: validLegacyRule("valid"),
			wantErr:    "failed to compile regexp",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			inputDir := filepath.Join(root, "legacy")
			outputDir := filepath.Join(root, "current")
			writeTestFile(t, filepath.Join(inputDir, "a.yml"), test.firstRule)
			writeTestFile(t, filepath.Join(inputDir, "b.yml"), test.secondRule)

			_, err := migrateRules(migrationOptions{inputPath: inputDir, outputPath: outputDir})
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("expected error containing %q, got %v", test.wantErr, err)
			}
			if _, statErr := os.Stat(outputDir); !os.IsNotExist(statErr) {
				t.Fatalf("output directory was created after snapshot validation failure: %v", statErr)
			}
		})
	}
}

func TestMigrateRejectsInvalidGlobalConfigWithoutOutput(t *testing.T) {
	root := t.TempDir()
	inputDir := filepath.Join(root, "legacy")
	outputDir := filepath.Join(root, "current")
	writeTestFile(t, filepath.Join(inputDir, "rule.yml"), validLegacyRule("valid"))
	writeTestFile(t, filepath.Join(inputDir, "_global_invalid.yml"), `version: "1.0"
unknown_global_field: true
`)

	_, err := migrateRules(migrationOptions{inputPath: inputDir, outputPath: outputDir})
	if err == nil || !strings.Contains(err.Error(), "field unknown_global_field not found") {
		t.Fatalf("expected strict global config error, got %v", err)
	}
	if _, statErr := os.Stat(outputDir); !os.IsNotExist(statErr) {
		t.Fatalf("output directory was created after global config failure: %v", statErr)
	}
}

func TestMigrateJSONPreservesEncodingAndBundleBoundary(t *testing.T) {
	root := t.TempDir()
	inputPath := filepath.Join(root, "legacy.json")
	outputPath := filepath.Join(root, "current.json")
	writeTestFile(t, inputPath, `{
  "rules": [
    {
      "id": "json-rule",
      "meta": {"title": "JSON rule"},
      "enabled": true,
      "and": true,
      "rules": {"Method": {"type": "string", "data": ["GET"]}}
    }
  ]
}`)

	if _, err := migrateRules(migrationOptions{inputPath: inputPath, outputPath: outputPath}); err != nil {
		t.Fatalf("migrateRules: %v", err)
	}
	data := readTestFile(t, outputPath)
	if !bytes.HasPrefix(data, []byte("{\n")) || !bytes.Contains(data, []byte(`"groups"`)) || bytes.Contains(data, []byte(`"and"`)) {
		t.Fatalf("unexpected JSON output:\n%s", data)
	}
	bundle, err := fireeye.DecodeRuleBundle(data)
	if err != nil || len(bundle.Rules) != 1 || bundle.Rules[0].Groups[0].Logic != fireeye.GroupLogicAND {
		t.Fatalf("JSON bundle was not preserved: bundle=%+v err=%v", bundle, err)
	}
}

func TestMigrateDryRunOverwriteAndPathSafety(t *testing.T) {
	root := t.TempDir()
	inputPath := filepath.Join(root, "legacy.yml")
	outputPath := filepath.Join(root, "current.yml")
	writeTestFile(t, inputPath, validLegacyRule("safe"))

	summary, err := migrateRules(migrationOptions{inputPath: inputPath, outputPath: outputPath, dryRun: true})
	if err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if summary.writtenFiles != 0 {
		t.Fatalf("dry-run reported writes: %+v", summary)
	}
	if _, err := os.Stat(outputPath); !os.IsNotExist(err) {
		t.Fatalf("dry-run created output: %v", err)
	}

	writeTestFile(t, outputPath, "existing\n")
	if _, err := migrateRules(migrationOptions{inputPath: inputPath, outputPath: outputPath}); err == nil || !strings.Contains(err.Error(), "destination exists") {
		t.Fatalf("expected overwrite refusal, got %v", err)
	}
	if got := string(readTestFile(t, outputPath)); got != "existing\n" {
		t.Fatalf("overwrite refusal modified destination: %q", got)
	}
	if _, err := migrateRules(migrationOptions{inputPath: inputPath, outputPath: outputPath, force: true}); err != nil {
		t.Fatalf("forced migration: %v", err)
	}
	if got := string(readTestFile(t, outputPath)); strings.Contains(got, "existing") || !strings.Contains(got, "groups:") {
		t.Fatalf("forced migration did not replace destination:\n%s", got)
	}

	inputDir := filepath.Join(root, "legacy-dir")
	writeTestFile(t, filepath.Join(inputDir, "rule.yml"), validLegacyRule("nested"))
	nestedOutput := filepath.Join(inputDir, "current")
	if _, err := migrateRules(migrationOptions{inputPath: inputDir, outputPath: nestedOutput}); err == nil || !strings.Contains(err.Error(), "inside the input directory") {
		t.Fatalf("expected nested output rejection, got %v", err)
	}
}

func TestDecodeLegacyRejectsMultipleDocuments(t *testing.T) {
	_, err := decodeLegacyDocument([]byte(validLegacyRule("first") + "---\n" + validLegacyRule("second")))
	if err == nil || !strings.Contains(err.Error(), "multiple YAML documents") {
		t.Fatalf("expected multiple-document error, got %v", err)
	}
}

func validLegacyRule(id string) string {
	return `id: ` + id + `
meta: {title: ` + id + `}
enabled: true
and: true
priority: 50
rules:
  Path:
    type: string
    data: [/]
`
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("MkdirAll %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("WriteFile %s: %v", path, err)
	}
}

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile %s: %v", path, err)
	}
	return data
}
