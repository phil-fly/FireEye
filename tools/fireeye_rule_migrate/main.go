package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	fireeye "github.com/phil-fly/FireEye"
	"github.com/phil-fly/FireEye/rulefile"
	"gopkg.in/yaml.v3"
)

var recognizedHandlingFields = []string{
	"deception_response",
	"response",
	"route",
	"action",
	"alert",
	"block",
}

type legacyCandidate struct {
	RequireAll bool                    `json:"and,omitempty" yaml:"and,omitempty"`
	Rules      map[string]fireeye.Rule `json:"rules" yaml:"rules"`
}

type legacyThreatRule struct {
	ID   string       `json:"id,omitempty" yaml:"id,omitempty"`
	Meta fireeye.Meta `json:"meta" yaml:"meta"`

	Enabled     bool                              `json:"enabled" yaml:"enabled"`
	RequireAll  bool                              `json:"and,omitempty" yaml:"and,omitempty"`
	Priority    fireeye.Priority                  `json:"priority,omitempty" yaml:"priority,omitempty"`
	Sensitivity bool                              `json:"sensitivity,omitempty" yaml:"sensitivity,omitempty"`
	Rules       map[string]fireeye.Rule           `json:"rules,omitempty" yaml:"rules,omitempty"`
	Candidates  []legacyCandidate                 `json:"candidates,omitempty" yaml:"candidates,omitempty"`
	Groups      []fireeye.RuleGroup               `json:"groups,omitempty" yaml:"groups,omitempty"`
	Extraction  map[string]fireeye.ExtractionNode `json:"extraction,omitempty" yaml:"extraction,omitempty"`

	Source      string   `json:"source,omitempty" yaml:"source,omitempty"`
	System      string   `json:"system,omitempty" yaml:"system,omitempty"`
	Level       string   `json:"level,omitempty" yaml:"level,omitempty"`
	Tags        []string `json:"tags,omitempty" yaml:"tags,omitempty"`
	EventType   string   `json:"event_type,omitempty" yaml:"event_type,omitempty"`
	Expressions []string `json:"exp,omitempty" yaml:"exp,omitempty"`

	DeceptionResponse any `json:"deception_response,omitempty" yaml:"deception_response,omitempty"`
	Response          any `json:"response,omitempty" yaml:"response,omitempty"`
	Route             any `json:"route,omitempty" yaml:"route,omitempty"`
	Action            any `json:"action,omitempty" yaml:"action,omitempty"`
	Alert             any `json:"alert,omitempty" yaml:"alert,omitempty"`
	Block             any `json:"block,omitempty" yaml:"block,omitempty"`
}

type legacyBundleDocument struct {
	Rules []legacyThreatRule `json:"rules" yaml:"rules"`
}

type currentBundleDocument struct {
	Rules []fireeye.ThreatRule `json:"rules" yaml:"rules"`
}

type decodedLegacyRule struct {
	rule legacyThreatRule
	node *yaml.Node
}

type decodedLegacyDocument struct {
	bundle bool
	rules  []decodedLegacyRule
}

type migrationOptions struct {
	inputPath  string
	outputPath string
	force      bool
	dryRun     bool
}

type removedField struct {
	file   string
	ruleID string
	field  string
}

type migrationSummary struct {
	inputPath       string
	outputPath      string
	inputFiles      int
	inputRules      int
	generatedGroups int
	globalFiles     int
	writtenFiles    int
	removedFields   []removedField
	dryRun          bool
}

type migrationSource struct {
	path       string
	relPath    string
	data       []byte
	global     bool
	jsonFormat bool
}

type migrationOutput struct {
	relPath string
	data    []byte
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("fireeye_rule_migrate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inputPath := flags.String("input", "", "legacy rule file or top-level rule directory")
	outputPath := flags.String("output", "", "distinct output file or directory")
	force := flags.Bool("force", false, "replace existing destination files")
	dryRun := flags.Bool("dry-run", false, "convert and validate without writing files")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(flags.Args(), " "))
		return 2
	}

	summary, err := migrateRules(migrationOptions{
		inputPath:  *inputPath,
		outputPath: *outputPath,
		force:      *force,
		dryRun:     *dryRun,
	})
	for _, removed := range summary.removedFields {
		fmt.Fprintf(stderr, "warning: %s: rule %q: removed handling field %q\n", removed.file, removed.ruleID, removed.field)
	}
	if err != nil {
		fmt.Fprintf(stderr, "migrate FireEye rules: %v\n", err)
		return 1
	}

	status := "Migration complete"
	if summary.dryRun {
		status = "Migration dry run complete"
	}
	fmt.Fprintln(stdout, status)
	fmt.Fprintf(stdout, "Input files: %d\n", summary.inputFiles)
	fmt.Fprintf(stdout, "Input rules: %d\n", summary.inputRules)
	fmt.Fprintf(stdout, "Generated groups: %d\n", summary.generatedGroups)
	fmt.Fprintf(stdout, "Global files: %d\n", summary.globalFiles)
	fmt.Fprintf(stdout, "Removed handling fields: %d\n", len(summary.removedFields))
	fmt.Fprintf(stdout, "Written files: %d\n", summary.writtenFiles)
	fmt.Fprintf(stdout, "Output: %s\n", summary.outputPath)
	return 0
}

func migrateRules(opts migrationOptions) (migrationSummary, error) {
	summary := migrationSummary{dryRun: opts.dryRun}
	if strings.TrimSpace(opts.inputPath) == "" {
		return summary, fmt.Errorf("input path is required")
	}
	if strings.TrimSpace(opts.outputPath) == "" {
		return summary, fmt.Errorf("output path is required")
	}

	inputPath, err := filepath.Abs(opts.inputPath)
	if err != nil {
		return summary, fmt.Errorf("resolve input path: %w", err)
	}
	outputPath, err := filepath.Abs(opts.outputPath)
	if err != nil {
		return summary, fmt.Errorf("resolve output path: %w", err)
	}
	summary.inputPath = inputPath
	summary.outputPath = outputPath

	inputInfo, err := os.Stat(inputPath)
	if err != nil {
		return summary, fmt.Errorf("inspect input path: %w", err)
	}
	if !inputInfo.IsDir() && !inputInfo.Mode().IsRegular() {
		return summary, fmt.Errorf("input path must be a regular file or directory")
	}
	if err := validatePathSeparation(inputPath, outputPath, inputInfo.IsDir()); err != nil {
		return summary, err
	}
	if !inputInfo.IsDir() && !outputExtensionMatches(inputPath, outputPath) {
		return summary, fmt.Errorf("output extension must preserve the input YAML or JSON format")
	}

	sources, err := discoverSources(inputPath, inputInfo.IsDir())
	if err != nil {
		return summary, err
	}
	outputs := make([]migrationOutput, 0, len(sources))
	allRules := make([]fireeye.ThreatRule, 0, len(sources))
	for _, source := range sources {
		if source.global {
			summary.globalFiles++
			outputs = append(outputs, migrationOutput{relPath: source.relPath, data: source.data})
			continue
		}

		summary.inputFiles++
		decoded, err := decodeLegacyDocument(source.data)
		if err != nil {
			return summary, fmt.Errorf("%s: %w", source.path, err)
		}
		convertedRules := make([]fireeye.ThreatRule, 0, len(decoded.rules))
		for index, decodedRule := range decoded.rules {
			converted, removed, err := convertLegacyRule(decodedRule, index)
			if err != nil {
				return summary, fmt.Errorf("%s: %w", source.path, err)
			}
			for _, field := range removed {
				summary.removedFields = append(summary.removedFields, removedField{
					file:   source.path,
					ruleID: converted.ID,
					field:  field,
				})
			}
			summary.generatedGroups += len(converted.Groups)
			convertedRules = append(convertedRules, converted)
		}
		summary.inputRules += len(convertedRules)

		encoded, err := encodeCurrentDocument(convertedRules, decoded.bundle, source.jsonFormat)
		if err != nil {
			return summary, fmt.Errorf("%s: encode migrated document: %w", source.path, err)
		}
		strictBundle, err := fireeye.DecodeRuleBundle(encoded)
		if err != nil {
			return summary, fmt.Errorf("%s: validate migrated document: %w", source.path, err)
		}
		if len(strictBundle.Rules) != len(convertedRules) {
			return summary, fmt.Errorf("%s: migrated rule count changed from %d to %d", source.path, len(convertedRules), len(strictBundle.Rules))
		}
		allRules = append(allRules, strictBundle.Rules...)
		outputs = append(outputs, migrationOutput{relPath: source.relPath, data: encoded})
	}

	globalDirectory := inputPath
	if !inputInfo.IsDir() {
		globalDirectory = filepath.Dir(inputPath)
	}
	if err := validateGlobalConfigFiles(globalDirectory); err != nil {
		return summary, err
	}
	globalConfig, err := rulefile.LoadGlobalConfig(globalDirectory)
	if err != nil {
		return summary, fmt.Errorf("load source global config: %w", err)
	}
	engine := fireeye.NewEngine()
	if err := engine.ReplaceRules(fireeye.RuleBundle{GlobalConfig: globalConfig, Rules: allRules}, fireeye.LoadOptions{}); err != nil {
		return summary, fmt.Errorf("validate migrated rule snapshot: %w", err)
	}

	fileMode := !inputInfo.IsDir()
	if err := preflightOutputs(outputPath, outputs, fileMode, opts.force); err != nil {
		return summary, err
	}
	if opts.dryRun {
		return summary, nil
	}
	if err := writeOutputs(outputPath, outputs, fileMode, opts.force); err != nil {
		return summary, err
	}
	summary.writtenFiles = len(outputs)
	return summary, nil
}

func discoverSources(inputPath string, directory bool) ([]migrationSource, error) {
	if !directory {
		if !isRuleFile(inputPath) {
			return nil, fmt.Errorf("input file must use .yml, .yaml, or .json")
		}
		if isGlobalFile(inputPath) {
			return nil, fmt.Errorf("a global config file cannot be migrated as a rule")
		}
		data, err := os.ReadFile(inputPath)
		if err != nil {
			return nil, fmt.Errorf("read input file: %w", err)
		}
		return []migrationSource{{
			path:       inputPath,
			relPath:    filepath.Base(inputPath),
			data:       data,
			jsonFormat: strings.EqualFold(filepath.Ext(inputPath), ".json"),
		}}, nil
	}

	entries, err := os.ReadDir(inputPath)
	if err != nil {
		return nil, fmt.Errorf("read input directory: %w", err)
	}
	sources := make([]migrationSource, 0, len(entries))
	ruleFiles := 0
	for _, entry := range entries {
		if !isRuleFile(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("inspect input file %s: %w", entry.Name(), err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		path := filepath.Join(inputPath, entry.Name())
		global := isGlobalFile(path)
		if strings.EqualFold(filepath.Ext(path), ".json") {
			global = false
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read input file %s: %w", path, err)
		}
		if !global {
			ruleFiles++
		}
		sources = append(sources, migrationSource{
			path:       path,
			relPath:    entry.Name(),
			data:       data,
			global:     global,
			jsonFormat: strings.EqualFold(filepath.Ext(path), ".json"),
		})
	}
	if ruleFiles == 0 {
		return nil, fmt.Errorf("input directory contains no top-level rule files")
	}
	return sources, nil
}

func decodeLegacyDocument(data []byte) (decodedLegacyDocument, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return decodedLegacyDocument{}, fmt.Errorf("rule data is empty")
	}

	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return decodedLegacyDocument{}, fmt.Errorf("decode rule document: %w", err)
	}
	node := yamlDocumentRoot(&root)
	if node == nil || node.Kind != yaml.MappingNode {
		return decodedLegacyDocument{}, fmt.Errorf("rule document must be a mapping")
	}

	rulesNode := yamlMappingValue(node, "rules")
	if rulesNode != nil && rulesNode.Kind == yaml.SequenceNode {
		var bundle legacyBundleDocument
		if err := strictDecodeYAML(data, &bundle); err != nil {
			return decodedLegacyDocument{}, fmt.Errorf("decode rule bundle: %w", err)
		}
		if len(bundle.Rules) == 0 {
			return decodedLegacyDocument{}, fmt.Errorf("rules is required")
		}
		if len(bundle.Rules) != len(rulesNode.Content) {
			return decodedLegacyDocument{}, fmt.Errorf("decoded rule count does not match bundle structure")
		}
		result := decodedLegacyDocument{bundle: true, rules: make([]decodedLegacyRule, len(bundle.Rules))}
		for index := range bundle.Rules {
			result.rules[index] = decodedLegacyRule{rule: bundle.Rules[index], node: rulesNode.Content[index]}
		}
		return result, nil
	}

	var rule legacyThreatRule
	if err := strictDecodeYAML(data, &rule); err != nil {
		return decodedLegacyDocument{}, fmt.Errorf("decode rule: %w", err)
	}
	return decodedLegacyDocument{rules: []decodedLegacyRule{{rule: rule, node: node}}}, nil
}

func strictDecodeYAML(data []byte, target any) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(target); err != nil {
		return err
	}

	var extra yaml.Node
	if err := decoder.Decode(&extra); err == nil {
		return fmt.Errorf("multiple YAML documents are not supported")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func validateGlobalConfigFiles(directory string) error {
	patterns := []string{
		filepath.Join(directory, "_global_*.yml"),
		filepath.Join(directory, "_global_*.yaml"),
	}
	for _, pattern := range patterns {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			return fmt.Errorf("scan global config files: %w", err)
		}
		for _, path := range paths {
			data, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read global config %s: %w", path, err)
			}
			var config fireeye.GlobalConfig
			if err := strictDecodeYAML(data, &config); err != nil {
				return fmt.Errorf("decode global config %s: %w", path, err)
			}
		}
	}
	return nil
}

func convertLegacyRule(decoded decodedLegacyRule, index int) (fireeye.ThreatRule, []string, error) {
	rule := decoded.rule
	representations := make([]string, 0, 3)
	for _, field := range []string{"rules", "candidates", "groups"} {
		if yamlMappingValue(decoded.node, field) != nil {
			representations = append(representations, field)
		}
	}
	location := fmt.Sprintf("rules[%d]", index)
	if rule.ID != "" {
		location = fmt.Sprintf("rule %q", rule.ID)
	}
	if len(representations) == 0 {
		return fireeye.ThreatRule{}, nil, fmt.Errorf("%s: rules, candidates, or groups is required", location)
	}
	if len(representations) > 1 {
		return fireeye.ThreatRule{}, nil, fmt.Errorf("%s: ambiguous rule-set fields: %s", location, strings.Join(representations, ", "))
	}
	if yamlMappingValue(decoded.node, "priority") != nil && (rule.Priority < fireeye.PriorityLowest || rule.Priority > fireeye.PriorityHighest) {
		return fireeye.ThreatRule{}, nil, fmt.Errorf("%s: priority must be in range %d..%d", location, fireeye.PriorityLowest, fireeye.PriorityHighest)
	}

	converted := fireeye.ThreatRule{
		ID:          rule.ID,
		Meta:        rule.Meta,
		Enabled:     rule.Enabled,
		Priority:    rule.Priority,
		Sensitivity: rule.Sensitivity,
		Extraction:  rule.Extraction,
		Source:      rule.Source,
		System:      rule.System,
		Level:       rule.Level,
		Tags:        append([]string(nil), rule.Tags...),
		EventType:   rule.EventType,
		Expressions: append([]string(nil), rule.Expressions...),
	}
	switch representations[0] {
	case "rules":
		converted.Groups = []fireeye.RuleGroup{{Logic: groupLogic(rule.RequireAll), Rules: rule.Rules}}
	case "candidates":
		converted.Groups = make([]fireeye.RuleGroup, len(rule.Candidates))
		for candidateIndex, candidate := range rule.Candidates {
			converted.Groups[candidateIndex] = fireeye.RuleGroup{
				Logic: groupLogic(candidate.RequireAll),
				Rules: candidate.Rules,
			}
		}
	case "groups":
		converted.Groups = rule.Groups
	}

	removed := make([]string, 0, len(recognizedHandlingFields))
	for _, field := range recognizedHandlingFields {
		if yamlMappingValue(decoded.node, field) != nil {
			removed = append(removed, field)
		}
	}
	return converted, removed, nil
}

func groupLogic(requireAll bool) fireeye.GroupLogic {
	if requireAll {
		return fireeye.GroupLogicAND
	}
	return fireeye.GroupLogicOR
}

func encodeCurrentDocument(rules []fireeye.ThreatRule, bundle, jsonFormat bool) ([]byte, error) {
	var document any = rules[0]
	if bundle {
		document = currentBundleDocument{Rules: rules}
	}
	if jsonFormat {
		data, err := json.MarshalIndent(document, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	}
	return yaml.Marshal(document)
}

func yamlDocumentRoot(root *yaml.Node) *yaml.Node {
	if root == nil {
		return nil
	}
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil
		}
		return root.Content[0]
	}
	return root
}

func yamlMappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

func validatePathSeparation(inputPath, outputPath string, inputDirectory bool) error {
	resolvedInput, err := resolvePathAllowMissing(inputPath)
	if err != nil {
		return fmt.Errorf("resolve input path: %w", err)
	}
	resolvedOutput, err := resolvePathAllowMissing(outputPath)
	if err != nil {
		return fmt.Errorf("resolve output path: %w", err)
	}
	if resolvedInput == resolvedOutput {
		return fmt.Errorf("input and output paths must differ")
	}
	if inputDirectory && pathWithin(resolvedOutput, resolvedInput) {
		return fmt.Errorf("output directory cannot be inside the input directory")
	}
	return nil
}

func resolvePathAllowMissing(path string) (string, error) {
	path = filepath.Clean(path)
	current := path
	missing := make([]string, 0)
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			for index := len(missing) - 1; index >= 0; index-- {
				resolved = filepath.Join(resolved, missing[index])
			}
			return filepath.Clean(resolved), nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", err
		}
		missing = append(missing, filepath.Base(current))
		current = parent
	}
}

func pathWithin(candidate, parent string) bool {
	relative, err := filepath.Rel(parent, candidate)
	if err != nil {
		return false
	}
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func outputExtensionMatches(inputPath, outputPath string) bool {
	inputJSON := strings.EqualFold(filepath.Ext(inputPath), ".json")
	outputJSON := strings.EqualFold(filepath.Ext(outputPath), ".json")
	if inputJSON {
		return outputJSON
	}
	return !outputJSON && isYAMLFile(outputPath)
}

func isRuleFile(path string) bool {
	return isYAMLFile(path) || strings.EqualFold(filepath.Ext(path), ".json")
}

func isYAMLFile(path string) bool {
	extension := strings.ToLower(filepath.Ext(path))
	return extension == ".yml" || extension == ".yaml"
}

func isGlobalFile(path string) bool {
	return isYAMLFile(path) && strings.HasPrefix(filepath.Base(path), "_global_")
}

func preflightOutputs(outputPath string, outputs []migrationOutput, fileMode, force bool) error {
	if fileMode && len(outputs) != 1 {
		return fmt.Errorf("single-file migration produced %d output artifacts", len(outputs))
	}
	if !fileMode {
		if info, err := os.Stat(outputPath); err == nil && !info.IsDir() {
			return fmt.Errorf("output path is not a directory: %s", outputPath)
		} else if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("inspect output directory: %w", err)
		}
	}

	for _, output := range outputs {
		destination := outputPath
		if !fileMode {
			destination = filepath.Join(outputPath, output.relPath)
		}
		info, err := os.Lstat(destination)
		if err == nil {
			if info.IsDir() {
				return fmt.Errorf("destination is a directory: %s", destination)
			}
			if !force {
				return fmt.Errorf("destination exists; use -force to replace it: %s", destination)
			}
			continue
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("inspect destination %s: %w", destination, err)
		}
	}
	return nil
}

func writeOutputs(outputPath string, outputs []migrationOutput, fileMode, force bool) error {
	if !fileMode {
		if err := os.MkdirAll(outputPath, 0755); err != nil {
			return fmt.Errorf("create output directory: %w", err)
		}
	}
	for _, output := range outputs {
		destination := outputPath
		if !fileMode {
			destination = filepath.Join(outputPath, output.relPath)
		}
		if err := writeFileAtomic(destination, output.data, force); err != nil {
			return fmt.Errorf("write output %s: %w", destination, err)
		}
	}
	return nil
}

func writeFileAtomic(destination string, data []byte, force bool) error {
	directory := filepath.Dir(destination)
	if err := os.MkdirAll(directory, 0755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, "."+filepath.Base(destination)+".tmp-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}()

	if err := temporary.Chmod(0644); err != nil {
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if force {
		return os.Rename(temporaryPath, destination)
	}

	// Linking a same-directory temporary file creates the destination without a
	// race that could overwrite a file created after preflight.
	if err := os.Link(temporaryPath, destination); err != nil {
		return err
	}
	return os.Remove(temporaryPath)
}
