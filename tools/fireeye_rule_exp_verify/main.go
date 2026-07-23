package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	fireeye "github.com/phil-fly/FireEye"
	"github.com/phil-fly/FireEye/httpfields"
	"github.com/phil-fly/FireEye/rulefile"
)

const externalRuleDirectoryEnv = "FIREEYE_RULE_EXP_DIR"

var (
	requestLinePattern = regexp.MustCompile(`^([A-Za-z]+)[ \t]+(.+)$`)
	httpVersionPattern = regexp.MustCompile(`[ \t]+HTTP/([0-9]+(?:\.[0-9]+)?)$`)
	placeholderPattern = regexp.MustCompile(`\{\{[^{}]+\}\}`)
	headerNamePattern  = regexp.MustCompile(`^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]+$`)
)

var supportedMethods = map[string]struct{}{
	"CONNECT": {},
	"DELETE":  {},
	"GET":     {},
	"HEAD":    {},
	"OPTIONS": {},
	"PATCH":   {},
	"POST":    {},
	"PUT":     {},
	"TRACE":   {},
}

type verifyOptions struct {
	inputDirectory string
	sensitivity    bool
}

type loadedRule struct {
	file string
	rule fireeye.ThreatRule
}

type verificationReport struct {
	InputDirectory string                 `json:"input_directory"`
	Sensitivity    bool                   `json:"sensitivity_mode"`
	Summary        verificationSummary    `json:"summary"`
	Expressions    []expressionValidation `json:"expressions"`
}

type verificationSummary struct {
	Files                    int `json:"files"`
	Rules                    int `json:"rules"`
	RulesWithExpressions     int `json:"rules_with_expressions"`
	Expressions              int `json:"expressions"`
	TestableExpressions      int `json:"testable_expressions"`
	UnsupportedExpressions   int `json:"unsupported_expressions"`
	ParseFailedExpressions   int `json:"parse_failed_expressions"`
	SelfMatchedExpressions   int `json:"self_matched_expressions"`
	SelfMissedExpressions    int `json:"self_missed_expressions"`
	FullMatchedExpressions   int `json:"full_matched_expressions"`
	FullUnmatchedExpressions int `json:"full_unmatched_expressions"`
	SelectedSelfExpressions  int `json:"selected_self_expressions"`
	SelectedOtherExpressions int `json:"selected_other_expressions"`
	ShadowedExpressions      int `json:"shadowed_expressions"`
	EngineMissExpressions    int `json:"engine_miss_expressions"`
	RulesTestable            int `json:"rules_testable"`
	RulesSelfMatched         int `json:"rules_self_matched"`
	RulesFullMatched         int `json:"rules_full_matched"`
	RulesSelectedSelf        int `json:"rules_selected_self"`
	RulesSelectedOther       int `json:"rules_selected_other"`
}

type expressionValidation struct {
	File             string   `json:"file"`
	RuleID           string   `json:"rule_id"`
	ExpressionIndex  int      `json:"expression_index"`
	Sample           string   `json:"sample"`
	Outcome          string   `json:"outcome"`
	Normalizations   []string `json:"normalizations,omitempty"`
	Error            string   `json:"error,omitempty"`
	SelfMatched      bool     `json:"self_matched"`
	FullMatched      bool     `json:"full_matched"`
	SelectedRuleID   string   `json:"selected_rule_id,omitempty"`
	ExpectedPriority int      `json:"expected_priority"`
	SelectedPriority int      `json:"selected_priority,omitempty"`
}

type normalizedExpression struct {
	rawRequest     string
	normalizations []string
}

type unsupportedExpressionError struct {
	reason string
}

func (e unsupportedExpressionError) Error() string {
	return e.reason
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("fireeye_rule_exp_verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inputDirectory := flags.String("input", "", "current FireEye rule directory")
	reportPath := flags.String("report", "", "optional JSON report path")
	force := flags.Bool("force", false, "replace an existing JSON report")
	sensitivity := flags.Bool("sensitivity", false, "enable Engine sensitivity mode")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(flags.Args(), " "))
		return 2
	}

	report, err := verifyRuleExpressions(verifyOptions{
		inputDirectory: *inputDirectory,
		sensitivity:    *sensitivity,
	})
	if err != nil {
		fmt.Fprintf(stderr, "verify FireEye rule expressions: %v\n", err)
		return 1
	}
	if *reportPath != "" {
		if err := writeReport(*reportPath, report, *force); err != nil {
			fmt.Fprintf(stderr, "write expression report: %v\n", err)
			return 1
		}
	}
	printSummary(stdout, report)
	return 0
}

func printSummary(writer io.Writer, report verificationReport) {
	summary := report.Summary
	fmt.Fprintln(writer, "Expression verification complete")
	fmt.Fprintf(writer, "Files: %d\n", summary.Files)
	fmt.Fprintf(writer, "Rules: %d\n", summary.Rules)
	fmt.Fprintf(writer, "Rules with exp: %d\n", summary.RulesWithExpressions)
	fmt.Fprintf(writer, "Expressions: %d\n", summary.Expressions)
	fmt.Fprintf(writer, "Testable expressions: %d/%d (%s)\n", summary.TestableExpressions, summary.Expressions, percentage(summary.TestableExpressions, summary.Expressions))
	fmt.Fprintf(writer, "Unsupported expressions: %d\n", summary.UnsupportedExpressions)
	fmt.Fprintf(writer, "Parse failures: %d\n", summary.ParseFailedExpressions)
	fmt.Fprintf(writer, "Self-matched expressions: %d/%d (%s)\n", summary.SelfMatchedExpressions, summary.TestableExpressions, percentage(summary.SelfMatchedExpressions, summary.TestableExpressions))
	fmt.Fprintf(writer, "Full-snapshot matches: %d\n", summary.FullMatchedExpressions)
	fmt.Fprintf(writer, "Selected as self: %d\n", summary.SelectedSelfExpressions)
	fmt.Fprintf(writer, "Selected as other: %d\n", summary.SelectedOtherExpressions)
	fmt.Fprintf(writer, "Rules testable: %d/%d (%s)\n", summary.RulesTestable, summary.RulesWithExpressions, percentage(summary.RulesTestable, summary.RulesWithExpressions))
	fmt.Fprintf(writer, "Rules self-matched: %d/%d (%s)\n", summary.RulesSelfMatched, summary.RulesTestable, percentage(summary.RulesSelfMatched, summary.RulesTestable))
	fmt.Fprintf(writer, "Rules selected as self: %d/%d (%s)\n", summary.RulesSelectedSelf, summary.RulesTestable, percentage(summary.RulesSelectedSelf, summary.RulesTestable))
}

func verifyRuleExpressions(opts verifyOptions) (verificationReport, error) {
	if strings.TrimSpace(opts.inputDirectory) == "" {
		return verificationReport{}, fmt.Errorf("input directory is required")
	}
	inputDirectory, err := filepath.Abs(opts.inputDirectory)
	if err != nil {
		return verificationReport{}, fmt.Errorf("resolve input directory: %w", err)
	}

	rules, globalConfig, fileCount, err := loadCurrentRuleSet(inputDirectory)
	if err != nil {
		return verificationReport{}, err
	}
	allRules := make([]fireeye.ThreatRule, len(rules))
	for index := range rules {
		allRules[index] = rules[index].rule
	}
	fullEngine, err := buildEngine(allRules, globalConfig)
	if err != nil {
		return verificationReport{}, fmt.Errorf("load full rule snapshot: %w", err)
	}

	report := verificationReport{
		InputDirectory: inputDirectory,
		Sensitivity:    opts.sensitivity,
		Summary: verificationSummary{
			Files: fileCount,
			Rules: len(rules),
		},
		Expressions: make([]expressionValidation, 0),
	}
	rulesTestable := make(map[string]bool)
	rulesSelfMatched := make(map[string]bool)
	rulesFullMatched := make(map[string]bool)
	rulesSelectedSelf := make(map[string]bool)
	rulesSelectedOther := make(map[string]bool)

	for _, loaded := range rules {
		if len(loaded.rule.Expressions) == 0 {
			continue
		}
		report.Summary.RulesWithExpressions++
		report.Summary.Expressions += len(loaded.rule.Expressions)

		selfEngine, err := buildEngine([]fireeye.ThreatRule{loaded.rule}, globalConfig)
		if err != nil {
			return verificationReport{}, fmt.Errorf("prepare self-match engine for rule %s: %w", loaded.rule.ID, err)
		}
		for expressionIndex, expression := range loaded.rule.Expressions {
			result := expressionValidation{
				File:             loaded.file,
				RuleID:           loaded.rule.ID,
				ExpressionIndex:  expressionIndex,
				Sample:           expressionSample(expression),
				ExpectedPriority: int(loaded.rule.Priority),
			}

			normalized, err := normalizeExpression(loaded.rule, expression)
			if err != nil {
				var unsupported unsupportedExpressionError
				if errors.As(err, &unsupported) {
					result.Outcome = "unsupported"
					report.Summary.UnsupportedExpressions++
				} else {
					result.Outcome = "parse-failed"
					report.Summary.ParseFailedExpressions++
				}
				result.Error = err.Error()
				report.Expressions = append(report.Expressions, result)
				continue
			}
			result.Normalizations = normalized.normalizations
			event, err := httpfields.Parse(normalized.rawRequest)
			if err != nil {
				result.Outcome = "parse-failed"
				result.Error = err.Error()
				report.Summary.ParseFailedExpressions++
				report.Expressions = append(report.Expressions, result)
				continue
			}

			report.Summary.TestableExpressions++
			rulesTestable[loaded.rule.ID] = true
			detectionOptions := fireeye.DetectionOptions{SensitiveFieldsMatchByPresence: opts.sensitivity}
			selfDetection := selfEngine.DetectWithOptions(event, detectionOptions)
			result.SelfMatched = selfDetection.Matched && selfDetection.RuleID == loaded.rule.ID
			if result.SelfMatched {
				report.Summary.SelfMatchedExpressions++
				rulesSelfMatched[loaded.rule.ID] = true
			} else {
				report.Summary.SelfMissedExpressions++
			}

			fullDetection, selectedRule := fullEngine.DetectDetailedWithOptions(event, detectionOptions)
			result.FullMatched = fullDetection.Matched
			if result.FullMatched {
				report.Summary.FullMatchedExpressions++
				result.SelectedRuleID = fullDetection.RuleID
				result.SelectedPriority = int(selectedRule.Priority)
				rulesFullMatched[loaded.rule.ID] = true
				if fullDetection.RuleID == loaded.rule.ID {
					result.Outcome = "selected-as-self"
					report.Summary.SelectedSelfExpressions++
					rulesSelectedSelf[loaded.rule.ID] = true
				} else {
					result.Outcome = "selected-as-other"
					report.Summary.SelectedOtherExpressions++
					rulesSelectedOther[loaded.rule.ID] = true
					if result.SelfMatched {
						report.Summary.ShadowedExpressions++
					}
				}
			} else {
				report.Summary.FullUnmatchedExpressions++
				if result.SelfMatched {
					result.Outcome = "self-matched"
					report.Summary.EngineMissExpressions++
				} else {
					result.Outcome = "self-missed"
				}
			}
			report.Expressions = append(report.Expressions, result)
		}
	}

	report.Summary.RulesTestable = len(rulesTestable)
	report.Summary.RulesSelfMatched = len(rulesSelfMatched)
	report.Summary.RulesFullMatched = len(rulesFullMatched)
	report.Summary.RulesSelectedSelf = len(rulesSelectedSelf)
	report.Summary.RulesSelectedOther = len(rulesSelectedOther)
	if err := validateSummary(report.Summary); err != nil {
		return verificationReport{}, err
	}
	return report, nil
}

func loadCurrentRuleSet(directory string) ([]loadedRule, *fireeye.GlobalConfig, int, error) {
	info, err := os.Stat(directory)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("inspect input directory: %w", err)
	}
	if !info.IsDir() {
		return nil, nil, 0, fmt.Errorf("input path is not a directory")
	}
	globalConfig, err := rulefile.LoadGlobalConfig(directory)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("load global config: %w", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("read input directory: %w", err)
	}

	rules := make([]loadedRule, 0, len(entries))
	fileCount := 0
	for _, entry := range entries {
		if !isCurrentRuleFile(entry.Name()) || isGlobalRuleFile(entry.Name()) {
			continue
		}
		entryInfo, err := entry.Info()
		if err != nil {
			return nil, nil, 0, fmt.Errorf("inspect rule file %s: %w", entry.Name(), err)
		}
		if !entryInfo.Mode().IsRegular() {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("read rule file %s: %w", path, err)
		}
		bundle, err := fireeye.DecodeRuleBundle(data)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("decode rule file %s: %w", path, err)
		}
		fileCount++
		for _, rule := range bundle.Rules {
			rules = append(rules, loadedRule{file: entry.Name(), rule: rule})
		}
	}
	if len(rules) == 0 {
		return nil, nil, 0, fmt.Errorf("input directory contains no current rule files")
	}
	return rules, globalConfig, fileCount, nil
}

func buildEngine(rules []fireeye.ThreatRule, globalConfig *fireeye.GlobalConfig) (*fireeye.Engine, error) {
	engine := fireeye.NewEngine()
	engine.SetPrimaryFields([]string{"Method", "Path", "URI", "RawQuery", "RequestBody"})
	if err := engine.ReplaceRules(fireeye.RuleBundle{GlobalConfig: globalConfig, Rules: rules}, fireeye.LoadOptions{}); err != nil {
		return nil, err
	}
	return engine, nil
}

func normalizeExpression(rule fireeye.ThreatRule, expression string) (normalizedExpression, error) {
	text := strings.ReplaceAll(expression, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = strings.ReplaceAll(text, "\u00a0", " ")
	text = strings.TrimSpace(text)
	if text == "" {
		return normalizedExpression{}, unsupportedExpressionError{reason: "expression is empty"}
	}
	lines := strings.Split(text, "\n")
	changes := make([]string, 0)
	startIndex := -1
	method := ""
	target := ""
	originalVersion := ""
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "@") {
			addNormalization(&changes, "removed expression directive")
			continue
		}
		parsedMethod, parsedTarget, version, ok := parseExpressionRequestLine(trimmed)
		if ok {
			startIndex = index
			method = parsedMethod
			target = parsedTarget
			originalVersion = version
			break
		}
		if isRequestTarget(trimmed) {
			inferredMethod, ok := inferRuleMethod(rule)
			if !ok {
				return normalizedExpression{}, unsupportedExpressionError{reason: "expression target has no unambiguous rule method"}
			}
			startIndex = index
			method = inferredMethod
			target = trimmed
			addNormalization(&changes, "inferred method from rule")
			break
		}
		return normalizedExpression{}, unsupportedExpressionError{reason: "expression does not start with an HTTP request or request target"}
	}
	if startIndex < 0 {
		return normalizedExpression{}, unsupportedExpressionError{reason: "expression contains no HTTP request"}
	}

	if replaced, changed := replacePlaceholders(target); changed {
		target = replaced
		addNormalization(&changes, "replaced template placeholders")
	}
	remainingText := strings.Join(lines[startIndex+1:], "\n")
	if replaced, changed := replacePlaceholders(remainingText); changed {
		remainingText = replaced
		addNormalization(&changes, "replaced template placeholders")
	}
	remainingLines := []string(nil)
	if remainingText != "" {
		remainingLines = strings.Split(remainingText, "\n")
	}

	if originalVersion == "" {
		addNormalization(&changes, "added HTTP/1.1 version")
	} else if originalVersion != "1.1" {
		addNormalization(&changes, "normalized HTTP version to 1.1")
	}
	encodedTarget := encodeTargetWhitespace(target)
	if encodedTarget != target {
		target = encodedTarget
		addNormalization(&changes, "encoded request-target whitespace")
	}
	if strings.Contains(target, "#") {
		target = strings.ReplaceAll(target, "#", "%23")
		addNormalization(&changes, "encoded request-target fragment markers")
	}
	if target == "example.test" || strings.HasPrefix(target, "example.test/") {
		target = "http://" + target
		addNormalization(&changes, "added scheme to host placeholder target")
	}

	targetHost := ""
	if parsedTarget, err := url.Parse(target); err == nil && parsedTarget.IsAbs() {
		targetHost = parsedTarget.Host
		target = parsedTarget.RequestURI()
		if target == "" {
			target = "/"
		}
		addNormalization(&changes, "converted absolute URL to origin form")
	}
	if target == "" {
		return normalizedExpression{}, unsupportedExpressionError{reason: "expression request target is empty"}
	}

	headers, body, host, framingChanged := splitExpressionHeadersAndBody(remainingLines)
	if framingChanged {
		addNormalization(&changes, "normalized HTTP message framing")
	}
	if host == "" {
		host = targetHost
	}
	if host == "" {
		host = "example.test"
		addNormalization(&changes, "added Host header")
	}

	var raw strings.Builder
	fmt.Fprintf(&raw, "%s %s HTTP/1.1\r\n", method, target)
	fmt.Fprintf(&raw, "Host: %s\r\n", host)
	for _, header := range headers {
		raw.WriteString(header)
		raw.WriteString("\r\n")
	}
	if body != "" {
		fmt.Fprintf(&raw, "Content-Length: %d\r\n", len([]byte(body)))
		addNormalization(&changes, "recomputed Content-Length")
	}
	raw.WriteString("\r\n")
	raw.WriteString(body)
	return normalizedExpression{rawRequest: raw.String(), normalizations: changes}, nil
}

func parseExpressionRequestLine(line string) (string, string, string, bool) {
	match := requestLinePattern.FindStringSubmatch(line)
	if len(match) != 3 {
		return "", "", "", false
	}
	method := strings.ToUpper(match[1])
	if _, ok := supportedMethods[method]; !ok {
		return "", "", "", false
	}
	remainder := strings.TrimSpace(match[2])
	version := ""
	if location := httpVersionPattern.FindStringSubmatchIndex(remainder); location != nil {
		version = remainder[location[2]:location[3]]
		remainder = strings.TrimSpace(remainder[:location[0]])
	}
	if remainder == "" {
		return "", "", "", false
	}
	return method, remainder, version, true
}

func inferRuleMethod(rule fireeye.ThreatRule) (string, bool) {
	methods := make(map[string]struct{})
	collectMethods := func(rules map[string]fireeye.Rule) {
		for fieldName, fieldRule := range rules {
			isMethod := false
			for _, candidate := range strings.Split(fieldName, "|") {
				if strings.TrimSpace(candidate) == "Method" {
					isMethod = true
					break
				}
			}
			if !isMethod || fieldRule.Type != fireeye.MatchString || fieldRule.Negate {
				continue
			}
			for _, value := range fieldRule.Values {
				method, ok := value.(string)
				if !ok {
					continue
				}
				method = strings.ToUpper(strings.TrimSpace(method))
				if _, supported := supportedMethods[method]; supported {
					methods[method] = struct{}{}
				}
			}
		}
	}
	collectMethods(rule.Rules)
	for _, group := range rule.Groups {
		collectMethods(group.Rules)
	}
	if len(methods) != 1 {
		return "", false
	}
	for method := range methods {
		return method, true
	}
	return "", false
}

func isRequestTarget(value string) bool {
	lower := strings.ToLower(value)
	return strings.HasPrefix(value, "/") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "{{baseurl}}") ||
		strings.HasPrefix(lower, "{{rooturl}}")
}

func replacePlaceholders(value string) (string, bool) {
	changed := false
	replaced := placeholderPattern.ReplaceAllStringFunc(value, func(token string) string {
		changed = true
		name := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(token, "{{"), "}}")))
		switch name {
		case "baseurl", "rooturl":
			return "http://example.test"
		case "host", "hostname":
			return "example.test"
		case "ip":
			return "192.0.2.1"
		case "interactsh-url":
			return "interact.example"
		case "username":
			return "admin"
		case "password":
			return "password"
		case "cmd":
			return "id"
		case "filename":
			return "test.txt"
		}
		if strings.Contains(name, "num") {
			return "123"
		}
		return "test"
	})
	return replaced, changed
}

func encodeTargetWhitespace(target string) string {
	var encoded strings.Builder
	changed := false
	for _, character := range target {
		if unicode.IsSpace(character) {
			encoded.WriteString("%20")
			changed = true
			continue
		}
		encoded.WriteRune(character)
	}
	if !changed {
		return target
	}
	return encoded.String()
}

func splitExpressionHeadersAndBody(lines []string) ([]string, string, string, bool) {
	separator := -1
	for index, line := range lines {
		if strings.TrimSpace(line) == "" {
			separator = index
			break
		}
	}
	headerLines := lines
	bodyLines := []string(nil)
	framingChanged := false
	if separator >= 0 {
		headerLines = lines[:separator]
		bodyLines = lines[separator+1:]
	} else {
		for index, line := range lines {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if !isHeaderLine(line) {
				headerLines = lines[:index]
				bodyLines = lines[index:]
				framingChanged = true
				break
			}
		}
	}

	headers := make([]string, 0, len(headerLines))
	host := ""
	for _, line := range headerLines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		separatorIndex := strings.IndexByte(line, ':')
		if separatorIndex <= 0 {
			framingChanged = true
			continue
		}
		name := strings.TrimSpace(line[:separatorIndex])
		value := strings.TrimSpace(line[separatorIndex+1:])
		switch strings.ToLower(name) {
		case "host":
			host = value
		case "content-length", "transfer-encoding":
			framingChanged = true
		default:
			headers = append(headers, http.CanonicalHeaderKey(name)+": "+value)
		}
	}
	body := strings.Join(bodyLines, "\n")
	return headers, body, host, framingChanged
}

func isHeaderLine(line string) bool {
	line = strings.TrimSpace(line)
	separatorIndex := strings.IndexByte(line, ':')
	if separatorIndex <= 0 {
		return false
	}
	return headerNamePattern.MatchString(strings.TrimSpace(line[:separatorIndex]))
}

func addNormalization(normalizations *[]string, value string) {
	for _, existing := range *normalizations {
		if existing == value {
			return
		}
	}
	*normalizations = append(*normalizations, value)
}

func expressionSample(expression string) string {
	expression = strings.TrimSpace(strings.ReplaceAll(expression, "\u00a0", " "))
	line := expression
	if newline := strings.IndexByte(line, '\n'); newline >= 0 {
		line = line[:newline]
	}
	runes := []rune(line)
	if len(runes) > 240 {
		return string(runes[:240]) + "..."
	}
	return line
}

func percentage(numerator, denominator int) string {
	if denominator == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.1f%%", float64(numerator)*100/float64(denominator))
}

func isCurrentRuleFile(path string) bool {
	extension := strings.ToLower(filepath.Ext(path))
	return extension == ".yml" || extension == ".yaml" || extension == ".json"
}

func isGlobalRuleFile(path string) bool {
	extension := strings.ToLower(filepath.Ext(path))
	return (extension == ".yml" || extension == ".yaml") && strings.HasPrefix(filepath.Base(path), "_global_")
}

func writeReport(path string, report verificationReport, force bool) error {
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(absolutePath); err == nil {
		if info.IsDir() {
			return fmt.Errorf("report path is a directory: %s", absolutePath)
		}
		if !force {
			return fmt.Errorf("report exists; use -force to replace it: %s", absolutePath)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(absolutePath, data, force)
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
	if err := os.Link(temporaryPath, destination); err != nil {
		return err
	}
	return os.Remove(temporaryPath)
}

func validateSummary(summary verificationSummary) error {
	if summary.Expressions != summary.TestableExpressions+summary.UnsupportedExpressions+summary.ParseFailedExpressions {
		return fmt.Errorf("expression classification total does not balance")
	}
	if summary.TestableExpressions != summary.SelfMatchedExpressions+summary.SelfMissedExpressions {
		return fmt.Errorf("self-match total does not balance")
	}
	if summary.TestableExpressions != summary.FullMatchedExpressions+summary.FullUnmatchedExpressions {
		return fmt.Errorf("full-match total does not balance")
	}
	if summary.FullMatchedExpressions != summary.SelectedSelfExpressions+summary.SelectedOtherExpressions {
		return fmt.Errorf("selection total does not balance")
	}
	return nil
}
