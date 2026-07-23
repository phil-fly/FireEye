package fireeye

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"strings"

	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

// RuleFile contains one or more threat rules from a YAML file.
type RuleFile struct {
	Rules []ThreatRule
}

// LoadRuleFile loads and prepares one rule file.
func LoadRuleFile(rulefile string) (ThreatRule, error) {
	return loadRuleFromFile(rulefile)
}

// LoadRawRuleFile loads raw rule data without compiling regular expressions.
func LoadRawRuleFile(rulefile string) (ThreatRule, error) {
	ruleFile, err := LoadRawRuleFileBundle(rulefile)
	if err != nil {
		return ThreatRule{}, err
	}
	if len(ruleFile.Rules) == 0 {
		return ThreatRule{}, fmt.Errorf("rule file contains no rules")
	}
	if len(ruleFile.Rules) > 1 {
		return ThreatRule{}, fmt.Errorf("rule file contains %d rules; use LoadRawRuleFileBundle", len(ruleFile.Rules))
	}
	return ruleFile.Rules[0], nil
}

// LoadRawRuleFileBundle loads one YAML file that contains either one rule or a rule package.
func LoadRawRuleFileBundle(rulefile string) (RuleFile, error) {
	data, err := os.ReadFile(rulefile)
	if err != nil {
		return RuleFile{}, err
	}

	bundle, err := DecodeRuleBundle(data)
	if err != nil {
		return RuleFile{}, err
	}
	return RuleFile{Rules: bundle.Rules}, nil
}

func initializeLoadedRule(rule *ThreatRule, priorityExplicit bool) {
	rule.priorityExplicit = priorityExplicit
	initializeRulePriorityAndEventType(rule)
}

type ruleBundleDocument struct {
	Rules []ThreatRule `json:"rules" yaml:"rules"`
}

// DecodeRuleBundle strictly decodes one rule or a rules bundle from YAML or JSON bytes.
func DecodeRuleBundle(data []byte) (*RuleBundle, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("rule data is empty")
	}

	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("decode rule document: %w", err)
	}
	node := documentRoot(&root)
	if node == nil || node.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("rule document must be a mapping")
	}

	isBundle := false
	var bundleRulesNode *yaml.Node
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index]
		value := node.Content[index+1]
		if key.Value == "rules" && value.Kind == yaml.SequenceNode {
			isBundle = true
			bundleRulesNode = value
			break
		}
	}

	var rules []ThreatRule
	var priorityExplicit []bool
	if isBundle {
		var document ruleBundleDocument
		if err := strictDecodeRuleYAML(data, &document, node); err != nil {
			return nil, fmt.Errorf("decode rule bundle: %w", err)
		}
		if len(document.Rules) == 0 {
			return nil, fmt.Errorf("rules is required")
		}
		rules = document.Rules
		priorityExplicit = make([]bool, len(bundleRulesNode.Content))
		for ruleIndex, ruleNode := range bundleRulesNode.Content {
			priorityExplicit[ruleIndex] = yamlMappingNodeHasKey(ruleNode, "priority")
		}
	} else {
		var rule ThreatRule
		if err := strictDecodeRuleYAML(data, &rule, node); err != nil {
			return nil, fmt.Errorf("decode rule: %w", err)
		}
		rules = []ThreatRule{rule}
		priorityExplicit = []bool{yamlMappingNodeHasKey(node, "priority")}
	}

	for index := range rules {
		initializeLoadedRule(&rules[index], priorityExplicit[index])
		if err := rules[index].validateStructure(); err != nil {
			if isBundle {
				return nil, fmt.Errorf("rules[%d]: %w", index, err)
			}
			return nil, fmt.Errorf("rule: %w", err)
		}
	}

	return &RuleBundle{Rules: rules}, nil
}

func strictDecodeRuleYAML(data []byte, target any, node *yaml.Node) error {
	if err := validateYAMLNodeType(node, reflect.TypeOf(target), ""); err != nil {
		return err
	}

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(target); err != nil {
		return err
	}

	var extra yaml.Node
	if err := decoder.Decode(&extra); err == nil {
		return fmt.Errorf("multiple YAML documents are not supported")
	} else if err != io.EOF {
		return err
	}
	return nil
}

func validateYAMLNodeType(node *yaml.Node, targetType reflect.Type, path string) error {
	if node == nil || targetType == nil {
		return nil
	}
	if node.Kind == yaml.DocumentNode {
		if len(node.Content) == 0 {
			return nil
		}
		return validateYAMLNodeType(node.Content[0], targetType, path)
	}
	if node.Kind == yaml.AliasNode {
		return validateYAMLNodeType(node.Alias, targetType, path)
	}
	for targetType.Kind() == reflect.Pointer {
		if node.Tag == "!!null" {
			return nil
		}
		targetType = targetType.Elem()
	}
	if node.Tag == "!!null" && yamlTypeAllowsNull(targetType) {
		return nil
	}

	switch targetType.Kind() {
	case reflect.Struct:
		if node.Kind != yaml.MappingNode {
			return yamlNodeTypeError(path, "mapping", node)
		}
		fields := yamlStructFields(targetType)
		for index := 0; index+1 < len(node.Content); index += 2 {
			keyNode := node.Content[index]
			valueNode := node.Content[index+1]
			fieldPath := appendYAMLPath(path, keyNode.Value)
			fieldType, ok := fields[keyNode.Value]
			if !ok {
				return fmt.Errorf("%s: field %s not found in type %s", fieldPath, keyNode.Value, targetType)
			}
			if err := validateYAMLNodeType(valueNode, fieldType, fieldPath); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		if node.Kind != yaml.MappingNode {
			return yamlNodeTypeError(path, "mapping", node)
		}
		for index := 0; index+1 < len(node.Content); index += 2 {
			keyNode := node.Content[index]
			valueNode := node.Content[index+1]
			valuePath := appendYAMLPath(path, keyNode.Value)
			if err := validateYAMLNodeType(keyNode, targetType.Key(), valuePath); err != nil {
				return err
			}
			if err := validateYAMLNodeType(valueNode, targetType.Elem(), valuePath); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice, reflect.Array:
		if node.Kind != yaml.SequenceNode {
			return yamlNodeTypeError(path, "sequence", node)
		}
		for index, item := range node.Content {
			if err := validateYAMLNodeType(item, targetType.Elem(), appendYAMLIndex(path, index)); err != nil {
				return err
			}
		}
		return nil
	case reflect.Interface:
		return nil
	default:
		if node.Kind != yaml.ScalarNode {
			return yamlNodeTypeError(path, "scalar", node)
		}
		value := reflect.New(targetType)
		if err := node.Decode(value.Interface()); err != nil {
			return fmt.Errorf("%s: %w", yamlDisplayPath(path), err)
		}
		return nil
	}
}

func yamlStructFields(targetType reflect.Type) map[string]reflect.Type {
	fields := make(map[string]reflect.Type)
	for index := 0; index < targetType.NumField(); index++ {
		field := targetType.Field(index)
		if field.PkgPath != "" {
			continue
		}

		tagParts := strings.Split(field.Tag.Get("yaml"), ",")
		if len(tagParts) > 0 && tagParts[0] == "-" {
			continue
		}
		if len(tagParts) > 1 && yamlTagHasOption(tagParts[1:], "inline") {
			inlineType := field.Type
			for inlineType.Kind() == reflect.Pointer {
				inlineType = inlineType.Elem()
			}
			if inlineType.Kind() == reflect.Struct {
				for name, nestedType := range yamlStructFields(inlineType) {
					fields[name] = nestedType
				}
			}
			continue
		}

		name := ""
		if len(tagParts) > 0 {
			name = tagParts[0]
		}
		if name == "" {
			name = strings.ToLower(field.Name)
		}
		fields[name] = field.Type
	}
	return fields
}

func yamlTagHasOption(options []string, want string) bool {
	for _, option := range options {
		if option == want {
			return true
		}
	}
	return false
}

func yamlTypeAllowsNull(targetType reflect.Type) bool {
	switch targetType.Kind() {
	case reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return true
	default:
		return false
	}
}

func appendYAMLPath(path, field string) string {
	if path == "" {
		return field
	}
	return path + "." + field
}

func appendYAMLIndex(path string, index int) string {
	return fmt.Sprintf("%s[%d]", path, index)
}

func yamlDisplayPath(path string) string {
	if path == "" {
		return "rule"
	}
	return path
}

func yamlNodeTypeError(path, expected string, node *yaml.Node) error {
	return fmt.Errorf("%s: expected %s, got %s", yamlDisplayPath(path), expected, yamlNodeKindName(node.Kind))
}

func yamlNodeKindName(kind yaml.Kind) string {
	switch kind {
	case yaml.DocumentNode:
		return "document"
	case yaml.SequenceNode:
		return "sequence"
	case yaml.MappingNode:
		return "mapping"
	case yaml.ScalarNode:
		return "scalar"
	case yaml.AliasNode:
		return "alias"
	default:
		return "unknown"
	}
}

// SaveRuleToFile writes one rule to a YAML file.
func SaveRuleToFile(rule ThreatRule, filePath string) error {
	data, err := yaml.Marshal(&rule)
	if err != nil {
		return fmt.Errorf("yaml.Marshal. %s", err.Error())
	}

	err = os.WriteFile(filePath, data, 0644)
	if err != nil {
		return fmt.Errorf("write file: %w", err)
	}

	return nil
}

// loadRuleFromFile loads and validates one rule file.
func loadRuleFromFile(rulefile string) (t ThreatRule, err error) {
	t, err = LoadRawRuleFile(rulefile)
	if err != nil {
		return t, err
	}

	if err := t.Validate(); err != nil {
		return t, fmt.Errorf("validate rule: %w", err)
	}

	return t, nil
}

var vulnIDPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)CVE-\d{4}-\d+`),
	regexp.MustCompile(`(?i)CNVD-\d{4}-\d+`),
	regexp.MustCompile(`(?i)CNNVD-\d{4}-\d+`),
}

// initializeRulePriorityAndEventType derives priority and event type metadata.
func initializeRulePriorityAndEventType(t *ThreatRule) bool {
	modified := false

	if hasVulnerabilityID(t.Tags) && !t.priorityExplicit && t.Priority <= PriorityMedium {
		t.Priority = PriorityHigh
		log.Infof("vulnerability id found; raised rule priority: %s", t.ID)
		modified = true
	}

	if t.EventType == "" {
		newEventType := determineEventType(t)
		if newEventType != "" {
			t.EventType = newEventType
			log.Infof("event type set to %s: %s", newEventType, t.ID)
			modified = true
		}
	}

	return modified
}

func yamlMappingNodeHasKey(node *yaml.Node, key string) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return true
		}
	}
	return false
}

func documentRoot(node *yaml.Node) *yaml.Node {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		return node.Content[0]
	}
	return node
}

func hasVulnerabilityID(tags []string) bool {
	for _, tag := range tags {
		for _, pattern := range vulnIDPatterns {
			if pattern.MatchString(tag) {
				return true
			}
		}
	}
	return false
}

type keywordEventType struct {
	eventType string
	keywords  []string
}

var titleEventTypeRules = []keywordEventType{
	{eventType: "SQL Injection", keywords: []string{"sql injection", "sql注入"}},
	{eventType: "Command Execution", keywords: []string{"command", "cmd", "命令执行"}},
	{eventType: "File Read", keywords: []string{"file read", "文件读取"}},
	{eventType: "Path Traversal", keywords: []string{"path traversal", "目录穿越", "路径穿越"}},
	{eventType: "Deserialization", keywords: []string{"deseriali", "反序列化"}},
	{eventType: "Code Execution", keywords: []string{"code execution", "代码执行"}},
	{eventType: "File Write", keywords: []string{"file write", "文件写入"}},
	{eventType: "Sensitive Information Leakage", keywords: []string{"information leak", "信息泄露"}},
	{eventType: "Cross Site Scripting", keywords: []string{"xss", "cross site script"}},
	{eventType: "XML External Entity Injection", keywords: []string{"xxe", "xml external"}},
	{eventType: "Server-Side Request Forgery", keywords: []string{"ssrf", "server side request"}},
	{eventType: "Cross Site Request Forgery", keywords: []string{"csrf", "cross site request"}},
	{eventType: "CRLF Injection", keywords: []string{"crlf"}},
}

var simpleTitleEventTypeRules = []keywordEventType{
	{eventType: "Spider", keywords: []string{"spider", "爬虫"}},
	{eventType: "Service Probing", keywords: []string{"probe", "探测"}},
	{eventType: "Tool Identification", keywords: []string{"tool", "工具"}},
}

var tagEventTypeRules = []keywordEventType{
	{eventType: "SQL Injection", keywords: []string{"sql"}},
	{eventType: "Command Execution", keywords: []string{"command", "cmd"}},
	{eventType: "File Read", keywords: []string{"file read"}},
	{eventType: "Path Traversal", keywords: []string{"path traversal"}},
	{eventType: "Cross Site Scripting", keywords: []string{"xss"}},
	{eventType: "XML External Entity Injection", keywords: []string{"xxe"}},
	{eventType: "Server-Side Request Forgery", keywords: []string{"ssrf"}},
}

// determineEventType derives an event type from rule title and tags.
func determineEventType(t *ThreatRule) string {
	title := strings.ToLower(t.Title)

	if eventType := matchKeywordRules(title, titleEventTypeRules); eventType != "" {
		return eventType
	}
	if eventType := classifyBruteForce(title); eventType != "" {
		return eventType
	}
	if eventType := classifyScanning(title); eventType != "" {
		return eventType
	}
	if eventType := matchKeywordRules(title, simpleTitleEventTypeRules); eventType != "" {
		return eventType
	}
	if eventType := classifyTags(t.Tags); eventType != "" {
		return eventType
	}
	return "other"
}

func matchKeywordRules(text string, rules []keywordEventType) string {
	for _, rule := range rules {
		if containsAnyKeyword(text, rule.keywords) {
			return rule.eventType
		}
	}
	return ""
}

func containsAnyKeyword(text string, keywords []string) bool {
	for _, keyword := range keywords {
		if strings.Contains(text, keyword) {
			return true
		}
	}
	return false
}

func classifyBruteForce(title string) string {
	if !containsAnyKeyword(title, []string{"brute", "爆破"}) {
		return ""
	}
	if containsAnyKeyword(title, []string{"password", "口令"}) {
		return "Password Brute-Force"
	}
	if containsAnyKeyword(title, []string{"path", "路径"}) {
		return "Path Brute-Force"
	}
	return ""
}

func classifyScanning(title string) string {
	if !containsAnyKeyword(title, []string{"scan", "扫描"}) {
		return ""
	}
	if containsAnyKeyword(title, []string{"port", "端口"}) {
		return "Port Scanning"
	}
	return "Intelligence Gathering"
}

func classifyTags(tags []string) string {
	for _, tag := range tags {
		if eventType := matchKeywordRules(strings.ToLower(tag), tagEventTypeRules); eventType != "" {
			return eventType
		}
	}
	return ""
}

// IsRuleFile reports whether filename has a YAML rule extension.
func IsRuleFile(filename string) bool {
	ext := strings.ToLower(getFileExt(filename))
	return ext == ".yml" || ext == ".yaml"
}

// getFileExt returns the file extension.
func getFileExt(filename string) string {
	for i := len(filename) - 1; i >= 0; i-- {
		if filename[i] == '.' {
			return filename[i:]
		}
	}
	return ""
}
