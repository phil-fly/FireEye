package fireeye

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

// GlobalConfig contains reusable patterns and templates.
type GlobalConfig struct {
	Version             string                    `yaml:"version"`              // config version
	Patterns            map[string]string         `yaml:"patterns"`             // pattern variables
	RuleTemplates       map[string]Rule           `yaml:"rule_templates"`       // rule templates
	ExtractionTemplates map[string]ExtractionNode `yaml:"extraction_templates"` // extraction templates
}

// NewGlobalConfig creates an empty global config.
func NewGlobalConfig() *GlobalConfig {
	return &GlobalConfig{
		Version:             "1.0",
		Patterns:            make(map[string]string),
		RuleTemplates:       make(map[string]Rule),
		ExtractionTemplates: make(map[string]ExtractionNode),
	}
}

// LoadGlobalConfig loads all _global_*.yml and _global_*.yaml files in a directory.
func LoadGlobalConfig(dirPath string) (*GlobalConfig, error) {
	config := NewGlobalConfig()

	pattern := filepath.Join(dirPath, "_global_*.yml")
	files, err := filepath.Glob(pattern)
	if err != nil {
		return config, fmt.Errorf("scan global config files: %v", err)
	}

	patternYaml := filepath.Join(dirPath, "_global_*.yaml")
	filesYaml, err := filepath.Glob(patternYaml)
	if err == nil {
		files = append(files, filesYaml...)
	}

	if len(files) == 0 {
		log.Debug("no global config files found; using defaults")
		return config, nil
	}

	for _, file := range files {
		if err := config.loadFromFile(file); err != nil {
			log.Warnf("load global config file %s failed: %v", file, err)
			continue
		}
		log.Infof("loaded global config file: %s", filepath.Base(file))
	}

	log.Infof("global config loaded: patterns=%d rule_templates=%d extraction_templates=%d",
		len(config.Patterns), len(config.RuleTemplates), len(config.ExtractionTemplates))

	return config, nil
}

// loadFromFile loads and merges one config file.
func (g *GlobalConfig) loadFromFile(filePath string) error {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("read file: %v", err)
	}

	var fileConfig GlobalConfig
	if err := yaml.Unmarshal(data, &fileConfig); err != nil {
		return fmt.Errorf("parse YAML: %v", err)
	}

	for k, v := range fileConfig.Patterns {
		g.Patterns[k] = v
	}
	for k, v := range fileConfig.RuleTemplates {
		g.RuleTemplates[k] = v
	}
	for k, v := range fileConfig.ExtractionTemplates {
		g.ExtractionTemplates[k] = v
	}

	return nil
}

// ResolveVariables expands ${VAR_NAME} placeholders in a string.
func (g *GlobalConfig) ResolveVariables(input string) string {
	if g == nil || len(g.Patterns) == 0 {
		return input
	}

	varPattern := regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

	result := varPattern.ReplaceAllStringFunc(input, func(match string) string {
		varName := match[2 : len(match)-1]
		if value, ok := g.Patterns[varName]; ok {
			log.Debugf("resolved variable: ${%s} -> %s", varName, truncateLogString(value))
			return value
		}
		log.Warnf("undefined variable: ${%s}", varName)
		return match
	})

	return result
}

// ResolveVariablesInSlice expands variables in a string slice.
func (g *GlobalConfig) ResolveVariablesInSlice(inputs []string) []string {
	if g == nil || len(inputs) == 0 {
		return inputs
	}

	result := make([]string, len(inputs))
	for i, input := range inputs {
		result[i] = g.ResolveVariables(input)
	}
	return result
}

// ResolveVariablesInRule expands variables in a field rule.
func (g *GlobalConfig) ResolveVariablesInRule(rule *Rule) {
	if g == nil || rule == nil {
		return
	}

	for i, data := range rule.Values {
		if str, ok := data.(string); ok {
			rule.Values[i] = g.ResolveVariables(str)
		}
	}

	for i, ext := range rule.Extraction {
		ext.Expression = g.ResolveVariables(ext.Expression)
		rule.Extraction[i] = ext
	}
}

// ResolveVariablesInExtractionNode expands variables in an extraction node.
func (g *GlobalConfig) ResolveVariablesInExtractionNode(node *ExtractionNode) {
	if g == nil || node == nil {
		return
	}

	node.Field = g.ResolveVariables(node.Field)

	for i, rule := range node.Rules {
		rule.Expression = g.ResolveVariables(rule.Expression)
		node.Rules[i] = rule
	}
}

// ResolveRuleRef resolves a rule_templates.name reference.
func (g *GlobalConfig) ResolveRuleRef(refPath string) (Rule, bool) {
	if g == nil {
		return Rule{}, false
	}

	parts := strings.Split(refPath, ".")
	if len(parts) != 2 {
		log.Warnf("invalid rule reference path: %s", refPath)
		return Rule{}, false
	}

	prefix := parts[0]
	name := parts[1]

	if prefix != "rule_templates" {
		log.Warnf("unsupported reference prefix: %s (expected rule_templates)", prefix)
		return Rule{}, false
	}

	if template, ok := g.RuleTemplates[name]; ok {
		ruleCopy := deepCopyRule(template)
		g.ResolveVariablesInRule(&ruleCopy)
		log.Debugf("resolved rule reference: %s", refPath)
		return ruleCopy, true
	}

	log.Warnf("rule template not found: %s", name)
	return Rule{}, false
}

// ResolveExtractionRef resolves an extraction_templates.name reference.
func (g *GlobalConfig) ResolveExtractionRef(refPath string) (ExtractionNode, bool) {
	if g == nil {
		return ExtractionNode{}, false
	}

	parts := strings.Split(refPath, ".")
	if len(parts) != 2 {
		log.Warnf("invalid extraction reference path: %s", refPath)
		return ExtractionNode{}, false
	}

	prefix := parts[0]
	name := parts[1]

	if prefix != "extraction_templates" {
		log.Warnf("unsupported reference prefix: %s (expected extraction_templates)", prefix)
		return ExtractionNode{}, false
	}

	if template, ok := g.ExtractionTemplates[name]; ok {
		nodeCopy := deepCopyExtractionNode(template)
		g.ResolveVariablesInExtractionNode(&nodeCopy)
		log.Debugf("resolved extraction reference: %s", refPath)
		return nodeCopy, true
	}

	log.Warnf("extraction template not found: %s", name)
	return ExtractionNode{}, false
}

func resolveRuleReferencesWithConfig(rule *ThreatRule, globalConfig *GlobalConfig) {
	if globalConfig == nil || rule == nil {
		return
	}

	resolveFieldRuleReferences(rule.ID, rule.Rules, globalConfig)
	for groupIndex := range rule.Groups {
		resolveFieldRuleReferences(rule.ID, rule.Groups[groupIndex].Rules, globalConfig)
	}

	for name, node := range rule.Extraction {
		if node.Ref != "" {
			if resolved, ok := globalConfig.ResolveExtractionRef(node.Ref); ok {
				rule.Extraction[name] = resolved
				log.Debugf("resolved extraction ref: rule=%s name=%s ref=%s", rule.ID, name, node.Ref)
			}
			continue
		}

		resolvedNode := node
		resolvedNode.Field = globalConfig.ResolveVariables(node.Field)
		for i, extRule := range resolvedNode.Rules {
			resolvedNode.Rules[i].Expression = globalConfig.ResolveVariables(extRule.Expression)
		}
		rule.Extraction[name] = resolvedNode
	}
}

func resolveFieldRuleReferences(ruleID string, rules map[string]Rule, globalConfig *GlobalConfig) {
	for fieldName, ruleData := range rules {
		if ruleData.Ref != "" {
			if resolved, ok := globalConfig.ResolveRuleRef(ruleData.Ref); ok {
				if ruleData.Sensitivity {
					resolved.Sensitivity = ruleData.Sensitivity
				}
				if ruleData.Negate {
					resolved.Negate = ruleData.Negate
				}
				rules[fieldName] = resolved
				log.Debugf("resolved rule ref: rule=%s field=%s ref=%s", ruleID, fieldName, ruleData.Ref)
			}
			continue
		}

		resolvedRule := ruleData
		for i, data := range resolvedRule.Values {
			if str, ok := data.(string); ok {
				resolvedRule.Values[i] = globalConfig.ResolveVariables(str)
			}
		}
		rules[fieldName] = resolvedRule
	}
}

// deepCopyRule returns a deep copy of a field rule.
func deepCopyRule(src Rule) Rule {
	dst := Rule{
		Ref:             src.Ref,
		Sensitivity:     src.Sensitivity,
		ValueExtraction: src.ValueExtraction,
		Type:            src.Type,
		Negate:          src.Negate,
	}

	if len(src.Values) > 0 {
		dst.Values = make([]any, len(src.Values))
		copy(dst.Values, src.Values)
	}

	if len(src.Extraction) > 0 {
		dst.Extraction = make([]ExtractionRule, len(src.Extraction))
		copy(dst.Extraction, src.Extraction)
	}

	return dst
}

// deepCopyExtractionNode returns a deep copy of an extraction node.
func deepCopyExtractionNode(src ExtractionNode) ExtractionNode {
	dst := ExtractionNode{
		Ref:   src.Ref,
		Field: src.Field,
	}

	if len(src.Rules) > 0 {
		dst.Rules = make([]ExtractionRule, len(src.Rules))
		copy(dst.Rules, src.Rules)
	}

	return dst
}

// GetPattern returns one pattern by name.
func (g *GlobalConfig) GetPattern(name string) (string, bool) {
	if g == nil {
		return "", false
	}
	value, ok := g.Patterns[name]
	return value, ok
}

// GetRuleTemplate returns a copy of one rule template.
func (g *GlobalConfig) GetRuleTemplate(name string) (Rule, bool) {
	if g == nil {
		return Rule{}, false
	}
	value, ok := g.RuleTemplates[name]
	if !ok {
		return Rule{}, false
	}
	return deepCopyRule(value), true
}

// GetExtractionTemplate returns a copy of one extraction template.
func (g *GlobalConfig) GetExtractionTemplate(name string) (ExtractionNode, bool) {
	if g == nil {
		return ExtractionNode{}, false
	}
	value, ok := g.ExtractionTemplates[name]
	if !ok {
		return ExtractionNode{}, false
	}
	return deepCopyExtractionNode(value), true
}

// ListPatterns returns a copy of all pattern variables.
func (g *GlobalConfig) ListPatterns() map[string]string {
	if g == nil {
		return nil
	}
	patterns := make(map[string]string, len(g.Patterns))
	for key, value := range g.Patterns {
		patterns[key] = value
	}
	return patterns
}

// ListRuleTemplates returns all rule template names.
func (g *GlobalConfig) ListRuleTemplates() []string {
	if g == nil {
		return nil
	}
	names := make([]string, 0, len(g.RuleTemplates))
	for name := range g.RuleTemplates {
		names = append(names, name)
	}
	return names
}

// ListExtractionTemplates returns all extraction template names.
func (g *GlobalConfig) ListExtractionTemplates() []string {
	if g == nil {
		return nil
	}
	names := make([]string, 0, len(g.ExtractionTemplates))
	for name := range g.ExtractionTemplates {
		names = append(names, name)
	}
	return names
}
