package fireeye

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var variablePattern = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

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

func (g *GlobalConfig) resolveVariables(input string) string {
	if g == nil || len(g.Patterns) == 0 {
		return input
	}

	result := variablePattern.ReplaceAllStringFunc(input, func(match string) string {
		varName := match[2 : len(match)-1]
		if value, ok := g.Patterns[varName]; ok {
			return value
		}
		return match
	})

	return result
}

func validateResolvedVariables(rule *ThreatRule) error {
	if rule == nil {
		return nil
	}
	check := func(path, value string) error {
		if unresolved := variablePattern.FindString(value); unresolved != "" {
			return fmt.Errorf("%s: unresolved variable %q", path, unresolved)
		}
		return nil
	}
	checkRules := func(prefix string, rules map[string]Rule) error {
		for _, fieldName := range sortedRuleFieldNames(rules) {
			fieldRule := rules[fieldName]
			for index, value := range fieldRule.Values {
				if stringValue, ok := value.(string); ok {
					if err := check(fmt.Sprintf("%s.%s.data[%d]", prefix, fieldName, index), stringValue); err != nil {
						return err
					}
				}
			}
			for index, extraction := range fieldRule.Extraction {
				if err := check(fmt.Sprintf("%s.%s.extractionflow[%d].data", prefix, fieldName, index), extraction.Expression); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := checkRules("rules", rule.Rules); err != nil {
		return err
	}
	for index, group := range rule.Groups {
		if err := checkRules(fmt.Sprintf("groups[%d].rules", index), group.Rules); err != nil {
			return err
		}
	}
	extractionNames := make([]string, 0, len(rule.Extraction))
	for name := range rule.Extraction {
		extractionNames = append(extractionNames, name)
	}
	sort.Strings(extractionNames)
	for _, name := range extractionNames {
		node := rule.Extraction[name]
		if err := check("extraction."+name+".field", node.Field); err != nil {
			return err
		}
		for index, extraction := range node.Rules {
			if err := check(fmt.Sprintf("extraction.%s.rules[%d].data", name, index), extraction.Expression); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *GlobalConfig) resolveVariablesInSlice(inputs []string) []string {
	if g == nil || len(inputs) == 0 {
		return inputs
	}

	result := make([]string, len(inputs))
	for i, input := range inputs {
		result[i] = g.resolveVariables(input)
	}
	return result
}

func (g *GlobalConfig) resolveVariablesInRule(rule *Rule) {
	if g == nil || rule == nil {
		return
	}

	for i, data := range rule.Values {
		if str, ok := data.(string); ok {
			rule.Values[i] = g.resolveVariables(str)
		}
	}

	for i, ext := range rule.Extraction {
		ext.Expression = g.resolveVariables(ext.Expression)
		rule.Extraction[i] = ext
	}
}

func (g *GlobalConfig) resolveVariablesInExtractionNode(node *ExtractionNode) {
	if g == nil || node == nil {
		return
	}

	node.Field = g.resolveVariables(node.Field)

	for i, rule := range node.Rules {
		rule.Expression = g.resolveVariables(rule.Expression)
		node.Rules[i] = rule
	}
}

func (g *GlobalConfig) resolveRuleRef(refPath string) (Rule, bool) {
	if g == nil {
		return Rule{}, false
	}

	parts := strings.Split(refPath, ".")
	if len(parts) != 2 {
		return Rule{}, false
	}

	prefix := parts[0]
	name := parts[1]

	if prefix != "rule_templates" {
		return Rule{}, false
	}

	if template, ok := g.RuleTemplates[name]; ok {
		ruleCopy := deepCopyRule(template)
		g.resolveVariablesInRule(&ruleCopy)
		return ruleCopy, true
	}
	return Rule{}, false
}

func (g *GlobalConfig) resolveExtractionRef(refPath string) (ExtractionNode, bool) {
	if g == nil {
		return ExtractionNode{}, false
	}

	parts := strings.Split(refPath, ".")
	if len(parts) != 2 {
		return ExtractionNode{}, false
	}

	prefix := parts[0]
	name := parts[1]

	if prefix != "extraction_templates" {
		return ExtractionNode{}, false
	}

	if template, ok := g.ExtractionTemplates[name]; ok {
		nodeCopy := deepCopyExtractionNode(template)
		g.resolveVariablesInExtractionNode(&nodeCopy)
		return nodeCopy, true
	}
	return ExtractionNode{}, false
}

func resolveRuleReferencesWithConfig(rule *ThreatRule, globalConfig *GlobalConfig) {
	if globalConfig == nil || rule == nil {
		return
	}

	resolveFieldRuleReferences(rule.Rules, globalConfig)
	for groupIndex := range rule.Groups {
		resolveFieldRuleReferences(rule.Groups[groupIndex].Rules, globalConfig)
	}

	for name, node := range rule.Extraction {
		if node.Ref != "" {
			if resolved, ok := globalConfig.resolveExtractionRef(node.Ref); ok {
				rule.Extraction[name] = resolved
			}
			continue
		}

		resolvedNode := node
		resolvedNode.Field = globalConfig.resolveVariables(node.Field)
		for i, extRule := range resolvedNode.Rules {
			resolvedNode.Rules[i].Expression = globalConfig.resolveVariables(extRule.Expression)
		}
		rule.Extraction[name] = resolvedNode
	}
}

func resolveFieldRuleReferences(rules map[string]Rule, globalConfig *GlobalConfig) {
	for fieldName, ruleData := range rules {
		if ruleData.Ref != "" {
			if resolved, ok := globalConfig.resolveRuleRef(ruleData.Ref); ok {
				if ruleData.Sensitivity {
					resolved.Sensitivity = ruleData.Sensitivity
				}
				if ruleData.Negate {
					resolved.Negate = ruleData.Negate
				}
				rules[fieldName] = resolved
			}
			continue
		}

		resolvedRule := ruleData
		for i, data := range resolvedRule.Values {
			if str, ok := data.(string); ok {
				resolvedRule.Values[i] = globalConfig.resolveVariables(str)
			}
		}
		for i, extraction := range resolvedRule.Extraction {
			resolvedRule.Extraction[i].Expression = globalConfig.resolveVariables(extraction.Expression)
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
