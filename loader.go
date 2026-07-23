package fireeye

import (
	"bytes"
	"fmt"
	"io"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

func initializeLoadedRule(rule *ThreatRule, priorityExplicit bool) {
	rule.priorityExplicit = priorityExplicit
}

type ruleBundleDocument struct {
	Rules []ThreatRule `json:"rules" yaml:"rules"`
}

// DecodeRuleBundle strictly decodes one rule or a rules bundle from YAML or JSON bytes.
func DecodeRuleBundle(data []byte) (RuleBundle, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return RuleBundle{}, fmt.Errorf("rule data is empty")
	}

	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return RuleBundle{}, fmt.Errorf("decode rule document: %w", err)
	}
	node := documentRoot(&root)
	if node == nil || node.Kind != yaml.MappingNode {
		return RuleBundle{}, fmt.Errorf("rule document must be a mapping")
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
			return RuleBundle{}, fmt.Errorf("decode rule bundle: %w", err)
		}
		if len(document.Rules) == 0 {
			return RuleBundle{}, fmt.Errorf("rules is required")
		}
		rules = document.Rules
		priorityExplicit = make([]bool, len(bundleRulesNode.Content))
		for ruleIndex, ruleNode := range bundleRulesNode.Content {
			priorityExplicit[ruleIndex] = yamlMappingNodeHasKey(ruleNode, "priority")
		}
	} else {
		var rule ThreatRule
		if err := strictDecodeRuleYAML(data, &rule, node); err != nil {
			return RuleBundle{}, fmt.Errorf("decode rule: %w", err)
		}
		rules = []ThreatRule{rule}
		priorityExplicit = []bool{yamlMappingNodeHasKey(node, "priority")}
	}

	for index := range rules {
		initializeLoadedRule(&rules[index], priorityExplicit[index])
		if err := rules[index].validateStructure(); err != nil {
			if isBundle {
				return RuleBundle{}, fmt.Errorf("rules[%d]: %w", index, err)
			}
			return RuleBundle{}, fmt.Errorf("rule: %w", err)
		}
	}

	return RuleBundle{Rules: rules}, nil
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
