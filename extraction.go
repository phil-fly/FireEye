package fireeye

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

type extractionResult struct {
	Success bool
	Value   string
}

// extractionHandle runs named extraction flows.
// Compound fields such as "field1|field2|field3" are tried in order.
func extractionHandle(data map[string]string, ext map[string]ExtractionNode) map[string]string {
	extractionMap := make(map[string]string, len(ext))

	for name, node := range ext {
		if name == "" {
			continue
		}

		result := extractFromCompoundFields(data, node)
		if result.Success && result.Value != "" {
			extractionMap[name] = result.Value
		}
	}

	return extractionMap
}

// extractFromCompoundFields tries each field in a compound field expression.
func extractFromCompoundFields(data map[string]string, node ExtractionNode) extractionResult {
	fields := strings.Split(node.Field, "|")

	for _, fieldName := range fields {
		fieldName = strings.TrimSpace(fieldName)
		if fieldName == "" {
			continue
		}

		value, ok := data[fieldName]
		if !ok || value == "" {
			continue
		}

		result := applyExtractionRules(value, node.Rules)
		if result.Success && result.Value != "" {
			return result
		}
	}

	return extractionResult{Success: false, Value: ""}
}

// getValueFromFields returns the first non-empty field value.
// Use extractFromCompoundFields when each field should run extraction rules.
func getValueFromFields(data map[string]string, fieldNames string) string {
	fields := strings.Split(fieldNames, "|")
	for _, key := range fields {
		key = strings.TrimSpace(key)
		if v, ok := data[key]; ok && v != "" {
			return v
		}
	}
	return ""
}

// valueExtractionHandle runs extraction rules against one value.
func valueExtractionHandle(data string, rules []ExtractionRule) string {
	if data == "" {
		return ""
	}

	result := applyExtractionRules(data, rules)
	return result.Value
}

// applyExtractionRules applies a sequence of extraction rules.
func applyExtractionRules(input string, rules []ExtractionRule) extractionResult {
	if input == "" || len(rules) == 0 {
		return extractionResult{Success: true, Value: input}
	}

	currentValue := input
	for _, rule := range rules {
		var result extractionResult

		switch rule.Type {
		case ExtractionBase64Decode:
			result = applyBase64Extraction(currentValue)
		case ExtractionRegexp:
			result = applyRegexpExtraction(currentValue, rule.Expression)
		case ExtractionURLDecode:
			result = applyURLDecodeExtraction(currentValue)
		case ExtractionGJSON:
			result = applyGJSONExtraction(currentValue, rule.Expression)
		default:
			result = extractionResult{Success: false, Value: currentValue}
		}

		if !result.Success {
			return result
		}

		currentValue = result.Value
		if currentValue == "" {
			return extractionResult{Success: true, Value: ""}
		}
	}

	return extractionResult{Success: true, Value: currentValue}
}

// applyBase64Extraction decodes standard Base64 input.
func applyBase64Extraction(input string) extractionResult {
	decoded, err := base64.StdEncoding.DecodeString(input)
	if err != nil {
		return extractionResult{Success: false, Value: ""}
	}
	return extractionResult{Success: true, Value: string(decoded)}
}

// applyRegexpExtraction extracts the last capture group from a regexp match.
func applyRegexpExtraction(input, pattern string) extractionResult {
	if pattern == "" {
		return extractionResult{Success: false, Value: ""}
	}

	re, err := regexp.Compile(pattern)
	if err != nil {
		return extractionResult{Success: false, Value: ""}
	}

	match := re.FindStringSubmatch(input)
	if len(match) == 0 {
		return extractionResult{Success: false, Value: ""}
	}

	return extractionResult{Success: true, Value: match[len(match)-1]}
}

// applyURLDecodeExtraction decodes URL query escaping.
func applyURLDecodeExtraction(input string) extractionResult {
	decoded, err := url.QueryUnescape(input)
	if err != nil {
		return extractionResult{Success: false, Value: input}
	}
	return extractionResult{Success: true, Value: decoded}
}

// applyGJSONExtraction extracts a simple dotted JSON path.
// Expressions support nested fields and array indexes such as "items[0].name".
func applyGJSONExtraction(input string, jsonPath string) extractionResult {
	if input == "" || jsonPath == "" {
		return extractionResult{Success: false, Value: ""}
	}

	var jsonData interface{}
	if err := json.Unmarshal([]byte(input), &jsonData); err != nil {
		return extractionResult{Success: false, Value: ""}
	}

	pathParts := strings.Split(jsonPath, ".")
	currentData := jsonData

	for _, part := range pathParts {
		arrayIndexMatch := regexp.MustCompile(`^(.+)\[(\d+)\]$`).FindStringSubmatch(part)

		if len(arrayIndexMatch) == 3 {
			fieldName := arrayIndexMatch[1]
			arrayIndex := arrayIndexMatch[2]

			if mapData, ok := currentData.(map[string]interface{}); ok {
				if fieldValue, exists := mapData[fieldName]; exists {
					if arrayData, ok := fieldValue.([]interface{}); ok {
						index := 0
						fmt.Sscanf(arrayIndex, "%d", &index)

						if index >= 0 && index < len(arrayData) {
							currentData = arrayData[index]
						} else {
							return extractionResult{Success: false, Value: ""}
						}
					} else {
						return extractionResult{Success: false, Value: ""}
					}
				} else {
					return extractionResult{Success: false, Value: ""}
				}
			} else {
				return extractionResult{Success: false, Value: ""}
			}
		} else {
			if mapData, ok := currentData.(map[string]interface{}); ok {
				if fieldValue, exists := mapData[part]; exists {
					currentData = fieldValue
				} else {
					return extractionResult{Success: false, Value: ""}
				}
			} else {
				return extractionResult{Success: false, Value: ""}
			}
		}
	}

	var resultStr string
	switch v := currentData.(type) {
	case string:
		resultStr = v
	case float64:
		resultStr = fmt.Sprintf("%g", v)
	case bool:
		resultStr = fmt.Sprintf("%t", v)
	case nil:
		resultStr = "null"
	default:
		jsonBytes, err := json.Marshal(v)
		if err != nil {
			return extractionResult{Success: false, Value: ""}
		}
		resultStr = string(jsonBytes)
	}

	return extractionResult{Success: true, Value: resultStr}
}
