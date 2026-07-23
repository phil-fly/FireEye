package fireeye

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	log "github.com/sirupsen/logrus"
)

// ExtractionResult is the result of one extraction flow.
type ExtractionResult struct {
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
func extractFromCompoundFields(data map[string]string, node ExtractionNode) ExtractionResult {
	fields := strings.Split(node.Field, "|")

	var triedFields []string

	for _, fieldName := range fields {
		fieldName = strings.TrimSpace(fieldName)
		if fieldName == "" {
			continue
		}

		value, ok := data[fieldName]
		if !ok || value == "" {
			continue
		}

		triedFields = append(triedFields, fieldName)

		result := applyExtractionRules(value, node.Rules)
		if result.Success && result.Value != "" {
			log.Debugf("compound extraction succeeded: field=%s value=%s", fieldName, truncateLogString(result.Value))
			return result
		}

		log.Debugf("compound extraction failed for field %s; trying next field", fieldName)
	}

	if len(triedFields) > 0 {
		log.Debugf("compound extraction failed after trying fields %v", triedFields)
	}

	return ExtractionResult{Success: false, Value: ""}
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
func applyExtractionRules(input string, rules []ExtractionRule) ExtractionResult {
	if input == "" || len(rules) == 0 {
		return ExtractionResult{Success: true, Value: input}
	}

	currentValue := input
	for i, rule := range rules {
		var result ExtractionResult

		switch rule.Type {
		case ExtractionBase64Decode:
			result = applyBase64Extraction(currentValue)
			log.Debugf("extraction[%d] base64: '%s' -> '%s', success=%v",
				i, truncateLogString(currentValue), truncateLogString(result.Value), result.Success)
		case ExtractionRegexp:
			result = applyRegexpExtraction(currentValue, rule.Expression)
			log.Debugf("extraction[%d] regexp: '%s' pattern '%s' -> '%s', success=%v",
				i, truncateLogString(currentValue), rule.Expression, truncateLogString(result.Value), result.Success)
		case ExtractionURLDecode:
			result = applyURLDecodeExtraction(currentValue)
			log.Debugf("extraction[%d] urldecode: '%s' -> '%s', success=%v",
				i, truncateLogString(currentValue), truncateLogString(result.Value), result.Success)
		case ExtractionGJSON:
			result = applyGJSONExtraction(currentValue, rule.Expression)
			log.Debugf("extraction[%d] gjson: '%s' path '%s' -> '%s', success=%v",
				i, truncateLogString(currentValue), rule.Expression, truncateLogString(result.Value), result.Success)
		default:
			log.Warnf("extraction[%d] unknown extraction type: %v", i, rule.Type)
			result = ExtractionResult{Success: false, Value: currentValue}
		}

		if !result.Success {
			return result
		}

		currentValue = result.Value
		if currentValue == "" {
			return ExtractionResult{Success: true, Value: ""}
		}
	}

	return ExtractionResult{Success: true, Value: currentValue}
}

// truncateLogString shortens long values for logging.
func truncateLogString(s string) string {
	const maxLength = 100
	if len(s) > maxLength {
		return s[:maxLength] + "..."
	}
	return s
}

// applyBase64Extraction decodes standard Base64 input.
func applyBase64Extraction(input string) ExtractionResult {
	decoded, err := base64.StdEncoding.DecodeString(input)
	if err != nil {
		log.Debugf("base64 decode failed: %v", err)
		return ExtractionResult{Success: false, Value: ""}
	}
	return ExtractionResult{Success: true, Value: string(decoded)}
}

// applyRegexpExtraction extracts the last capture group from a regexp match.
func applyRegexpExtraction(input, pattern string) ExtractionResult {
	if pattern == "" {
		return ExtractionResult{Success: false, Value: ""}
	}

	re, err := regexp.Compile(pattern)
	if err != nil {
		log.Warnf("compile regexp failed: %s: %v", pattern, err)
		return ExtractionResult{Success: false, Value: ""}
	}

	match := re.FindStringSubmatch(input)
	if len(match) == 0 {
		return ExtractionResult{Success: false, Value: ""}
	}

	return ExtractionResult{Success: true, Value: match[len(match)-1]}
}

// applyURLDecodeExtraction decodes URL query escaping.
func applyURLDecodeExtraction(input string) ExtractionResult {
	decoded, err := url.QueryUnescape(input)
	if err != nil {
		return ExtractionResult{Success: false, Value: input}
	}
	return ExtractionResult{Success: true, Value: decoded}
}

// applyGJSONExtraction extracts a simple dotted JSON path.
// Expressions support nested fields and array indexes such as "items[0].name".
func applyGJSONExtraction(input string, jsonPath string) ExtractionResult {
	if input == "" || jsonPath == "" {
		return ExtractionResult{Success: false, Value: ""}
	}

	var jsonData interface{}
	if err := json.Unmarshal([]byte(input), &jsonData); err != nil {
		log.Debugf("parse JSON failed: %v", err)
		return ExtractionResult{Success: false, Value: ""}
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
							log.Debugf("array index out of range: %s[%s]", fieldName, arrayIndex)
							return ExtractionResult{Success: false, Value: ""}
						}
					} else {
						log.Debugf("field is not an array: %s", fieldName)
						return ExtractionResult{Success: false, Value: ""}
					}
				} else {
					log.Debugf("field does not exist: %s", fieldName)
					return ExtractionResult{Success: false, Value: ""}
				}
			} else {
				log.Debugf("current JSON value is not an object")
				return ExtractionResult{Success: false, Value: ""}
			}
		} else {
			if mapData, ok := currentData.(map[string]interface{}); ok {
				if fieldValue, exists := mapData[part]; exists {
					currentData = fieldValue
				} else {
					log.Debugf("field does not exist: %s", part)
					return ExtractionResult{Success: false, Value: ""}
				}
			} else {
				log.Debugf("current JSON value is not an object")
				return ExtractionResult{Success: false, Value: ""}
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
			log.Debugf("serialize extraction result failed: %v", err)
			return ExtractionResult{Success: false, Value: ""}
		}
		resultStr = string(jsonBytes)
	}

	return ExtractionResult{Success: true, Value: resultStr}
}
