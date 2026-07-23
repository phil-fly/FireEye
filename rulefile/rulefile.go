// Package rulefile provides strict filesystem adapters for FireEye rules.
package rulefile

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	fireeye "github.com/phil-fly/FireEye"
	"gopkg.in/yaml.v3"
)

// Read decodes one rule or rule bundle from path.
func Read(path string) (fireeye.RuleBundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return fireeye.RuleBundle{}, fmt.Errorf("read rule file %q: %w", path, err)
	}
	bundle, err := fireeye.DecodeRuleBundle(data)
	if err != nil {
		return fireeye.RuleBundle{}, fmt.Errorf("decode rule file %q: %w", path, err)
	}
	return bundle, nil
}

// ReadRule decodes exactly one rule from path.
func ReadRule(path string) (fireeye.ThreatRule, error) {
	bundle, err := Read(path)
	if err != nil {
		return fireeye.ThreatRule{}, err
	}
	if len(bundle.Rules) != 1 {
		return fireeye.ThreatRule{}, fmt.Errorf("rule file %q contains %d rules; expected exactly one", path, len(bundle.Rules))
	}
	return bundle.Rules[0], nil
}

// WriteRule atomically writes one rule as YAML.
func WriteRule(path string, rule fireeye.ThreatRule) error {
	data, err := yaml.Marshal(&rule)
	if err != nil {
		return fmt.Errorf("encode rule %q: %w", rule.ID, err)
	}

	directory := filepath.Dir(path)
	temp, err := os.CreateTemp(directory, ".fireeye-rule-*")
	if err != nil {
		return fmt.Errorf("create temporary rule file for %q: %w", path, err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if err := temp.Chmod(0o644); err != nil {
		temp.Close()
		return fmt.Errorf("set temporary rule permissions: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return fmt.Errorf("write temporary rule file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("sync temporary rule file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary rule file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("replace rule file %q: %w", path, err)
	}
	return nil
}

// IsRuleFile reports whether name has a supported rule extension.
func IsRuleFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".yml", ".yaml", ".json":
		return true
	default:
		return false
	}
}
