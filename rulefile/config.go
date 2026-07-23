package rulefile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	fireeye "github.com/phil-fly/FireEye"
	"gopkg.in/yaml.v3"
)

// LoadGlobalConfig loads and merges top-level _global_*.yml and
// _global_*.yaml files in deterministic filename order.
func LoadGlobalConfig(directory string) (*fireeye.GlobalConfig, error) {
	if strings.TrimSpace(directory) == "" {
		return nil, ErrDirectoryNotSet
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("read rule directory %q: %w", directory, err)
	}

	paths := make([]string, 0)
	for _, entry := range entries {
		if entry.IsDir() || !isGlobalConfigFile(entry.Name()) {
			continue
		}
		paths = append(paths, filepath.Join(directory, entry.Name()))
	}
	sort.Strings(paths)

	config := fireeye.NewGlobalConfig()
	loadErrors := make([]error, 0)
	for _, path := range paths {
		fileConfig, err := readGlobalConfig(path)
		if err != nil {
			loadErrors = append(loadErrors, err)
			continue
		}
		mergeGlobalConfig(config, fileConfig)
	}
	if len(loadErrors) > 0 {
		return config, errors.Join(loadErrors...)
	}
	return config, nil
}

func readGlobalConfig(path string) (*fireeye.GlobalConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read global config %q: %w", path, err)
	}

	var config fireeye.GlobalConfig
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("decode global config %q: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("multiple YAML documents are not supported")
		}
		return nil, fmt.Errorf("decode global config %q: %w", path, err)
	}
	return &config, nil
}

func mergeGlobalConfig(dst, src *fireeye.GlobalConfig) {
	if src.Version != "" {
		dst.Version = src.Version
	}
	for key, value := range src.Patterns {
		dst.Patterns[key] = value
	}
	for key, value := range src.RuleTemplates {
		dst.RuleTemplates[key] = value
	}
	for key, value := range src.ExtractionTemplates {
		dst.ExtractionTemplates[key] = value
	}
}

func isGlobalConfigFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "_global_") &&
		(strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml"))
}
