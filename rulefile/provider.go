package rulefile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	fireeye "github.com/phil-fly/FireEye"
)

// ErrDirectoryNotSet reports a missing rule directory.
var ErrDirectoryNotSet = errors.New("rule directory is not set")

// DirectoryProvider loads complete rule snapshots from one directory.
type DirectoryProvider struct {
	directory string
}

// NewDirectoryProvider creates a directory-backed rule provider.
func NewDirectoryProvider(directory string) *DirectoryProvider {
	return &DirectoryProvider{directory: directory}
}

// Directory returns the provider directory.
func (p *DirectoryProvider) Directory() string {
	if p == nil {
		return ""
	}
	return p.directory
}

// Load returns a complete snapshot or an aggregated error. Partial snapshots
// are never returned.
func (p *DirectoryProvider) Load(ctx context.Context) (fireeye.RuleBundle, error) {
	if ctx == nil {
		return fireeye.RuleBundle{}, fmt.Errorf("load rule directory: context is nil")
	}
	if p == nil || strings.TrimSpace(p.directory) == "" {
		return fireeye.RuleBundle{}, ErrDirectoryNotSet
	}

	config, err := LoadGlobalConfig(p.directory)
	if err != nil {
		return fireeye.RuleBundle{}, err
	}
	paths, err := listRuleFiles(p.directory)
	if err != nil {
		return fireeye.RuleBundle{}, err
	}

	rules := make([]fireeye.ThreatRule, 0, len(paths))
	loadErrors := make([]error, 0)
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return fireeye.RuleBundle{}, err
		}
		bundle, err := Read(path)
		if err != nil {
			loadErrors = append(loadErrors, err)
			continue
		}
		for _, rule := range bundle.Rules {
			rule.Source = path
			rules = append(rules, rule)
		}
	}
	if len(loadErrors) > 0 {
		return fireeye.RuleBundle{}, errors.Join(loadErrors...)
	}
	return fireeye.RuleBundle{GlobalConfig: config, Rules: rules}, nil
}

func listRuleFiles(directory string) ([]string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("read rule directory %q: %w", directory, err)
	}
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || isGlobalConfigFile(entry.Name()) || !IsRuleFile(entry.Name()) {
			continue
		}
		paths = append(paths, filepath.Join(directory, entry.Name()))
	}
	sort.Strings(paths)
	return paths, nil
}
