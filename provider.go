package fireeye

import (
	"context"
	"fmt"
)

// LoadOptions controls rule loading behavior.
type LoadOptions struct {
	SkipSensitive bool
}

// RuleBundle contains a caller-provided rule snapshot.
type RuleBundle struct {
	GlobalConfig *GlobalConfig
	Rules        []ThreatRule
	LoadErrors   []error
}

// RuleProvider lets callers supply rules from any backing store.
type RuleProvider interface {
	Load(ctx context.Context) (*RuleBundle, error)
}

// DirectoryRuleProvider reads global config and rule files from a local directory.
type DirectoryRuleProvider struct {
	RuleDirectory string
}

// NewDirectoryRuleProvider creates a provider backed by a local rule directory.
func NewDirectoryRuleProvider(ruleDirectory string) *DirectoryRuleProvider {
	return &DirectoryRuleProvider{RuleDirectory: ruleDirectory}
}

// Load reads a rule snapshot from the configured directory.
func (p *DirectoryRuleProvider) Load(ctx context.Context) (*RuleBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil {
		return nil, fmt.Errorf("rule provider is nil")
	}
	if p.RuleDirectory == "" {
		return nil, fmt.Errorf("rule directory is not set")
	}

	globalConfig, err := LoadGlobalConfig(p.RuleDirectory)
	if err != nil {
		return nil, err
	}

	ruleFiles, err := listRuleFiles(p.RuleDirectory)
	if err != nil {
		return nil, err
	}

	rules := make([]ThreatRule, 0, len(ruleFiles))
	loadErrors := make([]error, 0)
	for _, ruleFilePath := range ruleFiles {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if isGlobalConfigFile(ruleFilePath) {
			continue
		}

		ruleFile, err := LoadRawRuleFileBundle(ruleFilePath)
		if err != nil {
			loadErrors = append(loadErrors, fmt.Errorf("load rule file %s: %w", ruleFilePath, err))
			continue
		}
		for _, rule := range ruleFile.Rules {
			rule.Source = ruleFilePath
			rules = append(rules, rule)
		}
	}

	return &RuleBundle{
		GlobalConfig: globalConfig,
		Rules:        rules,
		LoadErrors:   loadErrors,
	}, nil
}

func cloneGlobalConfig(config *GlobalConfig) *GlobalConfig {
	if config == nil {
		return nil
	}

	clone := NewGlobalConfig()
	clone.Version = config.Version
	for key, value := range config.Patterns {
		clone.Patterns[key] = value
	}
	for key, value := range config.RuleTemplates {
		clone.RuleTemplates[key] = deepCopyRule(value)
	}
	for key, value := range config.ExtractionTemplates {
		clone.ExtractionTemplates[key] = deepCopyExtractionNode(value)
	}
	return clone
}

func cloneThreatRule(rule ThreatRule) ThreatRule {
	clone := ThreatRule{
		ID:               rule.ID,
		Meta:             rule.Meta,
		Enabled:          rule.Enabled,
		RequireAll:       rule.RequireAll,
		Priority:         rule.Priority,
		priorityExplicit: rule.priorityExplicit,
		Sensitivity:      rule.Sensitivity,
		Source:           rule.Source,
		System:           rule.System,
		Level:            rule.Level,
		EventType:        rule.EventType,
	}

	if len(rule.Meta.References) > 0 {
		clone.Meta.References = append([]string(nil), rule.Meta.References...)
	}
	if len(rule.Tags) > 0 {
		clone.Tags = append([]string(nil), rule.Tags...)
	}
	if len(rule.Expressions) > 0 {
		clone.Expressions = append([]string(nil), rule.Expressions...)
	}
	if len(rule.Rules) > 0 {
		clone.Rules = make(map[string]Rule, len(rule.Rules))
		for fieldName, fieldRule := range rule.Rules {
			clone.Rules[fieldName] = deepCopyRule(fieldRule)
		}
	}
	if len(rule.Groups) > 0 {
		clone.Groups = make([]RuleGroup, len(rule.Groups))
		for groupIndex, group := range rule.Groups {
			clone.Groups[groupIndex].Logic = group.Logic
			clone.Groups[groupIndex].Rules = make(map[string]Rule, len(group.Rules))
			for fieldName, fieldRule := range group.Rules {
				clone.Groups[groupIndex].Rules[fieldName] = deepCopyRule(fieldRule)
			}
		}
	}
	if len(rule.Extraction) > 0 {
		clone.Extraction = make(map[string]ExtractionNode, len(rule.Extraction))
		for name, node := range rule.Extraction {
			clone.Extraction[name] = deepCopyExtractionNode(node)
		}
	}
	return clone
}

func (t *Engine) prepareRuleDefinition(rule ThreatRule, globalConfig *GlobalConfig) (ThreatRule, error) {
	prepared := cloneThreatRule(rule)
	initializeRulePriorityAndEventType(&prepared)
	if globalConfig != nil {
		resolveRuleReferencesWithConfig(&prepared, globalConfig)
	}
	if err := prepared.Validate(); err != nil {
		return prepared, err
	}
	return prepared, nil
}

func (t *Engine) buildRuleState(bundle *RuleBundle, opts LoadOptions) (*Engine, []error) {
	working := NewEngine()
	working.primaryFields = append([]string(nil), t.GetPrimaryFields()...)
	working.globalConfig = cloneGlobalConfig(bundle.GlobalConfig)

	loadErrors := append([]error(nil), bundle.LoadErrors...)
	for _, rawRule := range bundle.Rules {
		preparedRule, err := t.prepareRuleDefinition(rawRule, working.globalConfig)
		if err != nil {
			source := rawRule.Source
			if source == "" {
				source = rawRule.ID
			}
			loadErrors = append(loadErrors, fmt.Errorf("prepare rule %s: %w", source, err))
			continue
		}
		if opts.SkipSensitive && preparedRule.Sensitivity {
			continue
		}
		if err := working.addThreatRuleInternal(preparedRule); err != nil {
			loadErrors = append(loadErrors, err)
		}
	}

	working.rebuildRuleTreeLocked()
	return working, loadErrors
}

// LoadFromProvider loads rules from a caller-managed source.
func (t *Engine) LoadFromProvider(ctx context.Context, provider RuleProvider, opts LoadOptions) error {
	if provider == nil {
		return fmt.Errorf("rule provider is nil")
	}

	bundle, err := provider.Load(ctx)
	if err != nil {
		return err
	}
	return t.ReplaceRules(bundle, opts)
}

// ReplaceRules atomically replaces the in-memory rule snapshot.
func (t *Engine) ReplaceRules(bundle *RuleBundle, opts LoadOptions) error {
	if bundle == nil {
		return fmt.Errorf("rule bundle is nil")
	}

	working, loadErrors := t.buildRuleState(bundle, opts)
	if len(loadErrors) > 0 {
		return fmt.Errorf("some rules failed to load: %v", loadErrors)
	}

	t.mu.Lock()
	t.ruleCachesByPriority = working.ruleCachesByPriority
	t.priorityRuleCaches = working.priorityRuleCaches
	t.globalConfig = working.globalConfig
	t.ruleTree = working.ruleTree
	t.mu.Unlock()

	t.LogRuleStats()

	return nil
}

// UpsertRule prepares and stores one rule with the current global config.
func (t *Engine) UpsertRule(rule ThreatRule, opts LoadOptions) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	preparedRule, err := t.prepareRuleDefinition(rule, t.globalConfig)
	if err != nil {
		return err
	}
	if opts.SkipSensitive && preparedRule.Sensitivity {
		return nil
	}

	t.removeThreatRuleInternal(preparedRule.ID)
	if err := t.addThreatRuleInternal(preparedRule); err != nil {
		return err
	}
	t.rebuildRuleTreeLocked()
	return nil
}

// RemoveRule deletes one rule and rebuilds the rule tree.
func (t *Engine) RemoveRule(ruleID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.ruleIDExistsLocked(ruleID) {
		return false
	}
	t.removeThreatRuleInternal(ruleID)
	t.rebuildRuleTreeLocked()
	return true
}
