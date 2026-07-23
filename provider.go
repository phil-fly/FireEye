package fireeye

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// LoadOptions controls rule loading behavior.
type LoadOptions struct {
	// SkipSensitiveRules excludes rules marked sensitive from the new snapshot.
	SkipSensitiveRules bool
}

// RuleBundle contains a caller-provided rule snapshot.
type RuleBundle struct {
	GlobalConfig *GlobalConfig
	Rules        []ThreatRule
}

// RuleProvider lets callers supply rules from any backing store.
type RuleProvider interface {
	Load(ctx context.Context) (RuleBundle, error)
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

func prepareRuleDefinition(rule ThreatRule, globalConfig *GlobalConfig) (ThreatRule, error) {
	prepared := cloneThreatRule(rule)
	if prepared.Priority == 0 {
		if prepared.priorityExplicit {
			return prepared, fmt.Errorf("priority must be between %d and %d", PriorityLowest, PriorityHighest)
		}
		prepared.Priority = PriorityMedium
	} else if prepared.Priority < PriorityLowest || prepared.Priority > PriorityHighest {
		return prepared, fmt.Errorf("priority must be between %d and %d", PriorityLowest, PriorityHighest)
	}
	if globalConfig != nil {
		resolveRuleReferencesWithConfig(&prepared, globalConfig)
	}
	if err := validateResolvedVariables(&prepared); err != nil {
		return prepared, err
	}
	if err := prepared.Validate(); err != nil {
		return prepared, err
	}
	return prepared, nil
}

func buildRuleState(bundle RuleBundle, primaryFields []string, opts LoadOptions) (*engineState, []error) {
	working := newEngineState(primaryFields)
	working.globalConfig = cloneGlobalConfig(bundle.GlobalConfig)

	loadErrors := make([]error, 0)
	for _, rawRule := range bundle.Rules {
		preparedRule, err := prepareRuleDefinition(rawRule, working.globalConfig)
		if err != nil {
			source := rawRule.Source
			if source == "" {
				source = rawRule.ID
			}
			loadErrors = append(loadErrors, fmt.Errorf("prepare rule %s: %w", source, err))
			continue
		}
		if opts.SkipSensitiveRules && preparedRule.Sensitivity {
			continue
		}
		if err := working.addThreatRule(preparedRule); err != nil {
			loadErrors = append(loadErrors, err)
		}
	}

	working.rebuildRuleTree()
	return working, loadErrors
}

// LoadFromProvider loads rules from a caller-managed source.
func (t *Engine) LoadFromProvider(ctx context.Context, provider RuleProvider, opts LoadOptions) error {
	if ctx == nil {
		return fmt.Errorf("load rules: context is nil")
	}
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
func (t *Engine) ReplaceRules(bundle RuleBundle, opts LoadOptions) error {
	current := t.stateSnapshot()
	var primaryFields []string
	if current != nil {
		primaryFields = current.primaryFields
	}
	working, loadErrors := buildRuleState(bundle, primaryFields, opts)
	if len(loadErrors) > 0 {
		return fmt.Errorf("rule snapshot is invalid: %w", errors.Join(loadErrors...))
	}

	t.mu.Lock()
	var latestPrimaryFields []string
	if t.state != nil {
		latestPrimaryFields = t.state.primaryFields
	}
	if !slices.Equal(working.primaryFields, latestPrimaryFields) {
		working.primaryFields = append([]string(nil), latestPrimaryFields...)
		working.rebuildRuleTree()
	}
	t.state = working
	t.mu.Unlock()

	return nil
}

// UpsertRule prepares and stores one rule with the current global config.
func (t *Engine) UpsertRule(rule ThreatRule, opts LoadOptions) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	next := t.state.clone()

	preparedRule, err := prepareRuleDefinition(rule, next.globalConfig)
	if err != nil {
		return err
	}
	if opts.SkipSensitiveRules && preparedRule.Sensitivity {
		return nil
	}

	next.removeThreatRule(preparedRule.ID)
	if err := next.addThreatRule(preparedRule); err != nil {
		return err
	}
	next.rebuildRuleTree()
	t.state = next
	return nil
}

// RemoveRule deletes one rule and rebuilds the match index.
func (t *Engine) RemoveRule(ruleID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	next := t.state.clone()

	if !next.ruleIDExists(ruleID) {
		return false
	}
	next.removeThreatRule(ruleID)
	next.rebuildRuleTree()
	t.state = next
	return true
}
