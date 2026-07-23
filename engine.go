package fireeye

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
)

// Engine owns rule loading, indexing, and detection state.
type Engine struct {
	ruleDirectory        string
	ruleCachesByPriority map[Priority]*ThreatRuleCache
	priorityRuleCaches   []*PriorityRuleCache
	ruleTree             *RuleTree
	primaryFields        []string
	globalConfig         *GlobalConfig
	mu                   sync.RWMutex

	watcher       WatcherInterface
	watchEnabled  bool
	skipSensitive bool
	stopChan      chan struct{}
	watcherMu     sync.Mutex
}

// PriorityRuleCache groups rules that share the same priority.
type PriorityRuleCache struct {
	priority  Priority
	ruleCache *ThreatRuleCache
}

var defaultPrimaryFields = []string{"Method", "Path", "URI", "RawQuery", "RequestBody"}

// NewEngine creates an empty rule engine.
func NewEngine() *Engine {
	return &Engine{
		ruleCachesByPriority: make(map[Priority]*ThreatRuleCache),
		priorityRuleCaches:   make([]*PriorityRuleCache, 0),
		ruleTree:             NewRuleTree(),
		primaryFields:        append([]string(nil), defaultPrimaryFields...),
		watchEnabled:         false,
		stopChan:             make(chan struct{}),
	}
}

// SetRuleDirectory sets the directory used by LoadRules.
func (t *Engine) SetRuleDirectory(path string) error {
	_, err := os.Stat(path)
	if err == nil {
		t.ruleDirectory = path
		return nil
	}

	if os.IsNotExist(err) {
		return errors.New("rule directory does not exist")
	}

	return fmt.Errorf("check rule directory: %w", err)
}

// RuleDirectory returns the configured rule directory.
func (t *Engine) RuleDirectory() string {
	return t.ruleDirectory
}

func isGlobalConfigFile(filePath string) bool {
	return strings.HasPrefix(filepath.Base(filePath), "_global_")
}

func listRuleFiles(ruleDirectory string) ([]string, error) {
	ymlFiles, err := filepath.Glob(filepath.Join(ruleDirectory, "*.yml"))
	if err != nil {
		return nil, err
	}

	yamlFiles, err := filepath.Glob(filepath.Join(ruleDirectory, "*.yaml"))
	if err != nil {
		return nil, err
	}

	ruleFiles := append(ymlFiles, yamlFiles...)
	sort.Strings(ruleFiles)
	return ruleFiles, nil
}

func (t *Engine) refreshGlobalConfig() {
	globalConfig, err := LoadGlobalConfig(t.ruleDirectory)
	if err != nil {
		log.Warnf("load global config failed: %v", err)
	}
	t.globalConfig = globalConfig
}

func (t *Engine) currentRuleTree() *RuleTree {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.ruleTree
}

func (t *Engine) rebuildRuleTreeLocked() {
	if t.ruleTree != nil {
		t.ruleTree = t.BuildRuleTree()
	}
}

func (t *Engine) ruleIDExistsLocked(ruleID string) bool {
	for _, db := range t.ruleCachesByPriority {
		if _, ok := db.Get(ruleID); ok {
			return true
		}
	}
	return false
}

func (t *Engine) ensureRuleCacheLocked(priority Priority) *ThreatRuleCache {
	if cache, ok := t.ruleCachesByPriority[priority]; ok {
		return cache
	}

	cache := NewThreatRuleCache()
	t.ruleCachesByPriority[priority] = cache
	t.priorityRuleCaches = append(t.priorityRuleCaches, &PriorityRuleCache{
		priority:  priority,
		ruleCache: cache,
	})
	sort.Slice(t.priorityRuleCaches, func(i, j int) bool {
		return t.priorityRuleCaches[i].priority > t.priorityRuleCaches[j].priority
	})
	return cache
}

func (t *Engine) LoadRules(skipSensitiveRules bool) error {
	if t.ruleDirectory == "" {
		return errors.New("rule directory is not set; call SetRuleDirectory first")
	}
	return t.LoadFromProvider(context.Background(), NewDirectoryRuleProvider(t.ruleDirectory), LoadOptions{SkipSensitive: skipSensitiveRules})
}

// loadRulesWithGlobal loads a rule file and applies global templates and variables.
func (t *Engine) loadRulesWithGlobal(rulefile string) ([]ThreatRule, error) {
	ruleFile, err := LoadRawRuleFileBundle(rulefile)
	if err != nil {
		return nil, err
	}

	t.mu.RLock()
	globalConfig := t.globalConfig
	t.mu.RUnlock()

	rules := make([]ThreatRule, 0, len(ruleFile.Rules))
	for _, rule := range ruleFile.Rules {
		rule.Source = rulefile
		prepared, err := t.prepareRuleDefinition(rule, globalConfig)
		if err != nil {
			return nil, err
		}
		rules = append(rules, prepared)
	}
	return rules, nil
}

// resolveRuleReferences resolves global references inside a rule.
func (t *Engine) resolveRuleReferences(rule *ThreatRule) {
	resolveRuleReferencesWithConfig(rule, t.globalConfig)
}

// GetGlobalConfig returns a snapshot of the active global config.
func (t *Engine) GetGlobalConfig() *GlobalConfig {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return cloneGlobalConfig(t.globalConfig)
}

// SetGlobalConfig snapshots and installs a global config.
func (t *Engine) SetGlobalConfig(config *GlobalConfig) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.globalConfig = cloneGlobalConfig(config)
}

// AddThreatRule prepares and adds one rule. Duplicate IDs are rejected.
func (t *Engine) AddThreatRule(rule ThreatRule) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	preparedRule, err := t.prepareRuleDefinition(rule, t.globalConfig)
	if err != nil {
		return err
	}
	if err := t.addThreatRuleInternal(preparedRule); err != nil {
		return err
	}
	t.rebuildRuleTreeLocked()
	return nil
}

func (t *Engine) Detect(eventData map[string]string, sensitivityMode bool) DetectionResult {
	detection, _ := t.detect(eventData, sensitivityMode)
	return detection
}

// DetectDetailed returns the detection result and the matched rule.
func (t *Engine) DetectDetailed(eventData map[string]string, sensitivityMode bool) (DetectionResult, ThreatRule) {
	result, matchedRule := t.detect(eventData, sensitivityMode)
	return result, cloneThreatRule(matchedRule)
}

func (t *Engine) detect(eventData map[string]string, sensitivityMode bool) (DetectionResult, ThreatRule) {
	var matchedRule ThreatRule
	log.Debugf("detecting event: fields=%d", len(eventData))

	checkStartTime := time.Now()
	matchedRule, _, matchedRulesCount := t.TreeMatch(eventData, sensitivityMode)
	processingTimeUs := time.Since(checkStartTime).Microseconds()

	log.Infof("rule match attempts: %d", matchedRulesCount)
	result := matchedRule.buildDetectionResult(eventData, processingTimeUs, matchedRulesCount)
	return result, matchedRule
}

func (t *Engine) DetectJSON(eventData map[string]string, sensitivityMode bool) string {
	return t.Detect(eventData, sensitivityMode).JSON()
}

func (t *Engine) FieldStatsJSON() string {
	allRules := make(map[string]ThreatRule)
	ruleScan := func(k string, v ThreatRule) bool {
		allRules[k] = v
		return true
	}
	for _, priorityCache := range t.priorityRuleCaches {
		if priorityCache.ruleCache.Length() > 0 {
			priorityCache.ruleCache.Scan(ruleScan)
		}
	}
	stats := NewFieldStats()
	stats.Analyze(allRules)
	topFields := stats.TopN(10)
	data, err := json.MarshalIndent(map[string]interface{}{"top_fields": topFields}, "", "    ")
	if err != nil {
		return ""
	}
	return string(data)
}

func (t *Engine) RulesJSON() string {
	ruleInfoMap := make(map[string]interface{})

	ruleProcessor := func(ruleID string, ruleDefinition ThreatRule) bool {
		ruleInfo := make(map[string]interface{})
		ruleInfo["title"] = ruleDefinition.Title
		ruleInfo["priority"] = ruleDefinition.Priority
		ruleInfo["level"] = ruleDefinition.Level
		ruleInfo["tags"] = ruleDefinition.Tags
		ruleInfoMap[ruleID] = ruleInfo
		return true
	}

	for _, priorityCache := range t.priorityRuleCaches {
		if priorityCache.ruleCache.Length() > 0 {
			priorityCache.ruleCache.Scan(ruleProcessor)
		}
	}

	highCount := int64(0)
	midCount := int64(0)
	lowCount := int64(0)
	totalCount := int64(0)

	listNode := make(map[string]interface{})

	ruleScan := func(k string, v ThreatRule) bool {
		node := make(map[string]interface{})
		node["title"] = v.Title
		node["priority"] = v.Priority
		node["level"] = v.Level
		node["tags"] = v.Tags
		listNode[k] = node
		return true
	}

	for _, priorityCache := range t.priorityRuleCaches {
		if priorityCache.ruleCache.Length() > 0 {
			priorityCache.ruleCache.Scan(ruleScan)
		}
	}

	for p, cache := range t.ruleCachesByPriority {
		length := cache.Length()
		if p > PriorityLowMax && p <= PriorityMediumMax {
			midCount += length
		} else if p > PriorityMediumMax && p <= PriorityHighMax {
			highCount += length
		} else if p >= PriorityLowest && p <= PriorityLowMax {
			lowCount += length
		}
		totalCount += length
	}

	list := RuleListSummary{
		Total: totalCount,
		Priority: struct {
			Middle int64 `json:"middle"`
			High   int64 `json:"high"`
			Low    int64 `json:"low"`
		}{
			Middle: midCount,
			High:   highCount,
			Low:    lowCount,
		},
		ListNode: listNode,
	}

	resultsInfo, _ := json.Marshal(list)

	var str bytes.Buffer
	_ = json.Indent(&str, []byte(resultsInfo), "", "    ")

	return str.String()
}

// RuleListSummary is the JSON shape returned by RulesJSON.
type RuleListSummary struct {
	Total    int64 `json:"total"`
	Priority struct {
		Middle int64 `json:"middle"`
		High   int64 `json:"high"`
		Low    int64 `json:"low"`
	} `json:"priority"`

	ListNode map[string]interface{} `json:"list"`
}

// LogRuleStats writes a compact rule distribution summary to the logger.
func (t *Engine) LogRuleStats() {
	priorityStats := make(map[Priority]int)

	for p, cache := range t.ruleCachesByPriority {
		priorityStats[p] = int(cache.Length())
	}

	totalRules := 0
	for _, count := range priorityStats {
		totalRules += count
	}

	highCount := 0
	midCount := 0
	lowCount := 0

	priorityRanges := map[string]int{
		"lowest (1-10)":       0,
		"low (11-24)":         0,
		"medium-low (25-40)":  0,
		"medium (41-60)":      0,
		"medium-high (61-74)": 0,
		"high (75-90)":        0,
		"highest (91-100)":    0,
	}

	for p, count := range priorityStats {
		if p > PriorityLowMax && p <= PriorityMediumMax {
			midCount += count
		} else if p > PriorityMediumMax && p <= PriorityHighMax {
			highCount += count
		} else if p >= PriorityLowest && p <= PriorityLowMax {
			lowCount += count
		}

		switch {
		case p >= 1 && p <= 10:
			priorityRanges["lowest (1-10)"] += count
		case p >= 11 && p <= 24:
			priorityRanges["low (11-24)"] += count
		case p >= 25 && p <= 40:
			priorityRanges["medium-low (25-40)"] += count
		case p >= 41 && p <= 60:
			priorityRanges["medium (41-60)"] += count
		case p >= 61 && p <= 74:
			priorityRanges["medium-high (61-74)"] += count
		case p >= 75 && p <= 90:
			priorityRanges["high (75-90)"] += count
		case p >= 91 && p <= 100:
			priorityRanges["highest (91-100)"] += count
		}
	}

	log.Infof("rules loaded: total=%d high=%d middle=%d low=%d", totalRules, highCount, midCount, lowCount)

	log.Infof("priority range stats")
	for rangeName, count := range priorityRanges {
		if count > 0 {
			log.Infof("  %s: %d rules", rangeName, count)
		}
	}
}

// GetPriorityRuleCaches returns cloned rule caches sorted by priority.
func (t *Engine) GetPriorityRuleCaches() []*PriorityRuleCache {
	t.mu.RLock()
	defer t.mu.RUnlock()

	result := make([]*PriorityRuleCache, 0, len(t.priorityRuleCaches))
	for _, priorityCache := range t.priorityRuleCaches {
		result = append(result, &PriorityRuleCache{
			priority:  priorityCache.priority,
			ruleCache: priorityCache.ruleCache.Clone(),
		})
	}
	return result
}

// GetPriority returns the cache priority.
func (p *PriorityRuleCache) GetPriority() Priority {
	return p.priority
}

// GetRuleCache returns the cloned rule cache for this priority.
func (p *PriorityRuleCache) GetRuleCache() *ThreatRuleCache {
	return p.ruleCache
}

// GetFieldList returns fields used by rules, sorted by usage count.
func (t *Engine) GetFieldList() []FieldInfo {
	fieldMap := make(map[string]*FieldInfo)

	for _, priorityCache := range t.priorityRuleCaches {
		if priorityCache.ruleCache.Length() == 0 {
			continue
		}

		priorityCache.ruleCache.Scan(func(ruleID string, rule ThreatRule) bool {
			for _, ruleSet := range rule.matchRuleSets() {
				for fieldName, ruleData := range ruleSet.rules {
					if strings.Contains(fieldName, "|") {
						subFields := strings.Split(fieldName, "|")
						for _, subField := range subFields {
							subField = strings.TrimSpace(subField)
							if subField == "" {
								continue
							}
							t.updateFieldInfo(fieldMap, subField, string(ruleData.Type), ruleID)
						}
					} else {
						t.updateFieldInfo(fieldMap, fieldName, string(ruleData.Type), ruleID)
					}
				}
			}
			return true
		})
	}

	var fieldList []FieldInfo
	for _, info := range fieldMap {
		fieldList = append(fieldList, *info)
	}

	sort.Slice(fieldList, func(i, j int) bool {
		if fieldList[i].Count != fieldList[j].Count {
			return fieldList[i].Count > fieldList[j].Count
		}
		return fieldList[i].Field < fieldList[j].Field
	})

	return fieldList
}

// updateFieldInfo records one field usage.
func (t *Engine) updateFieldInfo(fieldMap map[string]*FieldInfo, fieldName, matchType, ruleID string) {
	if info, exists := fieldMap[fieldName]; exists {
		info.Count++

		found := false
		for _, mt := range info.MatchTypes {
			if mt == matchType {
				found = true
				break
			}
		}
		if !found {
			info.MatchTypes = append(info.MatchTypes, matchType)
		}

		found = false
		for _, id := range info.RuleIDs {
			if id == ruleID {
				found = true
				break
			}
		}
		if !found {
			info.RuleIDs = append(info.RuleIDs, ruleID)
		}
	} else {
		fieldMap[fieldName] = &FieldInfo{
			Field:      fieldName,
			Count:      1,
			MatchTypes: []string{matchType},
			RuleIDs:    []string{ruleID},
		}
	}
}

// InitRuleTree initializes the rule tree.
//
// Deprecated: indexes are maintained automatically. Use RebuildRuleIndex when
// an explicit rebuild is required.
func (tm *Engine) InitRuleTree() {
	tm.RebuildRuleIndex()
}

// GetRuleTree returns a cloned rule-tree snapshot.
//
// Deprecated: use RuleTreeStats. RuleTree is an implementation detail and is
// retained here only for v0.1 source compatibility.
func (tm *Engine) GetRuleTree() *RuleTree {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	if tm.ruleTree == nil {
		return nil
	}
	return tm.ruleTree.Clone()
}

// RuleTreeStats returns an inspection snapshot without exposing the rule tree.
func (tm *Engine) RuleTreeStats() map[string]interface{} {
	if tm == nil {
		return nil
	}
	tm.mu.RLock()
	tree := tm.ruleTree
	tm.mu.RUnlock()
	if tree == nil {
		return nil
	}
	return tree.TreeStats()
}

// RebuildRuleIndex rebuilds the current rule index from the managed rule set.
func (tm *Engine) RebuildRuleIndex() {
	if tm == nil {
		return
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if len(tm.primaryFields) == 0 {
		tm.primaryFields = append([]string(nil), defaultPrimaryFields...)
	}
	tm.rebuildRuleTreeLocked()
}

func (tm *Engine) SetPrimaryFields(fields []string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.primaryFields = append([]string(nil), fields...)
	if tm.ruleTree != nil {
		tm.rebuildRuleTreeLocked()
	}
}

func (tm *Engine) GetPrimaryFields() []string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	result := make([]string, len(tm.primaryFields))
	copy(result, tm.primaryFields)
	return result
}

// AddPrimaryField appends a primary field if it is not already present.
func (tm *Engine) AddPrimaryField(field string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	for _, f := range tm.primaryFields {
		if f == field {
			return
		}
	}

	tm.primaryFields = append(tm.primaryFields, field)

	if tm.ruleTree != nil {
		tm.rebuildRuleTreeLocked()
	}
}

// RemovePrimaryField removes a primary field.
func (tm *Engine) RemovePrimaryField(field string) bool {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	index := -1
	for i, f := range tm.primaryFields {
		if f == field {
			index = i
			break
		}
	}

	if index == -1 {
		return false
	}

	tm.primaryFields = append(tm.primaryFields[:index], tm.primaryFields[index+1:]...)

	if tm.ruleTree != nil {
		tm.rebuildRuleTreeLocked()
	}

	return true
}

// MovePrimaryField changes the matching order of a primary field.
func (tm *Engine) MovePrimaryField(field string, newIndex int) bool {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	oldIndex := -1
	for i, f := range tm.primaryFields {
		if f == field {
			oldIndex = i
			break
		}
	}

	if oldIndex == -1 || newIndex < 0 || newIndex >= len(tm.primaryFields) {
		return false
	}

	fieldValue := tm.primaryFields[oldIndex]
	tm.primaryFields = append(tm.primaryFields[:oldIndex], tm.primaryFields[oldIndex+1:]...)
	if newIndex > oldIndex {
		newIndex--
	}
	tm.primaryFields = append(tm.primaryFields[:newIndex], append([]string{fieldValue}, tm.primaryFields[newIndex:]...)...)

	if tm.ruleTree != nil {
		tm.rebuildRuleTreeLocked()
	}

	return true
}

// MatchPool scans priority caches without using the rule tree.
func (tm *Engine) MatchPool(event map[string]string, sensitivity bool) (t ThreatRule, hit bool) {
	for _, priorityCache := range tm.priorityRuleCaches {
		if priorityCache.ruleCache.Length() == 0 {
			continue
		}

		if t, hit = priorityCache.ruleCache.Hit(event, sensitivity); hit {
			return t, true
		}
	}
	return ThreatRule{}, false
}
