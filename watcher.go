package fireeye

import (
	"fmt"

	"github.com/fsnotify/fsnotify"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
)

// WatcherInterface abstracts filesystem watchers for tests.
type WatcherInterface interface {
	Add(name string) error
	Close() error
	Events() <-chan fsnotify.Event
	Errors() <-chan error
}

type fsnotifyWatcher struct {
	*fsnotify.Watcher
}

func (w *fsnotifyWatcher) Events() <-chan fsnotify.Event {
	return w.Watcher.Events
}

func (w *fsnotifyWatcher) Errors() <-chan error {
	return w.Watcher.Errors
}

// StartRuleWatcher starts watching the configured rule directory.
func (t *Engine) StartRuleWatcher() error {
	t.watcherMu.Lock()
	defer t.watcherMu.Unlock()

	if t.watchEnabled {
		return errors.New("rule watcher is already started")
	}
	if t.ruleDirectory == "" {
		return errors.New("rule directory is not set")
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("create file watcher: %v", err)
	}

	t.watcher = &fsnotifyWatcher{watcher}
	t.watchEnabled = true

	if err := t.watcher.Add(t.ruleDirectory); err != nil {
		_ = t.watcher.Close()
		t.watcher = nil
		t.watchEnabled = false
		return fmt.Errorf("add watch directory: %v", err)
	}

	log.Infof("started watching rule directory: %s", t.ruleDirectory)
	go t.watchRuleFiles()
	return nil
}

// StopRuleWatcher stops the rule directory watcher.
func (t *Engine) StopRuleWatcher() {
	t.watcherMu.Lock()
	defer t.watcherMu.Unlock()

	if !t.watchEnabled {
		return
	}

	close(t.stopChan)
	if t.watcher != nil {
		_ = t.watcher.Close()
		t.watcher = nil
	}
	t.watchEnabled = false
	t.stopChan = make(chan struct{})

	log.Info("rule file watcher stopped")
}

func (t *Engine) watchRuleFiles() {
	defer func() {
		if r := recover(); r != nil {
			log.Errorf("rule file watcher exited unexpectedly: %v", r)
		}
	}()

	for {
		select {
		case event, ok := <-t.watcher.Events():
			if !ok {
				log.Warn("file watcher event channel closed")
				return
			}
			t.handleFileEvent(event)
		case err, ok := <-t.watcher.Errors():
			if !ok {
				log.Warn("file watcher error channel closed")
				return
			}
			log.Errorf("file watcher error: %v", err)
		case <-t.stopChan:
			log.Info("received stop signal; exiting rule file watcher")
			return
		}
	}
}

func (t *Engine) handleFileEvent(event fsnotify.Event) {
	if !IsRuleFile(event.Name) {
		return
	}

	log.Debugf("file event detected: %s %s", event.Op.String(), event.Name)

	if isGlobalConfigFile(event.Name) {
		log.Infof("global config file changed; reloading all rules: %s", event.Name)
		if err := t.reloadAllRules(); err != nil {
			log.Errorf("reload all rules failed: %v", err)
		}
		return
	}

	switch {
	case event.Op&fsnotify.Create == fsnotify.Create:
		t.handleRuleFileCreate(event.Name)
	case event.Op&fsnotify.Write == fsnotify.Write:
		t.handleRuleFileUpdate(event.Name)
	case event.Op&fsnotify.Remove == fsnotify.Remove:
		t.handleRuleFileDelete(event.Name)
	case event.Op&fsnotify.Rename == fsnotify.Rename:
		t.handleRuleFileDelete(event.Name)
	}
}

func (t *Engine) handleRuleFileCreate(filePath string) {
	log.Infof("new rule file detected: %s", filePath)

	rules, err := t.loadRulesWithGlobal(filePath)
	if err != nil {
		log.Errorf("load new rule file failed %s: %v", filePath, err)
		return
	}

	t.mu.Lock()
	loaded, err := t.addRulesFromSourceLocked(filePath, rules, false)
	t.rebuildRuleTreeLocked()
	t.mu.Unlock()
	if err != nil {
		log.Errorf("add new rule file failed %s: %v", filePath, err)
		return
	}

	log.Infof("loaded new rule file: %s rules=%d", filePath, loaded)
}

func (t *Engine) handleRuleFileUpdate(filePath string) {
	log.Infof("rule file update detected: %s", filePath)

	rules, err := t.loadRulesWithGlobal(filePath)
	if err != nil {
		log.Errorf("load updated rule file failed %s: %v", filePath, err)
		return
	}

	t.mu.Lock()
	loaded, err := t.addRulesFromSourceLocked(filePath, rules, true)
	t.rebuildRuleTreeLocked()
	t.mu.Unlock()
	if err != nil {
		log.Errorf("update rule file failed %s: %v", filePath, err)
		return
	}

	log.Infof("updated rule file: %s rules=%d", filePath, loaded)
}

func (t *Engine) handleRuleFileDelete(filePath string) {
	log.Infof("rule file delete detected: %s", filePath)
	log.Warn("rule file deleted; reloading all rules")
	if err := t.reloadAllRules(); err != nil {
		log.Errorf("reload rules failed: %v", err)
	}
}

// addThreatRuleInternal adds a rule; callers must hold t.mu.
func (t *Engine) addThreatRuleInternal(rule ThreatRule) error {
	if rule.Priority < PriorityLowest || rule.Priority > PriorityHighest {
		rule.Priority = PriorityMedium
	}
	if t.ruleIDExistsLocked(rule.ID) {
		return fmt.Errorf("duplicate rule id: %s", rule.ID)
	}

	db := t.ensureRuleCacheLocked(rule.Priority)
	db.Add(rule.ID, rule)
	return nil
}

// removeThreatRuleInternal removes a rule; callers must hold t.mu.
func (t *Engine) removeThreatRuleInternal(ruleID string) {
	for _, db := range t.ruleCachesByPriority {
		db.Del(ruleID)
	}
}

// removeRulesBySourceLocked removes all rules loaded from a source file; callers must hold t.mu.
func (t *Engine) removeRulesBySourceLocked(source string) {
	for _, db := range t.ruleCachesByPriority {
		db.Scan(func(ruleID string, rule ThreatRule) bool {
			if rule.Source == source {
				db.Del(ruleID)
			}
			return true
		})
	}
}

// addRulesFromSourceLocked adds all rules from one file after duplicate checks; callers must hold t.mu.
func (t *Engine) addRulesFromSourceLocked(source string, rules []ThreatRule, replaceSource bool) (int, error) {
	incoming := make([]ThreatRule, 0, len(rules))
	seenIncoming := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		if t.skipSensitive && rule.Sensitivity {
			log.Debugf("skipped sensitive rule: %s", rule.ID)
			continue
		}
		if _, exists := seenIncoming[rule.ID]; exists {
			return 0, fmt.Errorf("duplicate rule id in file %s: %s", source, rule.ID)
		}
		seenIncoming[rule.ID] = struct{}{}
		if existing, exists := t.findRuleByIDLocked(rule.ID); exists && (!replaceSource || existing.Source != source) {
			return 0, fmt.Errorf("duplicate rule id: %s", rule.ID)
		}
		incoming = append(incoming, rule)
	}

	if replaceSource {
		t.removeRulesBySourceLocked(source)
	}
	for _, rule := range incoming {
		if err := t.addThreatRuleInternal(rule); err != nil {
			return 0, err
		}
	}
	return len(incoming), nil
}

func (t *Engine) findRuleByIDLocked(ruleID string) (ThreatRule, bool) {
	for _, db := range t.ruleCachesByPriority {
		if rule, ok := db.Get(ruleID); ok {
			return rule, true
		}
	}
	return ThreatRule{}, false
}

func (t *Engine) rebuildRuleTree() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rebuildRuleTreeLocked()
	log.Debug("rule tree rebuilt")
}

func (t *Engine) reloadAllRules() error {
	return t.LoadRules(t.skipSensitive)
}

// ruleLoadInternal delegates to LoadRules.
func (t *Engine) ruleLoadInternal(skipSensitiveRules bool) error {
	return t.LoadRules(skipSensitiveRules)
}

func (t *Engine) SetWatcherSensitivity(skipSensitive bool) {
	t.watcherMu.Lock()
	defer t.watcherMu.Unlock()
	t.skipSensitive = skipSensitive
}

func (t *Engine) IsWatcherEnabled() bool {
	t.watcherMu.Lock()
	defer t.watcherMu.Unlock()
	return t.watchEnabled
}
