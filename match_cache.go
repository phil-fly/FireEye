package fireeye

import (
	"container/list"
	"sync"
)

const defaultMatchResultCacheSize = 1024

type matchCacheEntry struct {
	key  string
	rule ThreatRule
}

type matchResultCache struct {
	mu         sync.Mutex
	maxEntries int
	ll         *list.List
	cache      map[string]*list.Element
}

func newMatchResultCache(maxEntries int) *matchResultCache {
	if maxEntries <= 0 {
		maxEntries = defaultMatchResultCacheSize
	}

	return &matchResultCache{
		maxEntries: maxEntries,
		ll:         list.New(),
		cache:      make(map[string]*list.Element),
	}
}

// Get returns a cloned cached rule and marks the entry as recently used.
func (c *matchResultCache) Get(key string) (ThreatRule, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.cache[key]; ok {
		c.ll.MoveToFront(elem)
		return cloneThreatRule(elem.Value.(*matchCacheEntry).rule), true
	}

	return ThreatRule{}, false
}

// Store snapshots a rule under key.
func (c *matchResultCache) Store(key string, rule ThreatRule) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.cache[key]; ok {
		entry := elem.Value.(*matchCacheEntry)
		entry.rule = cloneThreatRule(rule)
		c.ll.MoveToFront(elem)
		return
	}

	entry := &matchCacheEntry{key: key, rule: cloneThreatRule(rule)}
	elem := c.ll.PushFront(entry)
	c.cache[key] = elem

	if c.ll.Len() > c.maxEntries {
		c.removeOldest()
	}
}

// Len returns the current entry count.
func (c *matchResultCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

func (c *matchResultCache) removeOldest() {
	oldest := c.ll.Back()
	if oldest == nil {
		return
	}

	c.ll.Remove(oldest)
	entry := oldest.Value.(*matchCacheEntry)
	delete(c.cache, entry.key)
}

// reset drops every cached positive result. Used by tests and benchmarks
// for cache-isolated measurement; safe to call concurrently with Get/Store.
func (c *matchResultCache) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	c.cache = make(map[string]*list.Element)
}
