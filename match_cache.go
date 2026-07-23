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

// MatchResultCache is a bounded LRU cache for matched rule results.
type MatchResultCache struct {
	mu         sync.Mutex
	maxEntries int
	ll         *list.List
	cache      map[string]*list.Element
}

func NewMatchResultCache(maxEntries int) *MatchResultCache {
	if maxEntries <= 0 {
		maxEntries = defaultMatchResultCacheSize
	}

	return &MatchResultCache{
		maxEntries: maxEntries,
		ll:         list.New(),
		cache:      make(map[string]*list.Element),
	}
}

func (c *MatchResultCache) Get(key string) (ThreatRule, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.cache[key]; ok {
		c.ll.MoveToFront(elem)
		return elem.Value.(*matchCacheEntry).rule, true
	}

	return ThreatRule{}, false
}

func (c *MatchResultCache) Store(key string, rule ThreatRule) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.cache[key]; ok {
		entry := elem.Value.(*matchCacheEntry)
		entry.rule = rule
		c.ll.MoveToFront(elem)
		return
	}

	entry := &matchCacheEntry{key: key, rule: rule}
	elem := c.ll.PushFront(entry)
	c.cache[key] = elem

	if c.ll.Len() > c.maxEntries {
		c.removeOldest()
	}
}

func (c *MatchResultCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

// Clone returns a snapshot copy of the match-result cache.
func (c *MatchResultCache) Clone() *MatchResultCache {
	c.mu.Lock()
	defer c.mu.Unlock()

	clone := NewMatchResultCache(c.maxEntries)
	for elem := c.ll.Back(); elem != nil; elem = elem.Prev() {
		entry := elem.Value.(*matchCacheEntry)
		clone.Store(entry.key, entry.rule)
	}
	return clone
}

func (c *MatchResultCache) removeOldest() {
	oldest := c.ll.Back()
	if oldest == nil {
		return
	}

	c.ll.Remove(oldest)
	entry := oldest.Value.(*matchCacheEntry)
	delete(c.cache, entry.key)
}
