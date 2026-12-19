package main

import "sync"

// Find, Create, Save and Delete are common method names outside GORM; this
// file does not import GORM, so none of these calls carries a *gorm.DB result.
type store struct{ items map[string]string }

func (s *store) Delete(key string) { delete(s.items, key) }

func Forget(cache *sync.Map, s *store, key string) {
	cache.Delete(key)
	s.Delete(key)
}
