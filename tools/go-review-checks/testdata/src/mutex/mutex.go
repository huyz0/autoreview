package mutex

import "sync"

func twice() {
	var m sync.Mutex
	other := &m
	m.Lock()
	other.Lock() // want "same local mutex is already held"
}

func noLock() {
	var m sync.Mutex
	m.Unlock() // want "local mutex is unlocked"
}

func different() {
	var first, second sync.Mutex
	first.Lock()
	second.Lock()
	second.Unlock()
	first.Unlock()
}

func guarded(take bool) {
	var m sync.Mutex
	if take {
		m.Lock()
		defer m.Unlock()
	}
}

func transferred() {
	var m sync.Mutex
	m.Lock()
	go m.Unlock()
	m.Lock()
	m.Unlock()
}
