package mutex

import "sync"

func writeWhileReading() {
	var group sync.RWMutex
	group.RLock()
	group.Lock() // want `same local mutex is already held`
}

func readWhileWriting() {
	var group sync.RWMutex
	group.Lock()
	group.RLock() // want `same local mutex is write-locked`
}

func unmatchedReadUnlock() {
	var group sync.RWMutex
	group.Lock()
	group.RUnlock() // want `local mutex has no read lock`
}

func failedTryRead() {
	var group sync.RWMutex
	group.Lock()
	if !group.TryRLock() {
		group.RUnlock() // want `local mutex has no read lock`
	}
}

func acquiredTryLock() {
	var group sync.Mutex
	if group.TryLock() {
		group.Lock() // want `same local mutex is already held`
	}
}

func branchesAgree(branch bool) {
	var group sync.RWMutex
	if branch {
		group.RLock()
	} else {
		group.RLock()
	}
	group.Lock() // want `same local mutex is already held`
}

func nestedReads() {
	var group sync.RWMutex
	group.RLock()
	group.RLock()
	group.RUnlock()
	group.RUnlock()
	group.Lock()
	group.Unlock()
}

func failedTryWithWriteLock() {
	var group sync.RWMutex
	group.Lock()
	if group.TryRLock() {
		group.RUnlock()
		group.Lock()
	}
	group.Unlock()
}

func successfulTryWithDeferredRelease() {
	var group sync.Mutex
	if !group.TryLock() {
		group.Unlock()
		return
	}
	defer group.Unlock()
}

func differentBranchStates(branch bool) {
	var group sync.Mutex
	if branch {
		group.Lock()
	}
	if branch {
		group.Unlock()
	}
}

func readLockReusedInLoop(n int) {
	var group sync.RWMutex
	for i := 0; i < n; i++ {
		group.RLock()
		group.RUnlock()
	}
	group.Lock()
	group.Unlock()
}
