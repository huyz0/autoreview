package mutex

import locks "sync"

func signal(mu *locks.Mutex, done chan<- struct{}) {
	mu.Lock()
	defer mu.Unlock()
	done <- struct{}{}
}

func blockedReceive() {
	var mu locks.Mutex
	done := make(chan struct{})
	mu.Lock()
	go signal(&mu, done)
	<-done // want `receive waits for a worker that cannot acquire the mutex`
	mu.Unlock()
}

func capturedWriterBlocksReader() {
	var mu locks.RWMutex
	done := make(chan struct{}, 1)
	mu.Lock()
	defer mu.Unlock()
	go func() {
		mu.RLock()
		defer mu.RUnlock()
		close(done)
	}()
	<-done // want `receive waits for a worker that cannot acquire the mutex`
}

func releasesBeforeWaiting() {
	var mu locks.Mutex
	done := make(chan struct{})
	mu.Lock()
	go signal(&mu, done)
	mu.Unlock()
	<-done
}

func workerSignalsBeforeLocking() {
	var mu locks.Mutex
	done := make(chan struct{})
	mu.Lock()
	go func() {
		close(done)
		mu.Lock()
		mu.Unlock()
	}()
	<-done
	mu.Unlock()
}

func otherGoroutineCanSignal() {
	var mu locks.Mutex
	done := make(chan struct{}, 1)
	mu.Lock()
	go func() {
		mu.Lock()
		defer mu.Unlock()
		done <- struct{}{}
	}()
	go func() { done <- struct{}{} }()
	<-done
	mu.Unlock()
}

func differentMutex() {
	var mu, worker locks.Mutex
	done := make(chan struct{})
	mu.Lock()
	go signal(&worker, done)
	<-done
	mu.Unlock()
}

func workerCanReceiveCancellation(cancel <-chan struct{}) {
	var mu locks.Mutex
	done := make(chan struct{})
	mu.Lock()
	defer mu.Unlock()
	go signal(&mu, done)
	select {
	case <-done:
	case <-cancel:
	}
}

func bufferedAndAlreadySignaled() {
	var mu locks.Mutex
	done := make(chan struct{}, 1)
	done <- struct{}{}
	mu.Lock()
	go signal(&mu, done)
	<-done
	mu.Unlock()
}
