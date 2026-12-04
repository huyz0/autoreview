"""Unexecuted Go source for an exact local mutex/channel dependency contract."""

SOURCE = """package locking

import (
    "context"
    "sync"
)

func DirectUnbuffered() string {
    var mu sync.Mutex
    result := make(chan string)
    mu.Lock()
    defer mu.Unlock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        result <- "ready"
    }()
    return <-result // mutex-contract: positive
}

func DirectEmptyBuffer() string {
    var mu sync.Mutex
    result := make(chan string, 1)
    mu.Lock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        result <- "ready"
    }()
    value := <-result // mutex-contract: positive
    mu.Unlock()
    return value
}

func CloseOnlyPeer() {
    var mu sync.Mutex
    ready := make(chan struct{})
    mu.Lock()
    defer mu.Unlock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        close(ready)
    }()
    <-ready // mutex-contract: positive
}

func BarrierBeforeSend() string {
    var mu sync.Mutex
    result := make(chan string, 1)
    mu.Lock()
    defer mu.Unlock()
    go func() {
        mu.Lock()
        mu.Unlock()
        result <- "ready"
    }()
    return <-result // mutex-contract: positive
}

func PrefilledBuffer() string {
    var mu sync.Mutex
    result := make(chan string, 1)
    result <- "prefilled"
    mu.Lock()
    defer mu.Unlock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        result <- "ready"
    }()
    return <-result // mutex-contract: clean
}

func SendHasRoom() {
    var mu sync.Mutex
    result := make(chan string, 1)
    mu.Lock()
    defer mu.Unlock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        <-result
    }()
    result <- "ready" // mutex-contract: clean
}

func DifferentProducerLock() string {
    var mu, producer sync.Mutex
    result := make(chan string)
    mu.Lock()
    defer mu.Unlock()
    go func() {
        producer.Lock()
        defer producer.Unlock()
        result <- "ready"
    }()
    return <-result // mutex-contract: clean
}

func ReleasesBeforeReceive() string {
    var mu sync.Mutex
    result := make(chan string)
    mu.Lock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        result <- "ready"
    }()
    mu.Unlock()
    return <-result // mutex-contract: clean
}

func NonblockingReceive() string {
    var mu sync.Mutex
    result := make(chan string, 1)
    mu.Lock()
    defer mu.Unlock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        result <- "ready"
    }()
    select {
    case value := <-result: // mutex-contract: clean
        return value
    default:
        return ""
    }
}

func AlreadyCancelled() string {
    var mu sync.Mutex
    result := make(chan string, 1)
    done := make(chan struct{})
    close(done)
    mu.Lock()
    defer mu.Unlock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        result <- "ready"
    }()
    select {
    case value := <-result: // mutex-contract: clean
        return value
    case <-done:
        return ""
    }
}

func ExternalCancellation(ctx context.Context) string {
    var mu sync.Mutex
    result := make(chan string, 1)
    mu.Lock()
    defer mu.Unlock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        result <- "ready"
    }()
    select {
    case value := <-result: // mutex-contract: unresolved
        return value
    case <-ctx.Done():
        return ""
    }
}

func LaunchBeforeAcquire() string {
    var mu sync.Mutex
    result := make(chan string, 1)
    go func() {
        mu.Lock()
        defer mu.Unlock()
        result <- "ready"
    }()
    mu.Lock()
    defer mu.Unlock()
    return <-result // mutex-contract: unresolved
}

func UnlockedAlternativeCloser() {
    var mu sync.Mutex
    result := make(chan struct{})
    mu.Lock()
    defer mu.Unlock()
    go func() {
        mu.Lock()
        mu.Unlock()
    }()
    go func() {
        close(result)
    }()
    <-result // mutex-contract: clean
}

func UnknownParticipant(register func(chan<- string)) string {
    var mu sync.Mutex
    result := make(chan string, 1)
    register(result)
    mu.Lock()
    defer mu.Unlock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        result <- "ready"
    }()
    return <-result // mutex-contract: unresolved
}

func UnknownLockType(owner sync.Locker) string {
    result := make(chan string, 1)
    owner.Lock()
    defer owner.Unlock()
    go func() {
        owner.Lock()
        defer owner.Unlock()
        result <- "ready"
    }()
    return <-result // mutex-contract: unresolved
}

func StablePointerAlias() string {
    var mu sync.Mutex
    producer := &mu
    result := make(chan string)
    mu.Lock()
    defer mu.Unlock()
    go func() {
        producer.Lock()
        defer producer.Unlock()
        result <- "ready"
    }()
    return <-result // mutex-contract: extension
}

func EmptyAfterConsumingPrefill() string {
    var mu sync.Mutex
    result := make(chan string, 2)
    result <- "prefilled"
    mu.Lock()
    defer mu.Unlock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        result <- "ready"
    }()
    <-result // mutex-contract: clean
    return <-result // mutex-contract: extension
}

func SharedReadLocks() string {
    var mu sync.RWMutex
    result := make(chan string)
    mu.RLock()
    defer mu.RUnlock()
    go func() {
        mu.RLock()
        defer mu.RUnlock()
        result <- "ready"
    }()
    return <-result // mutex-contract: clean
}

func ReadLockBlocksPeerWriter() string {
    var mu sync.RWMutex
    result := make(chan string)
    mu.RLock()
    defer mu.RUnlock()
    go func() {
        mu.Lock()
        defer mu.Unlock()
        result <- "ready"
    }()
    return <-result // mutex-contract: extension
}
"""
