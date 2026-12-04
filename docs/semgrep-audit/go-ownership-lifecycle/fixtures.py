"""Go ownership and lifetime controls for static replay."""

from textwrap import dedent


def source(text):
    return dedent(text).strip() + "\n"


GOROUTINES = source('''
    package background

    import (
        "context"
        "fmt"
        "sync"
    )

    func ResetCache() { // control: finite-wrapper-needs-api-contract
        go func() { fmt.Println("cache reset scheduled") }()
    }

    func StartRefresh() { // control: fresh-local-channel-no-peer
        go func() {
            ready := make(chan struct{})
            <-ready
        }()
    }

    func StartIndex() { // control: fresh-channel-to-bound-receive-helper
        go func() {
            ready := make(chan struct{})
            waitForIndex(ready)
        }()
    }

    func waitForIndex(ready <-chan struct{}) { <-ready }

    func RefreshOwned() { // control: joined-worker
        var wg sync.WaitGroup
        wg.Add(1)
        go func() {
            defer wg.Done()
            fmt.Println("cache refreshed")
        }()
        wg.Wait()
    }

    func RefreshWithHandle() <-chan struct{} { // control: completion-ownership-transferred
        done := make(chan struct{})
        go func() {
            defer close(done)
            fmt.Println("cache refreshed")
        }()
        return done
    }

    type Worker struct { stop chan struct{} }

    func StartWorker() *Worker { // control: stop-ownership-transferred
        owner := &Worker{stop: make(chan struct{})}
        go owner.loop()
        return owner
    }

    func (w *Worker) loop() { <-w.stop }
    func (w *Worker) Stop() { close(w.stop) }

    func StartWithContext(ctx context.Context) { // control: caller-cancellation
        go func() {
            ready := make(chan struct{})
            select {
            case <-ready:
            case <-ctx.Done():
            }
        }()
    }

    func StartWithPeer() { // control: paired-local-close
        go func() {
            ready := make(chan struct{})
            go func() { close(ready) }()
            <-ready
        }()
    }

    func StartWithBuffer() { // control: one-local-buffered-value
        go func() {
            ready := make(chan struct{}, 1)
            ready <- struct{}{}
            <-ready
        }()
    }

    func ReportCompletion(owner chan<- <-chan struct{}) { // control: receive-only-transfer-preserves-no-sender
        go func() {
            finished := make(chan struct{})
            owner <- finished
            <-finished
        }()
    }

    func StartWaitWithTransfer(owner chan<- chan struct{}) { // control: bidirectional-channel-ownership-transferred
        go func() {
            ready := make(chan struct{})
            owner <- ready
            <-ready
        }()
    }
''')

URLS = source('''
    package main

    import (
        web "net/http"
        address "net/url"
        "context"
        "io"
        "sync"
        "time"
    )

    var base = &address.URL{Scheme: "https", Host: "example.invalid"}
    var copyBase = &address.URL{Scheme: "https", Host: "example.invalid"}
    var cloneBase = &address.URL{Scheme: "https", Host: "example.invalid"}

    func handling(mux *web.ServeMux) *web.Server {
        mux.HandleFunc("/shared", shared)
        mux.HandleFunc("/copy", copied)
        mux.HandleFunc("/request", requestLocal)
        mux.HandleFunc("/clone", cloned)
        mux.HandleFunc("/shallow", shallowCopyOfShared)
        mux.HandleFunc("/local-lock", localLock)
        mux.HandleFunc("/owned", serialized)
        mux.HandleFunc("/with-helper", withHelper)
        mux.HandleFunc("/produce", fromFactory)
        return &web.Server{
            Addr: "127.0.0.1:8080", Handler: mux,
            ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 3 * time.Second,
        }
    }

    func main() {
        mux := web.NewServeMux()
        server := handling(mux)
        if err := server.ListenAndServe(); err != nil && err != web.ErrServerClosed {
            return
        }
    }

    func shared(w web.ResponseWriter, r *web.Request) {
        alias := base
        alias.Path = "/status" // control: concurrent-served-global-pointer
        _, _ = io.WriteString(w, alias.String())
    }

    func copied(w web.ResponseWriter, r *web.Request) {
        copyOfBase := *copyBase
        copyOfBase.Path = "/status" // control: explicit-url-value-copy
        _, _ = io.WriteString(w, copyOfBase.String())
    }

    func requestLocal(w web.ResponseWriter, r *web.Request) {
        local := r.WithContext(r.Context())
        local.URL.Path = "/status" // control: ordinary-incoming-url-request-owned
        _, _ = io.WriteString(w, local.URL.String())
    }

    func cloned(w web.ResponseWriter, r *web.Request) {
        wrapped := &web.Request{URL: cloneBase}
        copyOfRequest := wrapped.Clone(context.Background())
        copyOfRequest.URL.Path = "/status" // control: clone-copies-url-value
        _, _ = io.WriteString(w, copyOfRequest.URL.String())
    }

    func shallowCopyOfShared(w web.ResponseWriter, r *web.Request) {
        wrapped := &web.Request{URL: base}
        alias := wrapped.WithContext(r.Context())
        alias.URL.Path = "/status" // control: withcontext-preserves-shared-url-pointer
        _, _ = io.WriteString(w, alias.URL.String())
    }

    func localLock(w web.ResponseWriter, r *web.Request) {
        var mu sync.Mutex
        mu.Lock()
        defer mu.Unlock()
        alias := base
        alias.RawQuery = "display=status" // control: invocation-local-lock-does-not-synchronize-peers
        _, _ = io.WriteString(w, alias.String())
    }

    var persistent = &address.URL{Scheme: "https", Host: "example.invalid"}
    var persistentGuard sync.Mutex

    func serialized(w web.ResponseWriter, r *web.Request) {
        persistentGuard.Lock()
        alias := persistent
        alias.Path = "/status" // control: same-package-same-mutex-covers-read-and-write
        result := alias.String()
        persistentGuard.Unlock()
        _, _ = io.WriteString(w, result)
    }

    func withHelper(w web.ResponseWriter, r *web.Request) {
        setPath(base)
        _, _ = io.WriteString(w, base.String())
    }

    func setPath(u *address.URL) {
        u.Path = "/status" // control: bound-helper-shared-url-parameter
    }

    func fromFactory(w web.ResponseWriter, r *web.Request) {
        u := newURL()
        u.Path = "/status" // control: factory-transfers-fresh-instance
        _, _ = io.WriteString(w, u.String())
    }

    func newURL() *address.URL {
        return &address.URL{Scheme: "https", Host: "example.invalid"}
    }

    func detachedHelper(u *address.URL) {
        u.Path = "/status" // control: caller-ownership-and-serving-path-unproved
    }
''')

DIRECT = URLS.replace("func handling(mux *web.ServeMux) *web.Server {\n", "func main() {\n    mux := web.NewServeMux()\n").replace(
    "    return &web.Server{", "    server := &web.Server{"
).replace(
    "    }\n}\n\nfunc main() {\n    mux := web.NewServeMux()\n    server := handling(mux)\n",
    "    }\n",
)

UNSERVED = source('''
    package wire

    import (
        "io"
        "net/http"
        "net/url"
    )

    var base = &url.URL{Scheme: "https", Host: "example.invalid"}

    func Handler() http.HandlerFunc {
        return func(w http.ResponseWriter, r *http.Request) {
            alias := base
            alias.Path = "/status" // control: handler-escape-without-known-serving-owner
            _, _ = io.WriteString(w, alias.String())
        }
    }
''')

LOOKALIKE = source('''
    package main

    import (
        "net/http"
        "net/url"
    )

    type localMux struct { handle http.HandlerFunc }
    func (m *localMux) HandleFunc(_ string, handle http.HandlerFunc) { m.handle = handle }

    type localServer struct { handler *localMux }
    func (s localServer) ListenAndServe() error { return nil }

    var base = &url.URL{Scheme: "https", Host: "example.invalid"}

    func main() {
        mux := &localMux{}
        mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
            alias := base
            alias.Path = "/status" // control: local-method-homonyms-do-not-serve
        })
        server := localServer{handler: mux}
        _ = server.ListenAndServe()
    }
''')

MODULES = {
    "background": GOROUTINES,
    "direct-server": DIRECT,
    "helper-server": URLS,
    "unserved": UNSERVED,
    "lookalike-server": LOOKALIKE,
}
