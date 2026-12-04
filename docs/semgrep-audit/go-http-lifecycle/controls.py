"""Go HTTP fixtures for static review only."""

TRANSPORT = """package transport

import (
    "context"
    http "net/http"
)

func direct() (*http.Response, error) {
    return http.Get("http://catalog.example.invalid/items")
}

func directCurrentClient() (*http.Response, error) {
    client := &http.Client{}
    return client.Get("http://catalog.example.invalid/items")
}

func namedLocalClient() (*http.Response, error) {
    client := &http.Client{}
    const collection = "items"
    _ = collection
    return client.Get("http://catalog.example.invalid/items")
}

func directWithConstant() (*http.Response, error) {
    const endpoint = "http://catalog.example.invalid/items"
    return http.Get(endpoint)
}

func prepare(ctx context.Context) (*http.Request, error) {
    return http.NewRequestWithContext(ctx, http.MethodGet, "http://catalog.example.invalid/items", nil)
}

func prepareSecure(ctx context.Context) (*http.Request, error) {
    return http.NewRequestWithContext(ctx, http.MethodGet, "https://catalog.example.invalid/items", nil)
}

func send(ctx context.Context) (*http.Response, error) {
    request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://catalog.example.invalid/items", nil)
    if err != nil {
        return nil, err
    }
    return http.DefaultClient.Do(request)
}

func replaceDestination(ctx context.Context) (*http.Response, error) {
    request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://catalog.example.invalid/items", nil)
    if err != nil {
        return nil, err
    }
    request.URL.Scheme = "https"
    return http.DefaultClient.Do(request)
}

func useLoopback() (*http.Response, error) {
    return http.Get("http://localhost:8080/status")
}

func useUnknownDestination(url string) (*http.Response, error) {
    return http.Get(url)
}
"""

DECOMPRESSION = """package decoder

import (
    "bytes"
    "compress/gzip"
    "io"
    "net/http"
)

func realisticError(w http.ResponseWriter, r *http.Request) {
    reader, err := gzip.NewReader(r.Body)
    if err != nil {
        http.Error(w, "invalid encoding", http.StatusBadRequest)
        return
    }
    defer reader.Close()
    _, _ = io.Copy(io.Discard, reader)
}

func decodedBudget(w http.ResponseWriter, r *http.Request) {
    reader, err := gzip.NewReader(r.Body)
    if err != nil {
        http.Error(w, "invalid encoding", http.StatusBadRequest)
        return
    }
    defer reader.Close()
    const limit = 1 << 20
    n, err := io.Copy(io.Discard, io.LimitReader(reader, limit+1))
    if err != nil {
        http.Error(w, "invalid encoding", http.StatusBadRequest)
        return
    }
    if n > limit {
        http.Error(w, "decoded body too large", http.StatusRequestEntityTooLarge)
    }
}

func compressedBudgetOnly(w http.ResponseWriter, r *http.Request) {
    reader, err := gzip.NewReader(http.MaxBytesReader(w, r.Body, 4096))
    if err != nil {
        http.Error(w, "invalid encoding", http.StatusBadRequest)
        return
    }
    defer reader.Close()
    _, _ = io.Copy(io.Discard, reader)
}

func requestBodyAlias(w http.ResponseWriter, r *http.Request) {
    body := r.Body
    reader, err := gzip.NewReader(body)
    if err != nil {
        return
    }
    defer reader.Close()
    _, _ = io.Copy(io.Discard, reader)
}

func readerAlias(w http.ResponseWriter, r *http.Request) {
    reader, err := gzip.NewReader(r.Body)
    if err != nil {
        return
    }
    defer reader.Close()
    decoded := reader
    _, _ = io.Copy(io.Discard, decoded)
}

func copyBuffer(w http.ResponseWriter, r *http.Request) {
    reader, err := gzip.NewReader(r.Body)
    if err != nil {
        return
    }
    defer reader.Close()
    scratch := make([]byte, 4096)
    _, _ = io.CopyBuffer(io.Discard, reader, scratch)
}

func stockDiscard(w http.ResponseWriter, r *http.Request) {
    reader, err := gzip.NewReader(r.Body)
    if err != nil {
        return
    }
    defer reader.Close()
    _, _ = io.Copy(io.Discard, reader)
}

func stockCompressedBudget(w http.ResponseWriter, r *http.Request) {
    reader, err := gzip.NewReader(http.MaxBytesReader(w, r.Body, 4096))
    if err != nil {
        return
    }
    defer reader.Close()
    _, _ = io.CopyBuffer(io.Discard, reader, nil)
}

func stockDecodedBudget(w http.ResponseWriter, r *http.Request) {
    reader, err := gzip.NewReader(r.Body)
    if err != nil {
        return
    }
    defer reader.Close()
    _, _ = io.Copy(io.Discard, io.LimitReader(reader, 1024))
}

func localData(compressed []byte) error {
    reader, err := gzip.NewReader(bytes.NewReader(compressed))
    if err != nil {
        return err
    }
    defer reader.Close()
    _, err = io.Copy(io.Discard, reader)
    return err
}

func reboundBody(w http.ResponseWriter, r *http.Request) {
    body := r.Body
    body = http.NoBody
    reader, err := gzip.NewReader(body)
    if err != nil {
        return
    }
    defer reader.Close()
    _, _ = io.Copy(io.Discard, reader)
}

func reboundReader(w http.ResponseWriter, r *http.Request) {
    reader, err := gzip.NewReader(r.Body)
    if err != nil {
        return
    }
    defer reader.Close()
    decoded := reader
    decoded, err = gzip.NewReader(bytes.NewReader(nil))
    if err != nil {
        return
    }
    _, _ = io.Copy(io.Discard, decoded)
}

func requiredDecodedBudget(w http.ResponseWriter, r *http.Request) {
    reader, err := gzip.NewReader(r.Body)
    if err != nil {
        http.Error(w, "invalid encoding", http.StatusBadRequest)
        return
    }
    defer reader.Close()
    decoded := reader
    scratch := make([]byte, 4096)
    _, _ = io.CopyBuffer(io.Discard, io.LimitReader(decoded, 1024), scratch)
}
"""

URL_OWNERSHIP = """package ownership

import (
    "context"
    "net/http"
    "net/url"
)

func decorateShared(req *http.Request, ctx context.Context) *http.Request {
    next := req.WithContext(ctx)
    target := next.URL
    target.Path = "/inventory"
    return next
}

func decorateClone(req *http.Request, ctx context.Context) *http.Request {
    next := req.Clone(ctx)
    next.URL.Path = "/inventory"
    return next
}

func decorateURLCopy(req *http.Request, ctx context.Context) *http.Request {
    next := req.WithContext(ctx)
    local := *req.URL
    local.Path = "/inventory"
    next.URL = &local
    return next
}

func decorateFresh() *url.URL {
    target := &url.URL{Scheme: "https", Host: "catalog.example.invalid"}
    target.Path = "/inventory"
    return target
}
"""

TRACE = """package tracing

import (
    "net/http"
    "net/http/httptrace"
)

func configuredTrace(enabled bool) *httptrace.ClientTrace {
    if enabled {
        return &httptrace.ClientTrace{
            GetConn: func(_ string) {},
        }
    }
    return &httptrace.ClientTrace{}
}

func attachConfigured(req *http.Request, enabled bool) *http.Request {
    trace := configuredTrace(enabled)
    return req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
}

func attachFromCaller(req *http.Request, trace *httptrace.ClientTrace) *http.Request {
    if trace == nil {
        return req
    }
    return req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
}

func attachInline(req *http.Request) *http.Request {
    trace := &httptrace.ClientTrace{}
    return req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
}
"""

CONTROLS = {
    "transport/requests.go": TRANSPORT,
    "decoder/handlers.go": DECOMPRESSION,
    "ownership/requests.go": URL_OWNERSHIP,
    "tracing/hooks.go": TRACE,
}
