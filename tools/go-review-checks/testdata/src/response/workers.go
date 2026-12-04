package response

import (
	"io"
	web "net/http"
	"sync"
)

type workerHandler struct{}

func (workerHandler) ServeHTTP(w web.ResponseWriter, _ *web.Request) {
	go func() { // want `goroutine can write to the response after the handler returns`
		_, _ = w.Write([]byte("async"))
	}()
}

func boundWriter(w web.ResponseWriter, _ *web.Request) {
	go io.WriteString(w, "async") // want `goroutine can write to the response after the handler returns`
}

func registerWorker(mux *web.ServeMux) {
	mux.HandleFunc("/bound", boundWriter)
	web.HandleFunc("/direct", func(w web.ResponseWriter, _ *web.Request) {
		go web.Error(w, "failed", web.StatusInternalServerError) // want `goroutine can write to the response after the handler returns`
	})
}

func writerArgument(w io.Writer) {
	_, _ = io.WriteString(w, "async")
}

func createsWorkerHandler() web.Handler {
	return web.HandlerFunc(func(w web.ResponseWriter, _ *web.Request) {
		go writerArgument(w) // want `goroutine can write to the response after the handler returns`
	})
}

type synchronizedHandler struct{}

func (synchronizedHandler) ServeHTTP(w web.ResponseWriter, _ *web.Request) {
	done := make(chan struct{})
	go func() {
		_, _ = w.Write([]byte("joined"))
		close(done)
	}()
	<-done
}

type deferredJoinHandler struct{}

func (deferredJoinHandler) ServeHTTP(w web.ResponseWriter, _ *web.Request) {
	var workers sync.WaitGroup
	workers.Add(1)
	defer workers.Wait()
	go func() {
		_, _ = w.Write([]byte("joined"))
		workers.Done()
	}()
}

func helperCallerWaits(w web.ResponseWriter, _ *web.Request) {
	go io.WriteString(w, "the caller owns this helper's lifetime")
}

type differentWriterHandler struct{ destination io.Writer }

func (h differentWriterHandler) ServeHTTP(w web.ResponseWriter, _ *web.Request) {
	w.WriteHeader(web.StatusAccepted)
	go io.WriteString(h.destination, "background")
}
