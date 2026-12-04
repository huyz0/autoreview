package controls

import (
	web "net/http"
	socket "github.com/gorilla/websocket"
)

func registerFiles() {
	files := web.FileServer(web.Dir("assets")) // source: directory
	web.Handle("/assets/", files)             // finding: directory
}

func upgrade(w web.ResponseWriter, r *web.Request) {
	configured := socket.Upgrader{
		CheckOrigin: func(*web.Request) bool { return true }, // source: websocket
	}
	configured.Upgrade(w, r, nil) // finding: websocket
}

func routesWithGuards() {
	files := web.FileServer(web.Dir("assets"))
	web.Handle("/assets/", regularFilesOnly(files))
}

func originValidation(w web.ResponseWriter, r *web.Request) {
	defaults := socket.Upgrader{}
	defaults.Upgrade(w, r, nil)
	explicit := socket.Upgrader{CheckOrigin: approvedOrigin}
	explicit.Upgrade(w, r, nil)
}

func regularFilesOnly(handler web.Handler) web.Handler {
	return web.HandlerFunc(func(w web.ResponseWriter, r *web.Request) {
		if r.URL.Path != "/assets/readme.txt" {
			web.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

func approvedOrigin(r *web.Request) bool {
	return r.Header.Get("Origin") == "https://docs.example.invalid"
}
