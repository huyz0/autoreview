package main

import "net/http"

type feature struct{ Secure bool }

func clean(w http.ResponseWriter, enabled bool, session string) {
	_ = feature{Secure: false}
	_ = http.Cookie{Name: "session", Secure: false}
	http.SetCookie(w, &http.Cookie{Name: "display"})
	http.SetCookie(w, &http.Cookie{Name: session})
	http.SetCookie(w, &http.Cookie{Name: "session", Secure: enabled, HttpOnly: true})
	c := &http.Cookie{Name: "session", Secure: false}
	c.Secure = (true)
	c.HttpOnly = true
	http.SetCookie(w, c)
	d := &http.Cookie{Name: "session"}
	if enabled {
		d.Secure = true
		d.HttpOnly = true
	}
	http.SetCookie(w, d)
	e := &http.Cookie{Name: "session"}
	configure(e)
	http.SetCookie(w, e)
}

func configure(c *http.Cookie) { c.Secure, c.HttpOnly = true, true }

func shadowed(w http.ResponseWriter, false bool) {
	http.SetCookie(w, &http.Cookie{Name: "session", Secure: false, HttpOnly: true})
}
