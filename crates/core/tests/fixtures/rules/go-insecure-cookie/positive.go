package main

import h "net/http"

func emit(w h.ResponseWriter) {
	h.SetCookie(w, &h.Cookie{Name: "session"})
	c := &h.Cookie{Name: "session_id", Secure: true, HttpOnly: true}
	c.Secure = false
	h.SetCookie(w, c)
	var value = h.Cookie{Name: "sid", Secure: true, HttpOnly: false}
	h.SetCookie(w, &value)
}
