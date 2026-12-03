package fixtures

import (
	web "net/http"

	state "github.com/gorilla/sessions"
)

func newCookie(w web.ResponseWriter, value string) {
	web.SetCookie(w, state.NewCookie("login", value, &state.Options{SameSite: web.SameSiteNoneMode}))
	opts := &state.Options{Secure: true}
	web.SetCookie(w, state.NewCookie("login", value, opts))
	opts.HttpOnly = true
	web.SetCookie(w, state.NewCookie("login", value, opts))
	web.SetCookie(w, state.NewCookie("login", value, &state.Options{Secure: true, HttpOnly: true, SameSite: web.SameSiteNoneMode}))
}

func saveSession(r *web.Request, w web.ResponseWriter) error {
	session, err := configuredStore.Get(r, "login")
	if err != nil {
		return err
	}
	session.Values["theme"] = "light"
	session.Options = &state.Options{HttpOnly: true}
	return session.Save(r, w)
}

func saveWithStore(key []byte, r *web.Request, w web.ResponseWriter) error {
	store := state.NewCookieStore(key)
	session, err := store.Get(r, "login")
	if err != nil {
		return err
	}
	session.Options = &state.Options{Secure: true, HttpOnly: true}
	session.Options.HttpOnly = false
	if err := store.Save(r, w, session); err != nil {
		return err
	}
	return nil
}

func copiedOptions(key []byte, r *web.Request, w web.ResponseWriter) error {
	store := state.NewCookieStore(key)
	store.Options = &state.Options{SameSite: web.SameSiteNoneMode}
	store.Options.HttpOnly = true
	session, err := store.New(r, "login")
	if err != nil {
		return err
	}
	store.Options.Secure = true
	return session.Save(r, w)
}

func validOverride(key []byte, r *web.Request, w web.ResponseWriter) error {
	store := state.NewCookieStore(key)
	store.Options = &state.Options{SameSite: web.SameSiteNoneMode}
	session, err := store.New(r, "login")
	if err != nil {
		return err
	}
	session.Options.Secure = true
	session.Options.HttpOnly = true
	return session.Save(r, w)
}

func opaqueAlias(key []byte, r *web.Request, w web.ResponseWriter, configure func(*state.Options)) error {
	store := state.NewCookieStore(key)
	session, err := store.Get(r, "login")
	if err != nil {
		return err
	}
	session.Options = &state.Options{}
	configure(session.Options)
	return session.Save(r, w)
}

func cachedOptions(key []byte, r *web.Request, w web.ResponseWriter) error {
	store := state.NewCookieStore(key)
	store.Options = &state.Options{}
	session, err := store.Get(r, "login")
	if err != nil {
		return err
	}
	return session.Save(r, w)
}

func unrelatedOptions(r *web.Request, w web.ResponseWriter, cfg exampleStore) error {
	session, err := cfg.Get(r, "login")
	if err != nil {
		return err
	}
	session.Options = &state.Options{}
	return session.Save(r, w)
}

func unrelatedLiteral() *state.Options {
	return &state.Options{}
}

func changedViaRegistry(key []byte, r *web.Request, w web.ResponseWriter) error {
	store := state.NewCookieStore(key)
	session, err := store.Get(r, "login")
	if err != nil {
		return err
	}
	session.Options = &state.Options{}
	again, err := store.Get(r, "login")
	if err != nil {
		return err
	}
	again.Options.Secure = true
	again.Options.HttpOnly = true
	return session.Save(r, w)
}

type exampleStore struct{}
type exampleSession struct{ Options *state.Options }

func (exampleStore) Get(*web.Request, string) (*exampleSession, error) {
	return &exampleSession{}, nil
}

func (*exampleSession) Save(*web.Request, web.ResponseWriter) error { return nil }
