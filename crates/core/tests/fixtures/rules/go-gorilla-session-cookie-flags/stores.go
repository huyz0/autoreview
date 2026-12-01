package fixtures

import state "github.com/gorilla/sessions"

func sessionKey() []byte { return nil }

var configuredStore = state.NewCookieStore(sessionKey())
