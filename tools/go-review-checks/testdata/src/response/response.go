package response

import web "net/http"

func late(w web.ResponseWriter) {
	w.WriteHeader(web.StatusOK)
	w.Header().Set("X-Mode", "summary") // want "Set this response header before the response is committed"
}

func duplicate(w web.ResponseWriter) {
	w.WriteHeader(web.StatusAccepted)
	w.WriteHeader(web.StatusOK) // want "The response already has its final status"
}

func implicit(w web.ResponseWriter) {
	_, _ = w.Write([]byte("hi"))
	w.Header().Del("X-Mode") // want "Set this response header before the response is committed"
}

func hints(w web.ResponseWriter) {
	w.WriteHeader(web.StatusEarlyHints)
	w.Header().Set("X-Mode", "summary")
	w.WriteHeader(web.StatusOK)
}

func trailers(w web.ResponseWriter) {
	w.Header().Add("Trailer", "X-Mode, X-Other")
	w.WriteHeader(web.StatusOK)
	w.Header().Set("X-Mode", "summary")
	w.Header().Set(web.TrailerPrefix+"X-Late", "summary")
}

func readers(w, other web.ResponseWriter) {
	w.WriteHeader(web.StatusOK)
	other.Header().Set("X-Mode", "summary")
}

func branch(w web.ResponseWriter, first bool) {
	if first {
		w.WriteHeader(web.StatusOK)
	} else {
		w.Header().Set("X-Mode", "summary")
	}
}

func modified(claim, other web.ResponseWriter) {
	claim.WriteHeader(web.StatusOK)
	claim = other
	claim.Header().Set("X-Mode", "summary")
}
