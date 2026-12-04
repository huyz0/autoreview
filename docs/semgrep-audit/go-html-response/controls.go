package responsefixtures

import (
	printer "fmt"
	safe "html"
	"html/template"
	stream "io"
	web "net/http"
)

func firstWrite(w web.ResponseWriter, r *web.Request) {
	value := r.FormValue("name")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(value)) // finding: raw response
}

func formattedWrite(w web.ResponseWriter, r *web.Request) {
	value := r.URL.Query().Get("name")
	w.Header().Set("Content-Type", "text/html")
	w.Write([]byte(printer.Sprintf("<p>%s</p>", value))) // finding: raw response
}

func directFormat(w web.ResponseWriter, r *web.Request) {
	w.Header().Set("Content-Type", "text/html")
	printer.Fprintf(w, "<p>%s</p>", r.FormValue("name")) // finding: raw response
}

func directString(w web.ResponseWriter, r *web.Request) {
	w.Header().Set("Content-Type", "text/html")
	stream.WriteString(w, r.FormValue("name")) // finding: raw response
}

func escaped(w web.ResponseWriter, r *web.Request) {
	w.Header().Set("Content-Type", "text/html")
	stream.WriteString(w, safe.EscapeString(r.FormValue("name")))
}

func templateEscaped(w web.ResponseWriter, r *web.Request) {
	page := template.Must(template.New("sample").Parse("<p>{{.}}</p>"))
	w.Header().Set("Content-Type", "text/html")
	page.Execute(w, r.FormValue("name"))
}

func unrelated(w web.ResponseWriter, r *web.Request, out stream.Writer) {
	w.Header().Set("Content-Type", "text/html")
	printer.Fprintf(out, "<p>%s</p>", r.FormValue("name"))
}

func nonHTML(w web.ResponseWriter, r *web.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Content-Type", "text/plain")
	stream.WriteString(w, r.FormValue("name"))
}

func unknownReceiver(w web.ResponseWriter, r *web.Request, other web.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html")
	stream.WriteString(other, r.FormValue("name"))
}

func priorResponse(w web.ResponseWriter, r *web.Request) {
	w.WriteHeader(web.StatusNoContent)
	w.Header().Set("Content-Type", "text/html")
	stream.WriteString(w, r.FormValue("name"))
}

func encoded(w web.ResponseWriter, r *web.Request) {
	w.Header().Set("Content-Type", "text/html")
	printer.Fprintf(w, "<p>%x</p>", r.FormValue("name"))
}

func shadowFormat(w web.ResponseWriter, r *web.Request, printer interface {
	Fprintf(stream.Writer, string, ...any) (int, error)
}) {
	w.Header().Set("Content-Type", "text/html")
	printer.Fprintf(w, "<p>%s</p>", r.FormValue("name"))
}

func encodedPrint(w web.ResponseWriter, r *web.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.Write([]byte(printer.Sprintf("<p>%x</p>", r.FormValue("name"))))
}

func noMediaType(w web.ResponseWriter, r *web.Request) {
	stream.WriteString(w, r.FormValue("name"))
}
