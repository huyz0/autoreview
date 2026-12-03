package example

import (
	"html/template"
	"net/http"
)

func render(w http.ResponseWriter, req *http.Request) error {
	value := req.Form.Get("name")
	tmpl, err := template.New("profile").Parse("<p>{{.}}</p>")
	if err != nil {
		return err
	}
	return tmpl.Execute(w, value)
}
