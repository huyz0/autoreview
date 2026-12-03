package example

import (
	"fmt"
	"net/http"
	view "html/template"
)

func render(w http.ResponseWriter, req *http.Request) error {
	value := req.URL.Query().Get("name")
	source := fmt.Sprintf("<p>%s</p>", value)
	tmpl := view.New("profile")
	tmpl, err := tmpl.Parse(source)
	if err != nil {
		return err
	}
	return tmpl.Execute(w, nil)
}
