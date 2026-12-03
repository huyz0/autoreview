package example

import (
	"database/sql"
	"net/http"
)

func run(db *sql.DB, request *http.Request) {
	field := request.URL.Query().Get("field")
	query := "select " + field
	_, _ = db.Exec(query)
}
