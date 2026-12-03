package example

import (
	"database/sql"
	"net/http"
)

func run(db *sql.DB, request *http.Request) {
	field := request.URL.Query().Get("field")
	_, _ = db.Exec("select $1", field)
}
