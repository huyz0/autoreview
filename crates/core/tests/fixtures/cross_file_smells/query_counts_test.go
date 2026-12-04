package querycounts

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"testing"
)

type counter struct{ queries int }

func (c *counter) Connect(context.Context) (driver.Conn, error) { return c, nil }
func (c *counter) Driver() driver.Driver                        { return c }
func (c *counter) Open(string) (driver.Conn, error)             { return c, nil }
func (*counter) Close() error                                   { return nil }
func (*counter) Prepare(string) (driver.Stmt, error)            { return nil, errors.New("unused") }
func (*counter) Begin() (driver.Tx, error)                      { return nil, errors.New("unused") }
func (*counter) CheckNamedValue(*driver.NamedValue) error       { return nil }

func (c *counter) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.queries++
	if query == "SELECT id FROM accounts" {
		return &rows{column: "id", values: []driver.Value{int64(11), int64(22), int64(33)}}, nil
	}
	return &rows{column: "name"}, nil
}

type rows struct {
	column string
	values []driver.Value
}

func (r *rows) Columns() []string { return []string{r.column} }
func (r *rows) Close() error      { return nil }

func (r *rows) Next(values []driver.Value) error {
	if len(r.values) == 0 {
		return io.EOF
	}
	values[0] = r.values[0]
	r.values = r.values[1:]
	return nil
}

func TestQueryCounts(t *testing.T) {
	for _, test := range []struct {
		name string
		list func(*sql.DB) error
		want int
	}{
		{name: "one list plus three detail reads", list: listUnbatched, want: 4},
		{name: "one list plus one batch", list: listBatched, want: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			driver := &counter{}
			db := sql.OpenDB(driver)
			t.Cleanup(func() {
				if err := db.Close(); err != nil {
					t.Error(err)
				}
			})
			if err := test.list(db); err != nil {
				t.Fatal(err)
			}
			if driver.queries != test.want {
				t.Fatalf("got %d queries, want %d", driver.queries, test.want)
			}
		})
	}
}
