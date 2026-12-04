package querycounts

import "database/sql"

func listIDs(db *sql.DB) (_ []int, err error) {
	rows, err := db.Query("SELECT id FROM accounts")
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); err == nil {
			err = closeErr
		}
	}()
	var ids []int
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func fetchOne(db *sql.DB, id int) (*sql.Rows, error) {
	return db.Query("SELECT name FROM accounts WHERE id = $1", id)
}

func fetchBatch(db *sql.DB, ids []int) (*sql.Rows, error) {
	return db.Query("SELECT name FROM accounts WHERE id = ANY($1)", ids)
}
