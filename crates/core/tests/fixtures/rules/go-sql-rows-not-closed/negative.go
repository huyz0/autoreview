package main

import "database/sql"

func query(db *sql.DB) {
	rows, err := db.Query("SELECT 1")
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
	}
}
func Checked(db *sql.DB) (err error) {
	rows, err := db.Query("SELECT id FROM accounts")
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); err == nil {
			err = closeErr
		}
	}()
	return rows.Err()
}
