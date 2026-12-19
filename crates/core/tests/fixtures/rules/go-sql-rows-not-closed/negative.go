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
	for rows.Next() {
	}
	return rows.Err()
}

func Discarded(db *sql.DB) error {
	rows, err := db.Query("SELECT id FROM accounts")
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
	}
	return rows.Err()
}

func Open(db *sql.DB) (*sql.Rows, error) {
	rows, err := db.Query("SELECT id FROM accounts")
	if err != nil {
		return nil, err
	}
	return rows, nil
}
