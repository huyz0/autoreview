package querycounts

import "database/sql"

func listUnbatched(db *sql.DB) error {
	ids, err := listIDs(db)
	if err != nil {
		return err
	}
	for _, id := range ids {
		rows, err := fetchOne(db, id)
		if err != nil {
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}
	return nil
}

func listBatched(db *sql.DB) error {
	ids, err := listIDs(db)
	if err != nil || len(ids) == 0 {
		return err
	}
	rows, err := fetchBatch(db, ids)
	if err != nil {
		return err
	}
	return rows.Close()
}
