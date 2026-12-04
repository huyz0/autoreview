package resources

import (
	"context"
	"database/sql"
)

func commitFromFailure(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	alias := tx
	if _, err := alias.Exec("UPDATE tasks SET done = true WHERE id = 1"); err != nil {
		_ = tx.Commit() // want `attempts to commit the transaction even though it returns a failed operation`
		return err
	}
	return tx.Commit()
}

func deferredCommitFromFailure(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Commit() // want `attempts to commit the transaction even though it returns a failed operation`
	if _, err := tx.ExecContext(ctx, "INSERT INTO tasks (id) VALUES (1)"); err != nil {
		return err
	}
	return nil
}

func commitsOnlyOnSuccess(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE tasks SET done = true WHERE id = 1"); err != nil {
		return err
	}
	return tx.Commit()
}

func deferredRollbackRunsFirst(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Commit()
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE tasks SET done = true WHERE id = 1"); err != nil {
		return err
	}
	return nil
}

func typedPoolOrigin(ctx context.Context, open func() *sql.DB) error {
	pool := open()
	alias := pool
	tx, err := pool.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := alias.ExecContext(ctx, "INSERT INTO tasks (id) VALUES (1)"); err != nil { // want `Exec uses the database that opened the active transaction`
		return err
	}
	return tx.Commit()
}

func poolAfterPossibleCompletion(db *sql.DB, finish bool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if finish {
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	_, err = db.Exec("UPDATE tasks SET done = true WHERE id = 1")
	return err
}

func poolInBranchWithoutBegin(db *sql.DB, transact bool) error {
	if transact {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
	}
	_, err := db.Exec("UPDATE tasks SET done = true WHERE id = 1")
	return err
}

func otherPoolAndUnknownOwner(db, other *sql.DB, transfer func(*sql.Tx)) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if _, err := other.Exec("UPDATE events SET complete = true WHERE id = 1"); err != nil {
		return err
	}
	transfer(tx)
	_, err = db.Exec("UPDATE tasks SET done = true WHERE id = 1")
	return err
}

func useAliasAfterCommit(db *sql.DB, use bool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	alias := tx
	if err := alias.Commit(); err != nil {
		return err
	}
	if use {
		_, err := tx.Exec("SELECT 1") // want `Use the transaction before committing or rolling it back`
		return err
	}
	return nil
}
