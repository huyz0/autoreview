package resources

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"io"
	"os/exec"
)

func buffered(dst *bytes.Buffer) {
	w := bufio.NewWriter(dst)
	_, _ = w.WriteString("message") // want "Flush this writer after its last write"
}

func flushed(dst *bytes.Buffer) {
	w := bufio.NewWriter(dst)
	defer w.Flush()
	_, _ = w.WriteString("message")
}

func transferred(dst *bytes.Buffer) *bufio.Writer {
	w := bufio.NewWriter(dst)
	_, _ = w.WriteString("message")
	return w
}

func csvUnchecked(dst io.Writer) {
	w := csv.NewWriter(dst)
	_ = w.Write([]string{"field"})
	w.Flush() // want "Check the CSV writer's Error after Flush"
}

func csvChecked(dst io.Writer) error {
	w := csv.NewWriter(dst)
	_ = w.Write([]string{"field"})
	w.Flush()
	return w.Error()
}

func row(db *sql.DB) {
	db.QueryRow("SELECT 1") // want "Keep the returned row and check Scan"
}

func keepRow(db *sql.DB) *sql.Row {
	return db.QueryRow("SELECT 1")
}

func txEarly(db *sql.DB) error {
	tx, err := db.Begin()
	defer tx.Rollback() // want "Check the begin error before deferring rollback"
	if err != nil {
		return err
	}
	return tx.Commit()
}

func txGuarded(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return tx.Commit()
}

func abandoned(db *sql.DB) error {
	tx, err := db.Begin() // want "Commit or roll back this transaction"
	if err != nil {
		return err
	}
	if _, err := tx.Exec("SELECT 1"); err != nil {
		return err
	}
	return nil
}

func worksAfterRollback(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	_ = tx.Rollback()
	_, err = tx.Exec("SELECT 1") // want "Use the transaction before committing or rolling it back"
	return err
}

func ignoresCommit(tx *sql.Tx) {
	_ = tx.Commit() // want "Observe the Commit error"
}

func subprocessPipe() error {
	cmd := exec.Command("fixture")
	_, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	return cmd.Run() // want "Use Start, finish reading the pipe, then call Wait"
}

func subprocessStart() error {
	cmd := exec.Command("fixture")
	if err := cmd.Start(); err != nil { // want "Wait for this started command"
		return err
	}
	return nil
}

func subprocessWait() error {
	cmd := exec.Command("fixture")
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Wait()
}

func nilDone(parent context.Context) {
	ctx := context.WithoutCancel(parent)
	<-ctx.Done() // want "This receive waits on a nil Done channel"
}

func disabledCase(parent context.Context, done <-chan struct{}) {
	ctx := context.WithoutCancel(parent)
	select {
	case <-ctx.Done():
	case <-done:
	}
}
