package groupcontext

import (
	"context"
	"database/sql"
	"net"

	"golang.org/x/sync/errgroup"
)

func afterWait(parent context.Context, db *sql.DB) error {
	group, ctx := errgroup.WithContext(parent)
	alias := group
	if err := alias.Wait(); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "select 1") // want `errgroup context has already been canceled`
	return err
}

func afterDial(parent context.Context, dialer *net.Dialer) error {
	group, ctx := errgroup.WithContext(parent)
	_ = group.Wait()
	_, err := dialer.DialContext(ctx, "tcp", "127.0.0.1:443") // want `errgroup context has already been canceled`
	return err
}

func beforeWait(parent context.Context, db *sql.DB) error {
	group, ctx := errgroup.WithContext(parent)
	_, _ = db.ExecContext(ctx, "select 1")
	return group.Wait()
}

func afterOtherWait(parent context.Context, db *sql.DB) error {
	first, ctx := errgroup.WithContext(parent)
	other, _ := errgroup.WithContext(parent)
	_ = other.Wait()
	_, _ = db.ExecContext(ctx, "select 1")
	return first.Wait()
}

func withParent(parent context.Context, db *sql.DB) error {
	group, _ := errgroup.WithContext(parent)
	_ = group.Wait()
	_, err := db.ExecContext(parent, "select 1")
	return err
}

func conditionalWait(parent context.Context, db *sql.DB, wait bool) error {
	group, ctx := errgroup.WithContext(parent)
	if wait {
		_ = group.Wait()
	}
	_, err := db.ExecContext(ctx, "select 1")
	return err
}
