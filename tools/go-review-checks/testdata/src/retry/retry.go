package retry

import (
	ctxpkg "context"
	"database/sql"
)

func stale(parent ctxpkg.Context, db *sql.DB) error {
	ctx, cancel := ctxpkg.WithCancel(parent)
	for {
		_, err := db.ExecContext(ctx, "SELECT 1") // want "The next retry reuses this canceled context"
		if err == nil {
			return nil
		}
		cancel()
	}
}

func fresh(parent ctxpkg.Context, db *sql.DB) error {
	for {
		ctx, cancel := ctxpkg.WithCancel(parent)
		_, err := db.ExecContext(ctx, "SELECT 1")
		cancel()
		if err == nil {
			return nil
		}
	}
}

func cancelDifferent(parent ctxpkg.Context, db *sql.DB) {
	other, stop := ctxpkg.WithCancel(parent)
	defer stop()
	ctx, cancel := ctxpkg.WithCancel(parent)
	defer cancel()
	for {
		_, _ = db.ExecContext(ctx, "SELECT 1")
		_ = other
		stop()
	}
}

type otherDB struct{}

func (otherDB) ExecContext(ctxpkg.Context, string) (int, error) { return 0, nil }

func unknown(parent ctxpkg.Context, db otherDB) {
	ctx, cancel := ctxpkg.WithCancel(parent)
	for {
		_, _ = db.ExecContext(ctx, "SELECT 1")
		cancel()
	}
}
