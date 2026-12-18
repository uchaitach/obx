package ob

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"strings"
	"sync"
	"testing"
)

type sessTestDriver struct {
	mu          sync.Mutex
	openCount   int
	lastQueryRO bool
	lastWeak    bool
}

func (d *sessTestDriver) Open(string) (driver.Conn, error) {
	d.mu.Lock()
	d.openCount++
	d.mu.Unlock()
	return &sessTestConn{drv: d}, nil
}

type sessTestConn struct {
	drv             *sessTestDriver
	readOnlySession bool
	weakRead        bool
}

func (c *sessTestConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *sessTestConn) Close() error                        { return nil }
func (c *sessTestConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }

func (c *sessTestConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	if strings.Contains(query, "transaction_read_only = 1") {
		c.readOnlySession = true
	}
	if strings.Contains(query, "ob_read_consistency = 'WEAK'") {
		c.weakRead = true
	}
	return driver.RowsAffected(0), nil
}

func (c *sessTestConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	c.drv.mu.Lock()
	c.drv.lastQueryRO = c.readOnlySession
	c.drv.lastWeak = c.weakRead
	c.drv.mu.Unlock()
	return &sessTestRows{}, nil
}

type sessTestRows struct{ done bool }

func (r *sessTestRows) Columns() []string { return []string{"ok"} }
func (r *sessTestRows) Close() error      { return nil }
func (r *sessTestRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = []byte("1")
	return nil
}

var (
	regSessTestOnce sync.Once
	sharedSessDrv   = &sessTestDriver{}
)

func TestMySQLSessionPinsSingleConnForSessionGuards(t *testing.T) {
	regSessTestOnce.Do(func() {
		sql.Register("obx_sess_pin_test", sharedSessDrv)
	})
	sharedSessDrv.mu.Lock()
	sharedSessDrv.openCount = 0
	sharedSessDrv.lastQueryRO = false
	sharedSessDrv.lastWeak = false
	sharedSessDrv.mu.Unlock()

	db, err := sql.Open("obx_sess_pin_test", "")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sess := &mysqlSession{db: db, conn: conn, ownsDB: true}
	defer sess.Close()

	if _, err := sess.Exec(ctx, "SET SESSION transaction_read_only = 1"); err != nil {
		t.Fatalf("Exec read_only: %v", err)
	}
	if _, err := sess.Exec(ctx, "SET SESSION ob_read_consistency = 'WEAK'"); err != nil {
		t.Fatalf("Exec weak: %v", err)
	}
	var gotRows int
	err = sess.QueryStream(ctx, "SELECT 1", func(cols []string, row []Cell) error {
		if row != nil {
			gotRows++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("QueryStream: %v", err)
	}
	if gotRows != 1 {
		t.Fatalf("expected 1 row, got %d", gotRows)
	}

	sharedSessDrv.mu.Lock()
	defer sharedSessDrv.mu.Unlock()
	if sharedSessDrv.openCount != 1 {
		t.Fatalf("expected exactly 1 physical connection reused, got %d", sharedSessDrv.openCount)
	}
	if !sharedSessDrv.lastQueryRO || !sharedSessDrv.lastWeak {
		t.Fatalf("session guards lost before QueryStream: ro=%v weak=%v", sharedSessDrv.lastQueryRO, sharedSessDrv.lastWeak)
	}
}
