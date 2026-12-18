package ob

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"time"
)

// Cell represents a single tabular result value with SQL NULL distinction.
type Cell struct {
	Valid bool
	Text  string
}

// String returns the cell text or empty string when NULL.
func (c Cell) String() string {
	if !c.Valid {
		return ""
	}
	return c.Text
}

// QueryResult holds buffered tabular query output.
type QueryResult struct {
	Columns []string
	Rows    [][]Cell
}

// ConnConfig describes parameters required to open a tenant database session.
type ConnConfig struct {
	Host           string
	Port           int
	ClusterName    string
	TenantName     string
	CompatMode     string
	Username       string
	Password       string
	Database       string
	OBClientBin    string
	RunnerUser     string
	Op             string
	OSUser         string
	BypassCooldown bool
	ReadTimeout    time.Duration
}

// Session abstracts SQL execution across MySQL (pure Go driver) and Oracle (obclient) tenants.
type Session interface {
	Ping(ctx context.Context) error
	Query(ctx context.Context, sqlStr string) (*QueryResult, error)
	QueryStream(ctx context.Context, sqlStr string, fn func(columns []string, row []Cell) error) error
	Exec(ctx context.Context, sqlStr string) (int64, error)
	Close() error
}

// RuntimeConfig injects process-wide obclient resolution, runner user, and governance policy settings.
type RuntimeConfig struct {
	RunnerUser         string
	OBClientResolver   func() string
	GovernanceProvider func() GovernancePolicy
	Guard              GuardHook
}

var (
	runtimeMu  sync.RWMutex
	runtimeCfg RuntimeConfig
)

// ConfigureRuntime registers daemon-level runner user and obclient resolver settings.
func ConfigureRuntime(cfg RuntimeConfig) {
	runtimeMu.Lock()
	runtimeCfg = cfg
	runtimeMu.Unlock()
}

func getRuntimeConfig() RuntimeConfig {
	runtimeMu.RLock()
	cfg := runtimeCfg
	runtimeMu.RUnlock()
	return cfg
}

// IsOracleCompat reports whether compatMode designates an OceanBase Oracle-mode tenant.
func IsOracleCompat(compatMode string) bool {
	return strings.EqualFold(strings.TrimSpace(compatMode), "oracle")
}

// OpenSession opens and verifies a Session routed by tenant compatibility mode.
func OpenSession(ctx context.Context, cfg ConnConfig) (Session, error) {
	opCtx := OpContextFrom(ctx)
	meta := SessionMeta{
		ClusterName:    cfg.ClusterName,
		TenantName:     cfg.TenantName,
		Username:       cfg.Username,
		CompatMode:     cfg.CompatMode,
		Op:             cfg.Op,
		OSUser:         cfg.OSUser,
		BypassCooldown: cfg.BypassCooldown || opCtx.BypassCooldown,
	}
	if meta.Op == "" {
		meta.Op = opCtx.Op
	}
	if meta.OSUser == "" {
		meta.OSUser = opCtx.OSUser
	}

	hook := getRuntimeConfig().Guard
	var releaseOnce sync.Once
	var releaseFn func()
	release := func() {
		releaseOnce.Do(func() {
			if releaseFn != nil {
				releaseFn()
			}
		})
	}
	if hook != nil {
		var err error
		releaseFn, err = hook.BeforeOpen(ctx, meta)
		if err != nil {
			return nil, err
		}
	}

	var sess Session
	var openErr error
	if IsOracleCompat(cfg.CompatMode) {
		sess, openErr = openOBClientSession(ctx, cfg, meta, release)
	} else {
		sess, openErr = openMySQLSession(ctx, cfg, meta, release)
	}
	if hook != nil {
		hook.ReportOpenResult(meta, openErr)
	}
	if openErr != nil {
		release()
		return nil, openErr
	}
	return sess, nil
}

// WrapSQLDB wraps an existing *sql.DB as a Session without taking ownership of closing it.
func WrapSQLDB(db *sql.DB) Session {
	return &mysqlSession{db: db, ownsDB: false}
}

type mysqlSession struct {
	db      *sql.DB
	conn    *sql.Conn
	ownsDB  bool
	meta    SessionMeta
	release func()
}

func openMySQLSession(ctx context.Context, cfg ConnConfig, meta SessionMeta, release func()) (Session, error) {
	db, err := OpenDBWithTimeout(ctx, cfg.Host, cfg.Port, cfg.Username, cfg.TenantName, cfg.ClusterName, cfg.Password, cfg.Database, cfg.ReadTimeout)
	if err != nil {
		return nil, err
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &mysqlSession{db: db, conn: conn, ownsDB: true, meta: meta, release: release}, nil
}

func (s *mysqlSession) Ping(ctx context.Context) error {
	if s.conn != nil {
		return s.conn.PingContext(ctx)
	}
	return s.db.PingContext(ctx)
}

func (s *mysqlSession) queryRows(ctx context.Context, query string) (*sql.Rows, error) {
	if s.conn != nil {
		return s.conn.QueryContext(ctx, query)
	}
	return s.db.QueryContext(ctx, query)
}

func (s *mysqlSession) Query(ctx context.Context, sqlStr string) (*QueryResult, error) {
	tagged := TagReadOnlySQL(sqlStr, s.meta.Op, s.meta.OSUser)
	rows, err := s.queryRows(ctx, tagged)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}

	res := &QueryResult{Columns: cols}
	raw := make([]sql.RawBytes, len(cols))
	dest := make([]any, len(cols))
	for i := range raw {
		dest[i] = &raw[i]
	}

	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		cells := make([]Cell, len(cols))
		for i, b := range raw {
			if b != nil {
				cells[i] = Cell{Valid: true, Text: string(b)}
			}
		}
		res.Rows = append(res.Rows, cells)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return res, nil
}

func (s *mysqlSession) QueryStream(ctx context.Context, sqlStr string, fn func(columns []string, row []Cell) error) error {
	tagged := TagReadOnlySQL(sqlStr, s.meta.Op, s.meta.OSUser)
	rows, err := s.queryRows(ctx, tagged)
	if err != nil {
		return err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return err
	}
	if err := fn(cols, nil); err != nil {
		return err
	}

	raw := make([]sql.RawBytes, len(cols))
	dest := make([]any, len(cols))
	for i := range raw {
		dest[i] = &raw[i]
	}

	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		cells := make([]Cell, len(cols))
		for i, b := range raw {
			if b != nil {
				cells[i] = Cell{Valid: true, Text: string(b)}
			}
		}
		if err := fn(cols, cells); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *mysqlSession) Exec(ctx context.Context, sqlStr string) (int64, error) {
	var (
		res sql.Result
		err error
	)
	if s.conn != nil {
		res, err = s.conn.ExecContext(ctx, sqlStr)
	} else {
		res, err = s.db.ExecContext(ctx, sqlStr)
	}
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, nil
	}
	return n, nil
}

func (s *mysqlSession) Close() error {
	var err error
	if s.conn != nil {
		err = s.conn.Close()
	}
	if s.ownsDB && s.db != nil {
		if cerr := s.db.Close(); err == nil {
			err = cerr
		}
	}
	if s.release != nil {
		s.release()
	}
	return err
}
