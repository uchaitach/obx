package main

import (
	"context"
	"database/sql"
	"net"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	_ "github.com/go-sql-driver/mysql"
	"obtool/internal/ob"
	"obtool/internal/ocp"
)

func TestSimOCPandMySQLProtocolEndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	state := NewDefaultSimState("127.0.0.1", port)
	go func() {
		var seq uint32
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go state.ServeMySQLConn(c, atomic.AddUint32(&seq, 1))
		}
	}()

	srv := httptest.NewServer(state.NewHTTPHandler())
	defer srv.Close()

	// 1. Verify real ocp.Client with AK/SK HMAC-SHA1 signing
	cli := ocp.NewClient(srv.URL, ocp.AuthAKSK, state.AK, state.SK, true)
	clusters, err := cli.DiscoverClusters(context.Background())
	if err != nil || len(clusters) != 5 {
		t.Fatalf("DiscoverClusters failed: len=%d err=%v", len(clusters), err)
	}

	// Verify real OCP tenants fetch (filters sys)
	var aptv4ID int64
	for _, c := range clusters {
		if c.ClusterName == "aptv4" {
			aptv4ID = c.OCPClusterID
			break
		}
	}
	tenants, err := cli.ListClusterTenants(context.Background(), aptv4ID)
	if err != nil || len(tenants) != 21 {
		t.Fatalf("expected 21 biz tenants in aptv4, got %d err=%v", len(tenants), err)
	}

	// 2. Verify real ob.OpenDB + queries across 4.x & 2.x & user inspection & lockout simulation
	ctx := context.Background()
	dbSys, err := ob.OpenDB(ctx, "127.0.0.1", port, "root", "sys", "aptv4", "SysRoot#2026", "")
	if err != nil {
		t.Fatalf("OpenDB sys failed: %v", err)
	}
	defer dbSys.Close()

	ver, err := ob.DetectOBVersion(ctx, dbSys)
	if err != nil || ver != "4.2.5.3" {
		t.Fatalf("DetectOBVersion mismatch: %q err=%v", ver, err)
	}
	sysTenants, err := ob.ListTenantsFromSys(ctx, dbSys, 4)
	if err != nil || len(sysTenants) != 21 {
		t.Fatalf("ListTenantsFromSys v4 mismatch: %d err=%v", len(sysTenants), err)
	}

	// 3. Verify 2.x __all_tenant path
	dbV2, err := ob.OpenDB(ctx, "127.0.0.1", port, "root", "sys", "cs_dev", "SysRoot#2026", "")
	if err != nil {
		t.Fatal(err)
	}
	defer dbV2.Close()
	v2Tenants, err := ob.ListTenantsFromSys(ctx, dbV2, 2)
	if err != nil || len(v2Tenants) != 1 || v2Tenants[0].TenantName != "t_dev_v2" {
		t.Fatalf("ListTenantsFromSys v2 mismatch: %+v err=%v", v2Tenants, err)
	}

	// 4. Verify MySQL tenant user listing + lockout simulation
	dbPay, err := ob.OpenDB(ctx, "127.0.0.1", port, "root", "t_pay_01", "aptv4", "AdmPool#1", "")
	if err != nil {
		t.Fatal(err)
	}
	defer dbPay.Close()
	users, err := ob.ListUsersInTenant(ctx, ob.WrapSQLDB(dbPay), "mysql")
	if err != nil || len(users) != 3 {
		t.Fatalf("ListUsersInTenant mismatch: %+v err=%v", users, err)
	}
	th := ob.CheckLockoutThreshold(ctx, ob.WrapSQLDB(dbPay), "mysql")
	if th != 5 {
		t.Fatalf("expected lockout threshold 5, got %d", th)
	}

	// Lockout trigger check on t_pay_14 (threshold=4)
	for i := 0; i < 4; i++ {
		_ = ob.PingCredential(ctx, "127.0.0.1", port, "ro_strict", "t_pay_14", "aptv4", "mysql", "WrongPwd")
	}
	errLock := ob.PingCredential(ctx, "127.0.0.1", port, "ro_strict", "t_pay_14", "aptv4", "mysql", "RoPool#1")
	if errLock == nil || !strings.Contains(errLock.Error(), "locked") {
		t.Fatalf("expected Account is locked after 4 failures, got %v", errLock)
	}
	state.ResetLocks()
	if err := ob.PingCredential(ctx, "127.0.0.1", port, "ro_strict", "t_pay_14", "aptv4", "mysql", "RoPool#1"); err != nil {
		t.Fatalf("expected login success after ResetLocks, got %v", err)
	}

	// 5. Verify Oracle tenant rejects plain Go MySQL driver and accepts libobclient attribute
	_, oraRejectErr := ob.OpenDB(ctx, "127.0.0.1", port, "SYS", "t_ora_01", "aptv4", "AdmPool#1", "")
	if oraRejectErr == nil || !strings.Contains(oraRejectErr.Error(), "Oracle tenant for current client driver is not supported") {
		t.Fatalf("expected plain driver to be rejected on Oracle tenant, got: %v", oraRejectErr)
	}
	oraDSN := ob.BuildDSN("127.0.0.1", port, "SYS", "t_ora_01", "aptv4", "AdmPool#1", "") + "&connectionAttributes=_client_name:libobclient"
	dbOra, err := sql.Open("mysql", oraDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer dbOra.Close()
	if err := dbOra.PingContext(ctx); err != nil {
		t.Fatalf("expected libobclient connection attribute to succeed on Oracle tenant, got: %v", err)
	}

	for _, query := range []string{"EXPLAIN PLAN FOR select 1 from dual", "explain plan\nfor select * from all_users"} {
		if _, err := dbOra.ExecContext(ctx, query); err == nil || !strings.Contains(err.Error(), "ORA-00900") {
			t.Errorf("expected Oracle syntax error for %q, got %v", query, err)
		}
	}
	for _, db := range []*sql.DB{dbOra, dbPay} {
		var plan string
		if err := db.QueryRowContext(ctx, "EXPLAIN SELECT * FROM t_orders").Scan(&plan); err != nil || !strings.Contains(plan, "TABLE FULL SCAN") {
			t.Errorf("expected EXPLAIN to return a query plan, got %q, err=%v", plan, err)
		}
	}
}
