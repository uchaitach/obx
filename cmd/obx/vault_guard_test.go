package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obtool/internal/config"
	"obtool/internal/store"
	"obtool/internal/vault"
)

func TestReadPassphraseFromReader(t *testing.T) {
	got, err := readPassphraseFromReader(strings.NewReader("Secret#2026\r\n"))
	if err != nil || got != "Secret#2026" {
		t.Fatalf("unexpected passphrase=%q err=%v", got, err)
	}
	got2, err := readPassphraseFromReader(strings.NewReader("NoNewline#1"))
	if err != nil || got2 != "NoNewline#1" {
		t.Fatalf("unexpected passphrase without newline=%q err=%v", got2, err)
	}
	if _, err := readPassphraseFromReader(strings.NewReader("\n")); err == nil {
		t.Fatal("expected error for empty stdin line")
	}
}

func TestOfflineVaultPassphraseResetRequiresStoppedDaemon(t *testing.T) {
	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "obx-rst-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)

	cfg, err := config.DefaultConfig(config.EnvProd)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Daemon.SocketPath = filepath.Join(sockDir, "obxd.sock")
	cfg.Daemon.DBPath = filepath.Join(dir, "obx.db")
	cfg.Daemon.MasterKeyPath = filepath.Join(dir, "master.key")
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if k, err := vault.GenerateMasterKey(cfg.Daemon.MasterKeyPath); err != nil {
		t.Fatal(err)
	} else {
		vault.ZeroBytes(k)
	}
	st, err := store.Open(cfg.Daemon.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	oldHash, err := vault.HashPassphrase("OldPass#1")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetMeta(store.MetaKeyRevealPassphraseHash, oldHash); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 1. 模拟 obxd 正在运行，必须拒绝离线重置
	ln, err := net.Listen("unix", cfg.Daemon.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	err = runOfflineVaultPassphraseReset(cfgPath, "", offlineResetAction{Mode: "reset", NewPassphrase: "NewPass#2"})
	_ = ln.Close()
	if err == nil || !strings.Contains(err.Error(), "必须先停止 obxd") {
		t.Fatalf("expected daemon running rejection, got %v", err)
	}

	// 2. 停服后重设新口令应成功并写入高危审计日志
	if err := runOfflineVaultPassphraseReset(cfgPath, "", offlineResetAction{Mode: "reset", NewPassphrase: "NewPass#2"}); err != nil {
		t.Fatalf("offline reset failed after daemon stopped: %v", err)
	}
	st2, err := store.Open(cfg.Daemon.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	h, ok, err := st2.GetMeta(store.MetaKeyRevealPassphraseHash)
	if err != nil || !ok {
		t.Fatalf("expected new hash stored, ok=%v err=%v", ok, err)
	}
	if okPass, verr := vault.VerifyPassphrase("NewPass#2", h); verr != nil || !okPass {
		t.Fatalf("new passphrase verify failed: ok=%v err=%v", okPass, verr)
	}
	logs, err := st2.QueryAuditLogs(store.AuditFilter{Action: "vault.passphrase.reset", Limit: 10})
	if err != nil || len(logs) != 1 || logs[0].Result != "success" {
		t.Fatalf("expected audit log for vault.passphrase.reset, got %+v err=%v", logs, err)
	}
	_ = st2.Close()

	// 3. 停服后执行 clear 清除口令并关闭门禁
	if err := runOfflineVaultPassphraseReset(cfgPath, "", offlineResetAction{Mode: "clear"}); err != nil {
		t.Fatalf("offline clear failed: %v", err)
	}
	st3, err := store.Open(cfg.Daemon.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	if _, ok, _ := st3.GetMeta(store.MetaKeyRevealPassphraseHash); ok {
		t.Fatal("expected passphrase hash deleted on clear")
	}
	ov, _, err := st3.GetVaultPolicyOverride()
	if err != nil || ov == nil || ov.Enabled == nil || *ov.Enabled {
		t.Fatalf("expected override enabled=false on clear, got %+v err=%v", ov, err)
	}
}
