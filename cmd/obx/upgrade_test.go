package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpgradeSwapAndRollback(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "newpkg")
	dstBin := filepath.Join(tmp, "bin")
	dstSbin := filepath.Join(tmp, "sbin")
	_ = os.MkdirAll(srcDir, 0o755)
	_ = os.MkdirAll(dstBin, 0o755)
	_ = os.MkdirAll(dstSbin, 0o755)

	obxDst := filepath.Join(dstBin, "obx")
	obxdDst := filepath.Join(dstSbin, "obxd")
	obxSrc := filepath.Join(srcDir, "obx")
	obxdSrc := filepath.Join(srcDir, "obxd")

	_ = os.WriteFile(obxDst, []byte("old-obx"), 0o755)
	_ = os.WriteFile(obxdDst, []byte("old-obxd"), 0o700)
	_ = os.WriteFile(obxSrc, []byte("new-obx"), 0o755)
	_ = os.WriteFile(obxdSrc, []byte("new-obxd"), 0o700)

	// Guard against source == target
	if err := validateUpgradeSources(obxDst, obxdDst, obxDst, obxdDst); err == nil {
		t.Fatal("expected error when src equals dst")
	}
	if err := validateUpgradeSources(obxSrc, obxdSrc, obxDst, obxdDst); err != nil {
		t.Fatalf("validateUpgradeSources failed: %v", err)
	}

	rb, err := swapBinariesWithBackup(obxSrc, obxdSrc, obxDst, obxdDst)
	if err != nil {
		t.Fatalf("swapBinariesWithBackup failed: %v", err)
	}

	gotObx, _ := os.ReadFile(obxDst)
	gotObxd, _ := os.ReadFile(obxdDst)
	if string(gotObx) != "new-obx" || string(gotObxd) != "new-obxd" {
		t.Fatalf("unexpected swapped contents: %q / %q", gotObx, gotObxd)
	}

	// Verify rollback restores original binaries
	rb.Restore()
	gotObx, _ = os.ReadFile(obxDst)
	gotObxd, _ = os.ReadFile(obxdDst)
	if string(gotObx) != "old-obx" || string(gotObxd) != "old-obxd" {
		t.Fatalf("rollback failed: %q / %q", gotObx, gotObxd)
	}
}
