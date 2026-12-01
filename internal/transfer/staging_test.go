//go:build unix

package transfer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCanUserTraverseAndReadPermissions(t *testing.T) {
	tmp := t.TempDir()
	privDir := filepath.Join(tmp, "priv0700")
	pubDir := filepath.Join(tmp, "pub0755")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(privDir, 0o700)
	if err := os.MkdirAll(pubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(pubDir, 0o755)

	privFile := filepath.Join(privDir, "data.csv")
	pubFile := filepath.Join(pubDir, "data.csv")
	_ = os.WriteFile(privFile, []byte("a,b\n1,2\n"), 0o600)
	_ = os.WriteFile(pubFile, []byte("a,b\n1,2\n"), 0o644)

	const otherUID = 65534
	const otherGID = 65534

	if canUserTraverseDir(privDir, otherUID, otherGID) {
		t.Fatalf("expected non-owner unable to traverse 0700 directory")
	}
	if canUserReadPath(privFile, otherUID, otherGID) {
		t.Fatalf("expected non-owner unable to read file inside 0700 directory")
	}
	if canUserTraverseDir(filepath.Join(tmp, "does-not-exist"), otherUID, otherGID) {
		t.Fatalf("expected missing directory to require staging (return false)")
	}

	// Ensure pubDir parent chain allows traversal when testing under a writable root (tmp might itself be 0700 on macOS)
	if err := os.Chmod(tmp, 0o755); err == nil {
		if canUserTraverseDir(filepath.Dir(tmp), otherUID, otherGID) {
			if !canUserTraverseDir(pubDir, otherUID, otherGID) {
				t.Fatalf("expected 0755 dir traversable for otherUID")
			}
			if !canUserReadPath(pubFile, otherUID, otherGID) {
				t.Fatalf("expected 0644 file in 0755 dir readable for otherUID")
			}
		}
	}
}

func TestStageInputAndDeliverOutput(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src_dump")
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(srcDir, "t_orders.csv"), []byte("1,ok\n"), 0o600)
	_ = os.WriteFile(filepath.Join(srcDir, "sub", "meta.txt"), []byte("meta"), 0o600)

	stageInRoot := filepath.Join(tmp, "staging_in")
	stagedIn, err := stageInputForRunner(srcDir, stageInRoot, 0, 0)
	if err != nil {
		t.Fatalf("stageInputForRunner error: %v", err)
	}
	if filepath.Base(stagedIn) != "src_dump" {
		t.Fatalf("expected staged basename preserved as src_dump, got %s", stagedIn)
	}
	got, err := os.ReadFile(filepath.Join(stagedIn, "sub", "meta.txt"))
	if err != nil || string(got) != "meta" {
		t.Fatalf("expected copied sub/meta.txt, got %q err=%v", string(got), err)
	}

	// Deliver staged output into nested missing parent dir
	stageOut := filepath.Join(tmp, "staging_out")
	_ = os.MkdirAll(stageOut, 0o755)
	_ = os.WriteFile(filepath.Join(stageOut, "dump.sql"), []byte("CREATE TABLE t(id INT);"), 0o644)

	finalOut := filepath.Join(tmp, "nested", "parent", "final_dump")
	if err := deliverStagedOutput(stageOut, finalOut, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("deliverStagedOutput error: %v", err)
	}
	outBytes, err := os.ReadFile(filepath.Join(finalOut, "dump.sql"))
	if err != nil || !strings.Contains(string(outBytes), "CREATE TABLE") {
		t.Fatalf("expected delivered output file, got %q err=%v", string(outBytes), err)
	}
	if _, err := os.Stat(stageOut); !os.IsNotExist(err) {
		t.Fatalf("expected staging dir removed after delivery")
	}
}

func TestReplaceFlagValue(t *testing.T) {
	orig := []string{"-h", "127.0.0.1", "-f", "/home/view/out"}
	upd := replaceFlagValue(orig, "-f", "/var/lib/obx/jobs/1/staging_out")
	if orig[3] != "/home/view/out" {
		t.Fatalf("original slice must not be mutated")
	}
	if upd[3] != "/var/lib/obx/jobs/1/staging_out" {
		t.Fatalf("unexpected replaced arg: %v", upd)
	}
}

func TestDirSizeBytesAndCheckDiskGuard(t *testing.T) {
	tmp := t.TempDir()
	sub := filepath.Join(tmp, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "a.bin"), make([]byte, 1234), 0o644); err != nil {
		t.Fatalf("write a: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sub, "b.bin"), make([]byte, 4321), 0o644); err != nil {
		t.Fatalf("write b: %v", err)
	}
	sz, err := dirSizeBytes(tmp)
	if err != nil {
		t.Fatalf("dirSizeBytes err: %v", err)
	}
	if sz != 5555 {
		t.Fatalf("dirSizeBytes got %d, want 5555", sz)
	}

	// 验证极高剩余空间红线或极低使用率红线会准确触发拦截
	stat, err := diskUsageStat(tmp)
	if err != nil {
		t.Fatalf("diskUsageStat err: %v", err)
	}
	overMinPolicy := EffectiveTransferPolicy{
		MinFreeDiskMB: (stat.FreeBytes/(1024*1024)) + 1024,
	}
	if _, err := checkDiskGuard(tmp, overMinPolicy); err == nil {
		t.Fatal("expected checkDiskGuard failure when min_free_disk_mb exceeds actual free MB")
	}

	if stat.UsedPercent >= 1 {
		overPctPolicy := EffectiveTransferPolicy{MaxDiskUsagePercent: 1}
		if _, err := checkDiskGuard(tmp, overPctPolicy); err == nil {
			t.Fatal("expected checkDiskGuard failure when max_disk_usage_percent is 1%")
		}
	}
}
