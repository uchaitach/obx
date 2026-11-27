package transfer

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func lookupRunnerUGID(runnerUser string) (uid, gid int, ok bool) {
	if os.Geteuid() != 0 || runnerUser == "" {
		return 0, 0, false
	}
	u, err := user.Lookup(runnerUser)
	if err != nil {
		return 0, 0, false
	}
	u64, err1 := strconv.ParseUint(u.Uid, 10, 32)
	g64, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return int(u64), int(g64), true
}

func configureProcAttr(cmd *exec.Cmd, runnerUser string) {
	attr := &syscall.SysProcAttr{
		Setpgid: true,
	}
	if uid, gid, ok := lookupRunnerUGID(runnerUser); ok {
		attr.Credential = &syscall.Credential{
			Uid: uint32(uid),
			Gid: uint32(gid),
		}
	}
	cmd.SysProcAttr = attr
}

func killProcessGroup(pid int) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	time.Sleep(250 * time.Millisecond)
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}

func chownRecursive(root string, uid, gid int) {
	if os.Geteuid() != 0 || uid <= 0 {
		return
	}
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		_ = os.Chown(p, uid, gid)
		return nil
	})
}
