//go:build darwin

package auth

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func extractPeerCred(conn *net.UnixConn) (uid, gid uint32, pid int32, err error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, 0, fmt.Errorf("syscall conn: %w", err)
	}
	var xucred *unix.Xucred
	var sockErr error
	var peerPID int
	if err := rawConn.Control(func(fd uintptr) {
		xucred, sockErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if sockErr != nil {
			return
		}
		peerPID, _ = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil {
		return 0, 0, 0, fmt.Errorf("control fd: %w", err)
	}
	if sockErr != nil {
		return 0, 0, 0, fmt.Errorf("LOCAL_PEERCRED: %w", sockErr)
	}
	var primaryGID uint32
	if len(xucred.Groups) > 0 {
		primaryGID = xucred.Groups[0]
	}
	return xucred.Uid, primaryGID, int32(peerPID), nil
}
