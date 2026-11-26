//go:build linux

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
	var ucred *unix.Ucred
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, 0, 0, fmt.Errorf("control fd: %w", err)
	}
	if sockErr != nil {
		return 0, 0, 0, fmt.Errorf("SO_PEERCRED: %w", sockErr)
	}
	return ucred.Uid, ucred.Gid, ucred.Pid, nil
}
