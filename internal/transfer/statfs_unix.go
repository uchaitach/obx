package transfer

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

type diskStatInfo struct {
	TotalBytes  uint64
	FreeBytes   uint64
	UsedPercent int
}

func resolveExistingAncestor(path string) string {
	p := filepath.Clean(path)
	for {
		if _, err := os.Stat(p); err == nil {
			return p
		}
		parent := filepath.Dir(p)
		if parent == p {
			return p
		}
		p = parent
	}
}

func diskFreeBytes(path string) (uint64, error) {
	st, err := diskUsageStat(path)
	if err != nil {
		return 0, err
	}
	return st.FreeBytes, nil
}

func diskUsageStat(path string) (diskStatInfo, error) {
	p := resolveExistingAncestor(path)
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil {
		return diskStatInfo{}, err
	}
	bsize := uint64(st.Bsize)
	total := uint64(st.Blocks) * bsize
	avail := uint64(st.Bavail) * bsize
	usedPct := 0
	if total > 0 {
		if avail >= total {
			usedPct = 0
		} else {
			used := total - avail
			usedPct = int((used * 100) / total)
		}
	}
	return diskStatInfo{
		TotalBytes:  total,
		FreeBytes:   avail,
		UsedPercent: usedPct,
	}, nil
}

// dirSizeBytes 统计指定文件或目录当前占用的总字节数。
func dirSizeBytes(path string) (int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	if !info.IsDir() {
		return info.Size(), nil
	}
	var total int64
	err = filepath.WalkDir(path, func(_ string, d fs.DirEntry, werr error) error {
		if werr != nil {
			if os.IsNotExist(werr) {
				return nil
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		fi, ferr := d.Info()
		if ferr == nil {
			total += fi.Size()
		}
		return nil
	})
	return total, err
}

// checkDiskGuard 根据策略的最小剩余空间红线与最大使用率红线检查目标路径所在分区水位。
func checkDiskGuard(path string, policy EffectiveTransferPolicy) (diskStatInfo, error) {
	st, err := diskUsageStat(path)
	if err != nil {
		return st, err
	}
	freeMB := st.FreeBytes / (1024 * 1024)
	if policy.MinFreeDiskMB > 0 && freeMB < policy.MinFreeDiskMB {
		return st, fmt.Errorf("所在分区剩余可用空间 (%d MB) 低于安全下限 (%d MB)", freeMB, policy.MinFreeDiskMB)
	}
	if policy.MaxDiskUsagePercent > 0 && st.UsedPercent >= policy.MaxDiskUsagePercent {
		return st, fmt.Errorf("所在分区磁盘使用率 (%d%%) 已达到或超过安全红线 (%d%%)", st.UsedPercent, policy.MaxDiskUsagePercent)
	}
	return st, nil
}
