package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"obtool/internal/config"
	"obtool/internal/version"
)

const (
	defaultObxInstallPath  = "/usr/local/bin/obx"
	defaultObxdInstallPath = "/usr/local/sbin/obxd"
)

func buildUpgradeCmd() *cobra.Command {
	var fromDir, obxDst, obxdDst string
	var skipRestart bool

	cmd := &cobra.Command{
		Use:     "upgrade",
		Aliases: []string{"update"},
		Short:   "一键无损升级本机 obx 与 obxd（自动备份 DB 与旧二进制、平滑重启并健康检查，失败自动回滚）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if runtime.GOOS == "linux" && os.Geteuid() != 0 && obxDst == defaultObxInstallPath {
				return fmt.Errorf("升级系统目录 %s 需要 root 权限，请使用 root 执行 ./obx upgrade", obxDst)
			}

			cfg, err := config.Load(flagConfigPath)
			if err != nil {
				return fmt.Errorf("未检测到已初始化的配置 %s (%w)，首次部署请执行 ./obx init", flagConfigPath, err)
			}

			srcDir := fromDir
			if srcDir == "" {
				exePath, err := os.Executable()
				if err != nil {
					return fmt.Errorf("定位当前可执行文件失败: %w", err)
				}
				if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
					exePath = resolved
				}
				srcDir = filepath.Dir(exePath)
			}

			obxSrc := filepath.Join(srcDir, "obx")
			obxdSrc := filepath.Join(srcDir, "obxd")
			if err := validateUpgradeSources(obxSrc, obxdSrc, obxDst, obxdDst); err != nil {
				return err
			}

			fmt.Printf("开始无损升级 obx / obxd -> %s\n", version.Full())
			fmt.Printf("  源目录   : %s\n", srcDir)
			fmt.Printf("  目标路径 : %s, %s\n", obxDst, obxdDst)

			// 1. Backup SQLite DB before restarting obxd (safety net prior to auto-migration)
			if cfg.Daemon.DBPath != "" {
				if _, err := os.Stat(cfg.Daemon.DBPath); err == nil {
					bakPath := fmt.Sprintf("%s.bak.%s", cfg.Daemon.DBPath, time.Now().Format("20060102-150405"))
					if err := copyBinaryFile(cfg.Daemon.DBPath, bakPath, 0o600); err != nil {
						return fmt.Errorf("备份数据库 %s 失败: %w", cfg.Daemon.DBPath, err)
					}
					fmt.Printf("  ✓ 已备份数据库: %s\n", bakPath)
				}
			}

			// 2. Stop systemd service if present
			hasSystemd := !skipRestart && runtime.GOOS == "linux" && hasSystemctl()
			if hasSystemd {
				fmt.Println("  正在停止 obxd.service...")
				if out, err := exec.Command("systemctl", "stop", "obxd").CombinedOutput(); err != nil {
					return fmt.Errorf("停止 obxd.service 失败: %v (%s)", err, strings.TrimSpace(string(out)))
				}
			}

			// 3. Atomic swap with rollback backups
			rollback, err := swapBinariesWithBackup(obxSrc, obxdSrc, obxDst, obxdDst)
			if err != nil {
				if hasSystemd {
					_ = exec.Command("systemctl", "start", "obxd").Run()
				}
				return err
			}
			fmt.Printf("  ✓ 已原子替换 %s (0755) 与 %s (0700)\n", obxDst, obxdDst)

			// 4. Restart & health check with automatic rollback on failure
			if hasSystemd {
				fmt.Println("  正在启动新版 obxd.service（自动执行无损库表迁移）...")
				if out, err := exec.Command("systemctl", "start", "obxd").CombinedOutput(); err != nil {
					fmt.Fprintf(os.Stderr, "  ✗ 启动失败 (%s)，正在自动回滚旧版本...\n", strings.TrimSpace(string(out)))
					rollback.Restore()
					_ = exec.Command("systemctl", "start", "obxd").Run()
					return fmt.Errorf("升级失败已回滚，请排查 journalctl -u obxd -n 30")
				}
				if !waitDaemonHealthy(cfg.Daemon.SocketPath, 8*time.Second) {
					fmt.Fprintf(os.Stderr, "  ✗ 新版 obxd 健康检查超时 (%s)，正在自动回滚旧版本...\n", cfg.Daemon.SocketPath)
					_ = exec.Command("systemctl", "stop", "obxd").Run()
					rollback.Restore()
					_ = exec.Command("systemctl", "start", "obxd").Run()
					return fmt.Errorf("新版 obxd 健康检查未通过，已自动回滚旧版本，请排查 journalctl -u obxd -n 30")
				}
				fmt.Printf("  ✓ 新版 obxd 健康检查通过 (%s)\n", cfg.Daemon.SocketPath)
			}

			rollback.Cleanup()
			fmt.Printf("\n🎉 无损升级完成（当前版本 %s），已有配置、OCP 数据源与集群/租户数据全部保留！\n", version.Full())
			return nil
		},
	}

	cmd.Flags().StringVar(&fromDir, "from", "", "新版 obx/obxd 所在目录（默认取当前运行的 ./obx 同级目录）")
	cmd.Flags().StringVar(&obxDst, "obx-target", defaultObxInstallPath, "obx 目标安装路径")
	cmd.Flags().StringVar(&obxdDst, "obxd-target", defaultObxdInstallPath, "obxd 目标安装路径")
	cmd.Flags().BoolVar(&skipRestart, "skip-restart", false, "仅替换二进制，不调用 systemctl 重启")
	_ = cmd.Flags().MarkHidden("obx-target")
	_ = cmd.Flags().MarkHidden("obxd-target")
	_ = cmd.Flags().MarkHidden("skip-restart")
	return cmd
}

func validateUpgradeSources(obxSrc, obxdSrc, obxDst, obxdDst string) error {
	for _, p := range []string{obxSrc, obxdSrc} {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			return fmt.Errorf("升级源目录缺少文件 %s（请确保新版 obx 和 obxd 放在同一目录下）", p)
		}
	}
	absObxSrc, _ := filepath.Abs(obxSrc)
	absObxDst, _ := filepath.Abs(obxDst)
	if absObxSrc == absObxDst {
		return fmt.Errorf("源路径与目标路径相同 (%s)：请在新版临时目录执行 ./obx upgrade，或指定 --from <新版目录>", absObxSrc)
	}
	absObxdSrc, _ := filepath.Abs(obxdSrc)
	absObxdDst, _ := filepath.Abs(obxdDst)
	if absObxdSrc == absObxdDst {
		return fmt.Errorf("obxd 源路径与目标路径相同 (%s)：请指定 --from <新版目录>", absObxdSrc)
	}
	return nil
}

type binaryRollback struct {
	obxDst  string
	obxBak  string
	obxdDst string
	obxdBak string
}

func swapBinariesWithBackup(obxSrc, obxdSrc, obxDst, obxdDst string) (*binaryRollback, error) {
	rb := &binaryRollback{
		obxDst:  obxDst,
		obxBak:  obxDst + ".upgrade.bak",
		obxdDst: obxdDst,
		obxdBak: obxdDst + ".upgrade.bak",
	}
	if _, err := os.Stat(obxDst); err == nil {
		if err := copyBinaryFile(obxDst, rb.obxBak, 0o755); err != nil {
			return nil, fmt.Errorf("备份旧 obx 失败: %w", err)
		}
	} else {
		rb.obxBak = ""
	}
	if _, err := os.Stat(obxdDst); err == nil {
		if err := copyBinaryFile(obxdDst, rb.obxdBak, 0o700); err != nil {
			rb.Cleanup()
			return nil, fmt.Errorf("备份旧 obxd 失败: %w", err)
		}
	} else {
		rb.obxdBak = ""
	}

	if err := copyBinaryFile(obxSrc, obxDst, 0o755); err != nil {
		rb.Restore()
		return nil, fmt.Errorf("安装新版 obx 失败: %w", err)
	}
	if err := copyBinaryFile(obxdSrc, obxdDst, 0o700); err != nil {
		rb.Restore()
		return nil, fmt.Errorf("安装新版 obxd 失败: %w", err)
	}
	return rb, nil
}

func (rb *binaryRollback) Restore() {
	if rb.obxBak != "" {
		_ = os.Rename(rb.obxBak, rb.obxDst)
	}
	if rb.obxdBak != "" {
		_ = os.Rename(rb.obxdBak, rb.obxdDst)
	}
}

func (rb *binaryRollback) Cleanup() {
	if rb.obxBak != "" {
		_ = os.Remove(rb.obxBak)
	}
	if rb.obxdBak != "" {
		_ = os.Remove(rb.obxdBak)
	}
}

func hasSystemctl() bool {
	_, err := exec.LookPath("systemctl")
	return err == nil
}
