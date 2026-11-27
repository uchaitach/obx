package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tui"
	"obtool/internal/vault"
)

const systemdServiceTemplate = `[Unit]
Description=obxd - OceanBase Jumpbox Privileged Operations Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/local/sbin/obxd --config %s
Restart=always
RestartSec=3
RuntimeDirectory=obx
RuntimeDirectoryMode=0755
UMask=0077
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`

func buildInitCmd() *cobra.Command {
	var envName, dataDir, sockPath, revealPass string
	var withRevealPass bool

	cmd := &cobra.Command{
		Use:   "init",
		Short: "一站式交互引导初始化与系统部署（支持 --env prod|test 非交互模式）",
		RunE: func(cmd *cobra.Command, args []string) error {
			// Interactive guided wizard when --env is omitted in a TTY
			if envName == "" && !flagNonInteractive && term.IsTerminal(int(os.Stdin.Fd())) {
				return runInitWizard()
			}
			if envName != config.EnvProd && envName != config.EnvTest {
				return fmt.Errorf("请指定 --env prod 或 --env test（或在交互终端中直接运行 obx init 进入引导向导）")
			}
			return runNonInteractiveInit(envName, flagConfigPath, dataDir, sockPath, withRevealPass, revealPass)
		},
	}

	cmd.Flags().StringVar(&envName, "env", "", "环境标识 (prod | test，留空进入交互引导向导)")
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "自定义数据目录")
	cmd.Flags().StringVar(&sockPath, "socket-path", "", "自定义守护进程 Socket 路径")
	cmd.Flags().BoolVar(&withRevealPass, "with-reveal-passphrase", false, "启用独立 Vault 查看口令")
	cmd.Flags().StringVar(&revealPass, "reveal-passphrase", "", "直接传入独立查看口令")
	_ = cmd.Flags().MarkHidden("data-dir")
	_ = cmd.Flags().MarkHidden("socket-path")
	_ = cmd.Flags().MarkHidden("reveal-passphrase")
	return cmd
}

func runNonInteractiveInit(envName, cfgFile, dataDir, sockPath string, withRevealPass bool, revealPass string) error {
	cfg, err := config.DefaultConfig(envName)
	if err != nil {
		return err
	}

	cfgDir := filepath.Dir(cfgFile)
	if dataDir != "" {
		cfg.Daemon.DBPath = filepath.Join(dataDir, "obx.db")
		cfg.Daemon.TaskWorkDir = filepath.Join(dataDir, "jobs")
		cfg.Daemon.MasterKeyPath = filepath.Join(cfgDir, "master.key")
		cfg.Templates.RolesFile = filepath.Join(cfgDir, "templates", "roles", "standard_roles.yaml")
		cfg.Templates.BaselinesDir = filepath.Join(cfgDir, "templates", "baselines")
	}
	if sockPath != "" {
		cfg.Daemon.SocketPath = sockPath
	}

	if _, err := os.Stat(cfg.Daemon.MasterKeyPath); os.IsNotExist(err) {
		k, err := vault.GenerateMasterKey(cfg.Daemon.MasterKeyPath)
		if err != nil {
			return err
		}
		vault.ZeroBytes(k)
	}

	if err := config.WriteDefaultTemplates(cfg.Templates.RolesFile, cfg.Templates.BaselinesDir); err != nil {
		return fmt.Errorf("release default templates: %w", err)
	}

	st, err := store.Open(cfg.Daemon.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	_ = st.SetMeta("env", envName)

	if withRevealPass && revealPass == "" && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
		p1, err := promptHidden("设置 Vault 独立查看口令（用于 DBA secret reveal）: ")
		if err != nil {
			return err
		}
		p2, err := promptHidden("再次确认 Vault 独立查看口令: ")
		if err != nil {
			return err
		}
		if p1 != p2 {
			return fmt.Errorf("两次输入的口令不一致")
		}
		revealPass = p1
	}
	if revealPass != "" {
		h, err := vault.HashPassphrase(revealPass)
		revealPass = ""
		if err != nil {
			return err
		}
		if err := st.SetMeta(store.MetaKeyRevealPassphraseHash, h); err != nil {
			return err
		}
		cfg.Security.RequireVaultPassphraseForReveal = true
	} else if !withRevealPass {
		cfg.Security.RequireVaultPassphraseForReveal = false
	}

	if err := config.Save(cfgFile, cfg); err != nil {
		return err
	}

	fmt.Printf("初始化成功 (env=%s)\n", envName)
	fmt.Printf("  配置文件 : %s (0600)\n", cfgFile)
	fmt.Printf("  主密钥   : %s (0400)\n", cfg.Daemon.MasterKeyPath)
	fmt.Printf("  数据库   : %s\n", cfg.Daemon.DBPath)
	fmt.Printf("  模板目录 : %s\n", filepath.Dir(cfg.Templates.BaselinesDir))
	return nil
}

func runInitWizard() error {
	reader := bufio.NewReader(os.Stdin)
	fmt.Println("\n╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║      obx / obxd — OceanBase 跳板机轻量运维工作台初始化向导     ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")

	isRoot := os.Geteuid() == 0
	cfgFile := flagConfigPath
	customDir := ""

	if !isRoot {
		fmt.Println("\n[!] 当前非 root 用户。")
		fmt.Println("    生产/测试跳板机正式部署建议以 root 运行，以便创建 _obxrunner、安装到 /usr/local 并托管 systemd。")
		cont := promptYesNo(reader, "是否改用自定义本地目录进行单机测试初始化? [y/N]: ", false)
		if !cont {
			fmt.Println("已取消。请使用 root 执行: sudo ./obx init")
			return nil
		}
		home, _ := os.UserHomeDir()
		customDir = promptLine(reader, "本地部署目录", filepath.Join(home, ".obx-local"))
		cfgFile = filepath.Join(customDir, "etc", "config.yaml")
	}

	// Step 1: Environment selection
	fmt.Println("\n[1/8] 选择跳板机所属环境:")
	fmt.Println("  1) test (测试环境：默认 root->admin, obtest->operator)")
	fmt.Println("  2) prod (生产环境：默认 root->admin, obuser->operator, view->viewer)")
	envChoice := promptLine(reader, "请输入编号 (1/2)", "1")
	envName := config.EnvTest
	if envChoice == "2" || strings.EqualFold(envChoice, "prod") {
		envName = config.EnvProd
	}

	cfg, err := config.DefaultConfig(envName)
	if err != nil {
		return err
	}
	if customDir != "" {
		cfg.Daemon.DBPath = filepath.Join(customDir, "data", "obx.db")
		cfg.Daemon.TaskWorkDir = filepath.Join(customDir, "data", "jobs")
		cfg.Daemon.MasterKeyPath = filepath.Join(customDir, "etc", "master.key")
		cfg.Daemon.SocketPath = filepath.Join(customDir, "obxd.sock")
		cfg.Templates.RolesFile = filepath.Join(customDir, "etc", "templates", "roles", "standard_roles.yaml")
		cfg.Templates.BaselinesDir = filepath.Join(customDir, "etc", "templates", "baselines")
	}

	// Step 2: Binary installation & _obxrunner setup on Linux root
	if isRoot && runtime.GOOS == "linux" {
		fmt.Println("\n[2/8] 检查系统安装与低权隔离用户...")
		exePath, _ := os.Executable()
		exeDir := filepath.Dir(exePath)
		if exePath != "/usr/local/bin/obx" {
			if promptYesNo(reader, fmt.Sprintf("检测到当前运行于 %s，是否自动安装 obx -> /usr/local/bin/obx 并安装 obxd -> /usr/local/sbin/obxd? [Y/n]: ", exePath), true) {
				if err := copyBinaryFile(exePath, "/usr/local/bin/obx", 0o755); err != nil {
					return fmt.Errorf("安装 obx 失败: %w", err)
				}
				fmt.Println("  ✓ 已安装 /usr/local/bin/obx (0755)")

				obxdSrc := filepath.Join(exeDir, "obxd")
				if _, err := os.Stat(obxdSrc); err == nil {
					if err := copyBinaryFile(obxdSrc, "/usr/local/sbin/obxd", 0o700); err != nil {
						return fmt.Errorf("安装 obxd 失败: %w", err)
					}
					fmt.Println("  ✓ 已安装 /usr/local/sbin/obxd (0700)")
				} else {
					fmt.Printf("  ! 未在 %s 找到同级 obxd 文件，请稍后手动复制到 /usr/local/sbin/obxd\n", exeDir)
				}
			}
		} else {
			fmt.Println("  ✓ obx 已位于 /usr/local/bin/obx")
		}

		runner := cfg.Daemon.RunnerUser
		if _, err := user.Lookup(runner); err != nil {
			if promptYesNo(reader, fmt.Sprintf("未检测到低权隔离用户 %s（用于防 obclient \\! 提权），是否自动创建? [Y/n]: ", runner), true) {
				out, cerr := exec.Command("useradd", "-r", "-s", "/sbin/nologin", runner).CombinedOutput()
				if cerr != nil {
					return fmt.Errorf("创建系统用户 %s 失败: %v (%s)", runner, cerr, strings.TrimSpace(string(out)))
				}
				fmt.Printf("  ✓ 已创建低权系统用户 %s\n", runner)
			}
		} else {
			fmt.Printf("  ✓ 低权隔离用户 %s 已就绪\n", runner)
		}
	} else {
		fmt.Println("\n[2/8] 非 Linux root 部署，跳过系统目录安装与 useradd。")
	}

	// Step 3: OS Role Mapping confirmation
	fmt.Println("\n[3/8] 确认跳板机 OS 账号角色映射 (多个用户名用逗号分隔):")
	adminUsers := promptLine(reader, "  admin 角色 OS 用户", strings.Join(cfg.OSRoleMapping.Admin.Users, ","))
	opUsers := promptLine(reader, "  operator 角色 OS 用户", strings.Join(cfg.OSRoleMapping.Operator.Users, ","))
	viewUsers := promptLine(reader, "  viewer 角色 OS 用户 (可留空)", strings.Join(cfg.OSRoleMapping.Viewer.Users, ","))
	cfg.OSRoleMapping.Admin.Users = splitCSVNonEmpty(adminUsers)
	cfg.OSRoleMapping.Operator.Users = splitCSVNonEmpty(opUsers)
	cfg.OSRoleMapping.Viewer.Users = splitCSVNonEmpty(viewUsers)

	// Step 4: Optional Vault reveal passphrase
	fmt.Println("\n[4/8] DBA 密码解密（secret reveal）独立口令设置:")
	var revealPass string
	if promptYesNo(reader, "是否启用「独立 Vault 查看口令」（仅 DBA 查看明文密码时校验，日常免密连库无感）? [y/N]: ", false) {
		for {
			p1, err := promptHidden("  设置 Vault 查看口令: ")
			if err != nil {
				return err
			}
			p2, err := promptHidden("  再次确认 Vault 查看口令: ")
			if err != nil {
				return err
			}
			if p1 == "" {
				fmt.Println("  口令不能为空，请重新输入。")
				continue
			}
			if p1 != p2 {
				fmt.Println("  两次输入不一致，请重试。")
				continue
			}
			revealPass = p1
			break
		}
		cfg.Security.RequireVaultPassphraseForReveal = true
	} else {
		cfg.Security.RequireVaultPassphraseForReveal = false
	}

	// Step 5: Generate master.key, templates, DB, config.yaml
	fmt.Println("\n[5/8] 生成主密钥、配置文件、SQLite 数据库与 YAML 模板...")
	if _, err := os.Stat(cfg.Daemon.MasterKeyPath); os.IsNotExist(err) {
		k, err := vault.GenerateMasterKey(cfg.Daemon.MasterKeyPath)
		if err != nil {
			return err
		}
		vault.ZeroBytes(k)
		fmt.Printf("  ✓ 已生成主密钥: %s (0400)\n", cfg.Daemon.MasterKeyPath)
	} else {
		fmt.Printf("  ✓ 复用现有主密钥: %s\n", cfg.Daemon.MasterKeyPath)
	}

	if err := config.WriteDefaultTemplates(cfg.Templates.RolesFile, cfg.Templates.BaselinesDir); err != nil {
		return err
	}
	if err := config.ValidateTemplates(cfg.Templates.RolesFile, cfg.Templates.BaselinesDir); err != nil {
		return fmt.Errorf("默认模板校验失败: %w", err)
	}
	fmt.Printf("  ✓ 默认基线与权限模板校验通过: %s\n", filepath.Dir(cfg.Templates.BaselinesDir))

	st, err := store.Open(cfg.Daemon.DBPath)
	if err != nil {
		return err
	}
	_ = st.SetMeta("env", envName)
	if revealPass != "" {
		h, err := vault.HashPassphrase(revealPass)
		revealPass = ""
		if err != nil {
			_ = st.Close()
			return err
		}
		if err := st.SetMeta(store.MetaKeyRevealPassphraseHash, h); err != nil {
			_ = st.Close()
			return err
		}
	}

	// Step 6: Auto-detect obclient and register default tool
	fmt.Println("\n[6/8] 检测本地 obclient 与导数工具...")
	if obcPath, lerr := exec.LookPath("obclient"); lerr == nil {
		fmt.Printf("  ✓ 在 PATH 中发现 obclient: %s\n", obcPath)
		_ = st.UpsertToolVersion(protocol.ToolVersionInfo{
			ToolKind: "obclient", VersionTag: "system-path", InstallDir: "PATH", OBVersionRange: "*", IsDefault: true, Enabled: true,
		})
	} else {
		customOBC := promptLine(reader, "  未在 PATH 找到 obclient，请输入安装目录 (可回车跳过)", "")
		if customOBC != "" {
			_ = st.UpsertToolVersion(protocol.ToolVersionInfo{
				ToolKind: "obclient", VersionTag: "custom", InstallDir: customOBC, OBVersionRange: "*", IsDefault: true, Enabled: true,
			})
		}
	}
	_ = st.Close()

	if err := config.Save(cfgFile, cfg); err != nil {
		return err
	}
	fmt.Printf("  ✓ 配置文件已保存: %s (0600)\n", cfgFile)

	// Step 7: systemd setup & health check
	fmt.Println("\n[7/8] 配置并启动 obxd 守护进程...")
	daemonReady := false
	if isRoot && runtime.GOOS == "linux" {
		if _, err := exec.LookPath("systemctl"); err == nil {
			if _, serr := os.Stat("/usr/local/sbin/obxd"); serr == nil {
				unitContent := fmt.Sprintf(systemdServiceTemplate, cfgFile)
				if err := os.WriteFile("/etc/systemd/system/obxd.service", []byte(unitContent), 0o644); err != nil {
					return fmt.Errorf("写入 obxd.service 失败: %w", err)
				}
				_ = exec.Command("systemctl", "daemon-reload").Run()
				if out, err := exec.Command("systemctl", "enable", "--now", "obxd").CombinedOutput(); err != nil {
					fmt.Printf("  ! 启动 systemd obxd 失败: %v (%s)\n", err, strings.TrimSpace(string(out)))
				} else {
					fmt.Println("  ✓ 已配置开机自启并启动 obxd.service")
					daemonReady = waitDaemonHealthy(cfg.Daemon.SocketPath, 5*time.Second)
				}
			}
		}
	}
	if !daemonReady {
		// Check if daemon is already running externally
		daemonReady = waitDaemonHealthy(cfg.Daemon.SocketPath, 300*time.Millisecond)
	}
	if daemonReady {
		fmt.Printf("  ✓ obxd 健康检查通过 (%s)\n", cfg.Daemon.SocketPath)
	} else {
		fmt.Printf("  ! 守护进程尚未就绪，请启动后继续: obxd --config %s\n", cfgFile)
		fmt.Println("    启动后可执行: obx ocp add 接入 OCP 同步集群")
		return nil
	}

	// Step 8: Optional OCP 4.x setup & interactive cluster sync
	fmt.Println("\n[8/8] OCP 4.x 平台接入与集群同步")
	if promptYesNo(reader, "是否立即接入 OCP 4.x 并同步集群清单? [Y/n]: ", true) {
		cli := client.New(cfg.Daemon.SocketPath)
		if err := interactiveOCPSetupAndSync(context.Background(), reader, cli); err != nil {
			fmt.Printf("  ! OCP 接入提示: %v\n  可稍后随时执行 obx ocp add 重新配置。\n", err)
		}
	}

	fmt.Println("\n🎉 初始化全部完成！直接输入 `obx` 即可打开轻量运维工作台。")
	return nil
}

func interactiveOCPSetupAndSync(ctx context.Context, reader *bufio.Reader, cli *client.Client) error {
	ocpName := promptLine(reader, "  OCP 数据源名称", "default-ocp")
	endpoint := promptLine(reader, "  OCP 访问地址 (如 http://10.0.0.10:8080)", "")
	if endpoint == "" {
		return fmt.Errorf("OCP 地址为空，已跳过")
	}
	authChoice := promptLine(reader, "  鉴权方式 [1=AK/SK(推荐), 2=HTTP Basic]", "1")
	authType := "ak_sk"
	akLabel := "  AccessKey (AK)"
	skLabel := "  SecretKey (SK): "
	if authChoice == "2" || strings.EqualFold(authChoice, "basic") {
		authType = "basic"
		akLabel = "  OCP 用户名"
		skLabel = "  OCP 密码: "
	}
	akOrUser := promptLine(reader, akLabel, "")
	skOrPass, err := promptHidden(skLabel)
	if err != nil {
		return err
	}
	insecureTLS := false
	if strings.HasPrefix(strings.ToLower(endpoint), "https://") {
		insecureTLS = promptYesNo(reader, "  是否跳过 HTTPS 证书校验? [Y/n]: ", true)
	}

	fmt.Println("  正在校验 OCP 连通性...")
	if err := cli.UpsertOCPSource(ctx, protocol.OCPSourceUpsertReq{
		Name:        ocpName,
		Endpoint:    endpoint,
		AuthType:    authType,
		AKOrUser:    akOrUser,
		SKOrPass:    skOrPass,
		InsecureTLS: insecureTLS,
	}); err != nil {
		return err
	}
	skOrPass = ""
	fmt.Printf("  ✓ OCP 数据源 %s 已验证并加密保存\n", ocpName)

	return interactiveSyncOCPClusters(ctx, cli, ocpName, false)
}

func interactiveSyncOCPClusters(ctx context.Context, cli *client.Client, ocpName string, overwriteEndpoint bool) error {
	discovered, err := cli.DiscoverOCPClusters(ctx, ocpName)
	if err != nil {
		return err
	}
	if len(discovered) == 0 {
		fmt.Printf("OCP %s 下未发现任何集群。\n", ocpName)
		return nil
	}

	selected, err := tui.PickClustersMulti(fmt.Sprintf("选择要从 OCP [%s] 同步纳管的集群", ocpName), discovered)
	if err != nil {
		return err
	}
	if len(selected) == 0 {
		fmt.Println("未选择任何集群，已取消同步。")
		return nil
	}

	ids := make([]int64, len(selected))
	for i, s := range selected {
		ids[i] = s.OCPClusterID
	}
	resp, err := cli.SyncOCPClusters(ctx, ocpName, protocol.OCPSyncReq{
		ClusterIDs:        ids,
		OverwriteEndpoint: overwriteEndpoint,
	})
	if err != nil {
		return err
	}
	fmt.Printf("✓ 已同步 %d 个集群: %s\n", resp.SyncedCount, strings.Join(resp.Clusters, ", "))
	if resp.SyncedCount > 0 && term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
		reader := bufio.NewReader(os.Stdin)
		if promptYesNo(reader, "是否立即为已同步的集群批量纳管 sys 租户密码（供 DBA 免密直连及老版本导数）? [Y/n]: ", true) {
			if perr := interactiveProbeClusterSys(ctx, reader, cli, resp.Clusters, "root", ""); perr != nil {
				fmt.Printf("  ! sys 密码探测提示: %v\n", perr)
			}
		}
	}
	fmt.Println("  提示: 接下来可直接执行 obx onboard scan --cluster <集群名> 拉取业务租户，或 obx cluster set-sys <集群名> 单独补录 sys 密码")
	return nil
}

func interactiveProbeClusterSys(ctx context.Context, reader *bufio.Reader, cli *client.Client, clusterNames []string, sysUser, sysROUser string) error {
	if sysUser == "" {
		sysUser = "root"
	}
	adminRaw, err := promptHidden(fmt.Sprintf("  输入 %s@sys 候选密码池 (多个用逗号分隔，仅存内存，回车跳过): ", sysUser))
	if err != nil {
		return err
	}
	adminPool := splitCSVNonEmpty(adminRaw)

	if sysROUser == "" {
		sysROUser = promptLine(reader, "  可选：sys 租户自定义只读账号名 (如 view，回车跳过)", "")
	}
	var roPool []string
	if sysROUser != "" {
		roRaw, err := promptHidden(fmt.Sprintf("  输入 %s@sys 候选密码池 (多个用逗号分隔，仅存内存，回车跳过): ", sysROUser))
		if err != nil {
			return err
		}
		roPool = splitCSVNonEmpty(roRaw)
	}

	if len(adminPool) == 0 && len(roPool) == 0 {
		fmt.Println("  未提供任何候选密码，已跳过 sys 探测。")
		return nil
	}

	resp, err := cli.ProbeClusterSys(ctx, protocol.ClusterProbeSysReq{
		ClusterNames:      clusterNames,
		SysUser:           sysUser,
		AdminPasswords:    adminPool,
		SysROUser:         sysROUser,
		ReadonlyPasswords: roPool,
	})
	if err != nil {
		return err
	}
	for _, r := range resp.Results {
		roleLabel := "admin"
		if r.IsReadOnly {
			roleLabel = "readonly"
		}
		if r.Status == "matched" {
			fmt.Printf("  ✓ %s/sys (%s [%s]) 校验通过并已加密入库\n", r.ClusterName, r.Username, roleLabel)
		} else {
			fmt.Printf("  ✗ %s/sys (%s [%s]) 未匹配: %s\n", r.ClusterName, r.Username, roleLabel, r.Message)
		}
	}
	fmt.Printf("sys 探测完成: matched=%d, failed=%d\n", resp.MatchedCount, resp.FailedCount)
	return nil
}

func waitDaemonHealthy(sockPath string, timeout time.Duration) bool {
	cli := client.New(sockPath)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := cli.SessionProfile(context.Background()); err == nil {
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false
}

func copyBinaryFile(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func promptLine(reader *bufio.Reader, label, def string) string {
	if def != "" {
		fmt.Fprintf(os.Stderr, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(os.Stderr, "%s: ", label)
	}
	line, _ := reader.ReadString('\n')
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return def
	}
	return trimmed
}

func promptYesNo(reader *bufio.Reader, prompt string, defYes bool) bool {
	fmt.Fprint(os.Stderr, prompt)
	line, _ := reader.ReadString('\n')
	ans := strings.ToLower(strings.TrimSpace(line))
	if ans == "" {
		return defYes
	}
	return ans == "y" || ans == "yes"
}
