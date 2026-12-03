package main

import (
	"context"
	"errors"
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
	"obtool/internal/transfer"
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
	var envName, dataDir, sockPath string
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
			return runNonInteractiveInit(envName, flagConfigPath, dataDir, sockPath, withRevealPass)
		},
	}

	cmd.Flags().StringVar(&envName, "env", "", "环境标识 (prod | test，留空进入交互引导向导)")
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "自定义数据目录")
	cmd.Flags().StringVar(&sockPath, "socket-path", "", "自定义守护进程 Socket 路径")
	cmd.Flags().BoolVar(&withRevealPass, "with-reveal-passphrase", false, "启用独立 Vault 密码门禁（非交互模式配合 --passphrase-stdin 传入）")
	_ = cmd.Flags().MarkHidden("data-dir")
	_ = cmd.Flags().MarkHidden("socket-path")
	return cmd
}

func runNonInteractiveInit(envName, cfgFile, dataDir, sockPath string, withRevealPass bool) error {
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

	var revealPass string
	if withRevealPass {
		if flagPassphraseStdin {
			p, err := readVaultPassphraseStdin()
			if err != nil {
				return err
			}
			revealPass = p
		} else if term.IsTerminal(int(os.Stdin.Fd())) && !flagNonInteractive {
			p1, err := promptHidden("设置 Vault 密码门禁口令: ")
			if err != nil {
				return err
			}
			p2, err := promptHidden("再次确认 Vault 密码门禁口令: ")
			if err != nil {
				return err
			}
			if p1 != p2 {
				return fmt.Errorf("两次输入的口令不一致")
			}
			revealPass = p1
		} else {
			return fmt.Errorf("启用 --with-reveal-passphrase 时，非交互模式请通过 --passphrase-stdin 传入初始口令")
		}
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
	} else {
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
	if hideOK, hideHint := transfer.CheckProcHidePID(); !hideOK {
		fmt.Printf("  [!] 安全提示: %s\n", hideHint)
	}
	return nil
}

func runInitWizard() error {
	fmt.Println("\n╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║      obx / obxd — OceanBase 跳板机轻量运维工作台初始化向导     ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")

	isRoot := os.Geteuid() == 0
	cfgFile := flagConfigPath
	customDir := ""

	if !isRoot {
		fmt.Println("\n[!] 当前非 root 用户。")
		fmt.Println("    生产/测试跳板机正式部署建议以 root 运行，以便创建 _obxrunner、安装到 /usr/local 并托管 systemd。")
		cont, cancelled, err := askConfirm("是否改用自定义本地目录进行单机测试初始化?", "非 root 调试模式仅写入本地目录", false)
		if err != nil {
			return err
		}
		if cancelled || !cont {
			fmt.Println("已取消。请使用 root 执行: sudo ./obx init")
			return nil
		}
		home, _ := os.UserHomeDir()
		dirVal, cancelled, err := askInput("输入本地部署目录", "", "例如: "+filepath.Join(home, ".obx-local"), filepath.Join(home, ".obx-local"), validateNonEmpty("本地部署目录"))
		if err != nil {
			return err
		}
		if cancelled {
			fmt.Println("已取消初始化。")
			return nil
		}
		customDir = dirVal
		cfgFile = filepath.Join(customDir, "etc", "config.yaml")
	}

	// Step 1: Environment selection
	envSel, err := tui.SelectOne("[1/8] 选择跳板机所属环境", "prod 禁用测试便捷策略；按 Esc 取消初始化", []tui.Option{
		{ID: config.EnvTest, Label: "test — 测试环境", Detail: "默认 OS 映射: root->admin, obtest->operator"},
		{ID: config.EnvProd, Label: "prod — 生产环境", Detail: "默认 OS 映射: root->admin, obuser->operator, view->viewer"},
	}, false)
	if err != nil {
		return err
	}
	if envSel == nil {
		fmt.Println("已取消初始化。")
		return nil
	}
	envName := envSel.ID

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
			yes, cancelled, err := askConfirm("检测到当前运行于 "+exePath+"，是否自动安装到系统目录?", "将安装 obx -> /usr/local/bin/obx 与 obxd -> /usr/local/sbin/obxd", true)
			if err != nil {
				return err
			}
			if cancelled {
				fmt.Println("已取消初始化。")
				return nil
			}
			if yes {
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
			yes, cancelled, err := askConfirm(fmt.Sprintf("未检测到低权隔离用户 %s（用于防 obclient \\! 提权），是否自动创建?", runner), "", true)
			if err != nil {
				return err
			}
			if cancelled {
				fmt.Println("已取消初始化。")
				return nil
			}
			if yes {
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
	adminUsers, cancelled, err := askInput("admin 角色 OS 用户", "多个用户名用英文逗号分隔", "例如: root", strings.Join(cfg.OSRoleMapping.Admin.Users, ","), validateNonEmpty("admin 角色 OS 用户"))
	if err != nil {
		return err
	}
	if cancelled {
		fmt.Println("已取消初始化。")
		return nil
	}
	opUsers, cancelled, err := askInput("operator 角色 OS 用户", "多个用户名用英文逗号分隔，可留空", "例如: obuser", strings.Join(cfg.OSRoleMapping.Operator.Users, ","), nil)
	if err != nil {
		return err
	}
	if cancelled {
		fmt.Println("已取消初始化。")
		return nil
	}
	viewUsers, cancelled, err := askInput("viewer 角色 OS 用户 (可留空)", "多个用户名用英文逗号分隔，可留空", "例如: view，可留空", strings.Join(cfg.OSRoleMapping.Viewer.Users, ","), nil)
	if err != nil {
		return err
	}
	if cancelled {
		fmt.Println("已取消初始化。")
		return nil
	}
	cfg.OSRoleMapping.Admin.Users = splitCSVNonEmpty(adminUsers)
	cfg.OSRoleMapping.Operator.Users = splitCSVNonEmpty(opUsers)
	cfg.OSRoleMapping.Viewer.Users = splitCSVNonEmpty(viewUsers)

	// Step 4: Optional Vault reveal passphrase
	fmt.Println("\n[4/8] Vault 密码安全门禁设置:")
	var revealPass string
	enableReveal, cancelled, err := askConfirm("是否启用「Vault 密码安全门禁」?", "仅 DBA 持有；prod 默认保护明文查看/密钥变更/远端变更/删库策略，test 默认保护明文查看", false)
	if err != nil {
		return err
	}
	if cancelled {
		fmt.Println("已取消初始化。")
		return nil
	}
	if enableReveal {
		for {
			p1, cancelled, err := askPassword("设置 Vault 密码", "按 Esc 取消初始化")
			if err != nil {
				return err
			}
			if cancelled {
				fmt.Println("已取消初始化。")
				return nil
			}
			p2, cancelled, err := askPassword("再次确认 Vault 密码", "请保持两次输入一致；Esc 取消")
			if err != nil {
				return err
			}
			if cancelled {
				fmt.Println("已取消初始化。")
				return nil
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
		if envName == config.EnvProd {
			fmt.Println("  ✓ prod 默认开启全部 4 组门禁（明文暴露 / 密钥凭据 / 远端变更 / 删库策略），后续可通过 obx secret policy 调整")
		} else {
			fmt.Println("  ✓ test 默认开启「明文暴露」门禁，后续可通过 obx secret policy 随时调整")
		}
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
		customOBC, cancelled, err := askInput("未在 PATH 找到 obclient，请输入安装目录", "可选，直接回车跳过", "例如: /usr/local/obclient，可留空", "", nil)
		if err == nil && !cancelled && customOBC != "" {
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
	setupOCP, cancelled, err := askConfirm("是否立即接入 OCP 4.x 并同步集群清单?", "可稍后执行 obx ocp add 重新配置", true)
	if err == nil && !cancelled && setupOCP {
		cli := client.New(cfg.Daemon.SocketPath)
		if err := interactiveOCPSetupAndSync(context.Background(), cli); err != nil && !errors.Is(err, tui.ErrCancelled) {
			fmt.Printf("  ! OCP 接入提示: %v\n  可稍后随时执行 obx ocp add 重新配置。\n", err)
		}
	}

	if hideOK, hideHint := transfer.CheckProcHidePID(); !hideOK {
		fmt.Printf("  [!] 安全提示: %s\n", hideHint)
	}
	fmt.Println("\n🎉 初始化全部完成！直接输入 `obx` 即可打开轻量运维工作台。")
	return nil
}

func interactiveOCPSetupAndSync(ctx context.Context, cli *client.Client) error {
	ocpName, cancelled, err := askInput("输入 OCP 数据源名称", "", "例如: default-ocp", "default-ocp", validateNonEmpty("OCP 数据源名称"))
	if err != nil {
		return err
	}
	if cancelled {
		return tui.ErrCancelled
	}
	endpoint, cancelled, err := askInput("输入 OCP 访问地址", "例如 http://10.0.0.10:8080", "http://10.0.0.10:8080", "", validateNonEmpty("OCP 访问地址"))
	if err != nil {
		return err
	}
	if cancelled {
		return tui.ErrCancelled
	}
	authSel, err := tui.SelectOne("选择 OCP 鉴权方式", "", []tui.Option{
		{ID: "ak_sk", Label: "AK/SK 签名鉴权 (推荐)", Detail: "使用 AccessKey 与 SecretKey"},
		{ID: "basic", Label: "HTTP Basic 账号密码", Detail: "使用 OCP 平台用户名与密码"},
	}, false)
	if err != nil {
		return err
	}
	if authSel == nil {
		return tui.ErrCancelled
	}
	authType := authSel.ID
	akTitle := "输入 AccessKey (AK)"
	skTitle := "输入 SecretKey (SK)"
	if authType == "basic" {
		akTitle = "输入 OCP 用户名"
		skTitle = "输入 OCP 密码"
	}
	akOrUser, cancelled, err := askInput(akTitle, "", "必填，Esc 取消", "", validateNonEmpty("账号/AK"))
	if err != nil {
		return err
	}
	if cancelled {
		return tui.ErrCancelled
	}
	skOrPass, cancelled, err := askPassword(skTitle, "必填，Esc 取消")
	if err != nil {
		return err
	}
	if cancelled {
		return tui.ErrCancelled
	}
	insecureTLS := false
	if strings.HasPrefix(strings.ToLower(endpoint), "https://") {
		yes, cancelled, cerr := askConfirm("是否跳过 HTTPS 证书校验?", "使用自签证书时建议开启", true)
		if cerr != nil {
			return cerr
		}
		if cancelled {
			return tui.ErrCancelled
		}
		insecureTLS = yes
	}

	fmt.Println("  正在校验 OCP 连通性...")
	if err := execWithVaultGuard(ctx, "保存 OCP 数据源 "+ocpName, func(gctx context.Context) error {
		return cli.UpsertOCPSource(gctx, protocol.OCPSourceUpsertReq{
			Name:        ocpName,
			Endpoint:    endpoint,
			AuthType:    authType,
			AKOrUser:    akOrUser,
			SKOrPass:    skOrPass,
			InsecureTLS: insecureTLS,
		})
	}); err != nil {
		return err
	}
	skOrPass = ""
	fmt.Printf("  ✓ OCP 数据源 %s 已验证并加密保存\n", ocpName)

	addAdmin, cancelled, err := askConfirm("是否现在配置独立的管理/建租户凭证?", "仅在发起建租户时需要；也可稍后在 obx ocp 编辑菜单补配", false)
	if err != nil {
		return err
	}
	if !cancelled && addAdmin {
		aType, aAK, aSK, aCancelled, aErr := promptOCPCredentialFields("管理（建租户）", "ak_sk", "", false)
		if aErr != nil {
			return aErr
		}
		if !aCancelled {
			if err := updateOCPSourceWithSkipPrompt(ctx, cli, ocpName, "配置 OCP 管理凭证 "+ocpName, protocol.OCPSourceUpdateReq{
				AdminAuthType: &aType,
				AdminAKOrUser: &aAK,
				AdminSKOrPass: &aSK,
			}); err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "  ⚠ 配置管理凭证未完成: %v（可稍后通过 obx ocp edit %s 补配）\n", err, ocpName)
			} else if err == nil {
				fmt.Printf("  ✓ OCP [%s] 管理凭证已保存\n", ocpName)
			}
			aSK = ""
		}
	}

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
		yes, cancelled, cerr := askConfirm("是否立即为已同步的集群批量纳管 sys 租户密码?", "供 DBA 免密直连及老版本导数使用", true)
		if cerr == nil && !cancelled && yes {
			if perr := interactiveProbeClusterSys(ctx, cli, resp.Clusters, "root", ""); perr != nil && !errors.Is(perr, tui.ErrCancelled) {
				fmt.Printf("  ! sys 密码探测提示: %v\n", perr)
			}
		}
	}
	fmt.Println("  提示: 接下来可直接执行 obx onboard scan --cluster <集群名> 拉取业务租户，或 obx cluster set-sys <集群名> 单独补录 sys 密码")
	return nil
}

func interactiveProbeClusterSys(ctx context.Context, cli *client.Client, clusterNames []string, sysUser, sysROUser string) error {
	if sysUser == "" {
		sysUser = "root"
	}
	adminRaw, err := promptHidden(fmt.Sprintf("  输入 %s@sys 候选密码池 (多个用逗号分隔，仅存内存，回车跳过): ", sysUser))
	if err != nil {
		return err
	}
	adminPool := splitCSVNonEmpty(adminRaw)

	if sysROUser == "" {
		roU, cancelled, ierr := askInput("可选：sys 租户自定义只读账号名", "如 view，直接回车跳过", "如 view，回车跳过", "", nil)
		if ierr != nil {
			return ierr
		}
		if cancelled {
			return tui.ErrCancelled
		}
		sysROUser = roU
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
