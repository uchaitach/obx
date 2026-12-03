package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"obtool/internal/auth"
	"obtool/internal/client"
	"obtool/internal/config"
	"obtool/internal/protocol"
	"obtool/internal/store"
	"obtool/internal/tui"
	"obtool/internal/vault"
)

func buildVaultPolicyCmd() *cobra.Command {
	policyCmd := &cobra.Command{
		Use:   "policy",
		Short: "管理 Vault 密码与 4 组高危操作门禁策略（支持在线热更新）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if flagNonInteractive || !isInteractiveTTY() {
				return cmd.Help()
			}
			ctx := context.Background()
			cli := newClient()
			prof, err := cli.SessionProfile(ctx)
			if err != nil {
				return err
			}
			if prof.Role != auth.RoleAdmin {
				return fmt.Errorf("权限不足: Vault 安全门禁策略仅限 admin 角色")
			}
			return runVaultPolicyMenu(ctx, cli)
		},
	}

	showCmd := &cobra.Command{
		Use:   "show",
		Short: "查看当前生效的 Vault 密码门禁策略",
		RunE: func(cmd *cobra.Command, args []string) error {
			pol, err := newClient().GetVaultPolicy(context.Background())
			if err != nil {
				return err
			}
			printVaultPolicy(pol)
			return nil
		},
	}

	enableCmd := &cobra.Command{
		Use:   "enable",
		Short: "启用或重新设置 Vault 密码门禁",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			newPass, err := promptNewVaultPassphraseFlow("设置新的 Vault 密码")
			if err != nil {
				return err
			}
			pol, err := callWithVaultGuard(ctx, "启用 Vault 安全门禁", func(gctx context.Context) (*protocol.VaultPolicyInfo, error) {
				return cli.UpdateVaultPolicy(gctx, protocol.VaultPolicyUpdateReq{
					Action:        "enable",
					NewPassphrase: newPass,
				})
			})
			newPass = ""
			if err != nil {
				return err
			}
			fmt.Println("✓ Vault 密码门禁已启用：")
			printVaultPolicy(pol)
			return nil
		},
	}

	disableCmd := &cobra.Command{
		Use:   "disable",
		Short: "关闭 Vault 密码门禁并清除当前口令（需验证旧口令）",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			if !flagNonInteractive && isInteractiveTTY() {
				yes, cancelled, cerr := askConfirm("确定关闭 Vault 密码门禁?", "关闭后高危操作将不再校验 Vault 独立密码", false)
				if cerr != nil {
					return cerr
				}
				if cancelled || !yes {
					return nil
				}
			}
			pol, err := callWithVaultGuard(ctx, "关闭 Vault 安全门禁", func(gctx context.Context) (*protocol.VaultPolicyInfo, error) {
				return cli.UpdateVaultPolicy(gctx, protocol.VaultPolicyUpdateReq{Action: "disable"})
			})
			if err != nil {
				return err
			}
			fmt.Println("✓ Vault 密码门禁已关闭：")
			printVaultPolicy(pol)
			return nil
		},
	}

	passwdCmd := &cobra.Command{
		Use:   "passwd",
		Short: "在线修改 Vault 密码（需验证当前旧密码）",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			newPass, err := promptNewVaultPassphraseFlow("设置新的 Vault 密码")
			if err != nil {
				return err
			}
			pol, err := callWithVaultGuard(ctx, "修改 Vault 密码", func(gctx context.Context) (*protocol.VaultPolicyInfo, error) {
				return cli.UpdateVaultPolicy(gctx, protocol.VaultPolicyUpdateReq{
					Action:        "change_passphrase",
					NewPassphrase: newPass,
				})
			})
			newPass = ""
			if err != nil {
				return err
			}
			fmt.Println("✓ Vault 密码已更新：")
			printVaultPolicy(pol)
			return nil
		},
	}

	var fReveal, fSecretMutate, fRemoteChange, fLocalAdmin, fReset bool
	var fBurnSeconds int
	setCmd := &cobra.Command{
		Use:   "set",
		Short: "在线更新 Vault 门禁开关或阅后即焚倒计时（开启门禁时修改需验证当前密码）",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			cli := newClient()
			f := cmd.Flags()
			if fReset {
				pol, err := callWithVaultGuard(ctx, "恢复 Vault 门禁默认策略", func(gctx context.Context) (*protocol.VaultPolicyInfo, error) {
					return cli.UpdateVaultPolicy(gctx, protocol.VaultPolicyUpdateReq{Action: "reset", ResetOverrides: true})
				})
				if err != nil {
					return err
				}
				fmt.Println("✓ 已恢复环境默认 Vault 门禁策略：")
				printVaultPolicy(pol)
				return nil
			}
			cur, err := cli.GetVaultPolicy(ctx)
			if err != nil {
				return err
			}
			req := protocol.VaultPolicyUpdateReq{Action: "update_guards"}
			guards := cur.Guards
			guardsChanged := false
			changed := false
			if f.Changed("reveal") {
				guards.Reveal = fReveal
				guardsChanged = true
				changed = true
			}
			if f.Changed("secret-mutate") {
				guards.SecretMutate = fSecretMutate
				guardsChanged = true
				changed = true
			}
			if f.Changed("remote-change") {
				guards.RemoteChange = fRemoteChange
				guardsChanged = true
				changed = true
			}
			if f.Changed("local-admin") {
				guards.LocalAdmin = fLocalAdmin
				guardsChanged = true
				changed = true
			}
			if guardsChanged {
				req.Guards = &guards
			}
			if f.Changed("burn-seconds") {
				req.RevealBurnSeconds = &fBurnSeconds
				changed = true
			}
			if !changed {
				return fmt.Errorf("请至少传入一项参数（--reveal / --secret-mutate / --remote-change / --local-admin / --burn-seconds / --reset）")
			}
			pol, err := callWithVaultGuard(ctx, "更新 Vault 安全策略", func(gctx context.Context) (*protocol.VaultPolicyInfo, error) {
				return cli.UpdateVaultPolicy(gctx, req)
			})
			if err != nil {
				return err
			}
			fmt.Println("✓ Vault 安全策略已更新并即时生效：")
			printVaultPolicy(pol)
			return nil
		},
	}
	setCmd.Flags().BoolVar(&fReveal, "reveal", true, "分组 1：明文密码暴露（secret reveal / 交付单）")
	setCmd.Flags().BoolVar(&fSecretMutate, "secret-mutate", true, "分组 2：密钥与凭据变更（key rotate / 预设 / 密码池 / 已有密码覆盖）")
	setCmd.Flags().BoolVar(&fRemoteChange, "remote-change", true, "分组 3：远端集群与租户变更（建租户 / 续跑 / 基线修复）")
	setCmd.Flags().BoolVar(&fLocalAdmin, "local-admin", true, "分组 4：本地资产删除与导数保护策略变更")
	setCmd.Flags().IntVar(&fBurnSeconds, "burn-seconds", 30, "查密阅后即焚倒计时秒数 (5~300)")
	setCmd.Flags().BoolVar(&fReset, "reset", false, "恢复当前环境默认策略（移除在线覆写）")

	policyCmd.AddCommand(showCmd, enableCmd, disableCmd, passwdCmd, setCmd)
	return policyCmd
}

func buildResetPassphraseCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "reset-passphrase",
		Short: "本机停服应急重置或清除 Vault 密码（需先停止 obxd 并具备主密钥权限）",
		RunE: func(cmd *cobra.Command, args []string) error {
			if flagNonInteractive || !isInteractiveTTY() {
				return fmt.Errorf("离线应急重置必须在交互终端执行，防止无交互绕过安全确认")
			}
			return runOfflineVaultPassphraseResetInteractive(flagConfigPath, getSocketPath())
		},
	}
}

func promptNewVaultPassphraseFlow(title string) (string, error) {
	if flagPassphraseStdin {
		return "", fmt.Errorf("设置或修改 Vault 新密码时请在交互终端输入（--passphrase-stdin 仅用于传入当前验证口令）")
	}
	if flagNonInteractive || !isInteractiveTTY() {
		return "", fmt.Errorf("设置或修改 Vault 新密码必须在交互终端输入")
	}
	for {
		p1, cancelled, err := askPassword(title, "按 Esc 取消")
		if err != nil {
			return "", err
		}
		if cancelled {
			return "", tui.ErrCancelled
		}
		if p1 == "" {
			fmt.Println("口令不能为空，请重新输入。")
			continue
		}
		p2, cancelled, err := askPassword("再次确认新的 Vault 密码", "请保持两次输入一致；Esc 取消")
		if err != nil {
			return "", err
		}
		if cancelled {
			return "", tui.ErrCancelled
		}
		if p1 != p2 {
			fmt.Println("两次输入不一致，请重试。")
			continue
		}
		return p1, nil
	}
}

func formatGuardStatus(on bool) string {
	if on {
		return "已开启 [保护中]"
	}
	return "已关闭"
}

func printVaultPolicy(pol *protocol.VaultPolicyInfo) {
	if pol == nil {
		return
	}
	state := "未启用"
	if pol.Enabled {
		state = "已启用"
	} else if pol.HasPassphrase {
		state = "已暂停（存在已设口令）"
	}
	src := "环境内置默认"
	if pol.HasOverrides {
		src = "在线热配置 (SQLite 覆写)"
		if pol.UpdatedAt != "" {
			src += " · 更新于 " + formatLocalTimestampStr(pol.UpdatedAt, "2006-01-02 15:04:05")
		}
	}
	fmt.Printf("  门禁总开关       : %s\n", state)
	fmt.Printf("  策略来源         : %s\n", src)
	fmt.Printf("  阅后即焚倒计时   : %d 秒\n", pol.RevealBurnSeconds)
	fmt.Printf("  分组1 明文暴露   : %s\n", formatGuardStatus(pol.Guards.Reveal))
	fmt.Printf("  分组2 密钥凭据   : %s\n", formatGuardStatus(pol.Guards.SecretMutate))
	fmt.Printf("  分组3 远端变更   : %s\n", formatGuardStatus(pol.Guards.RemoteChange))
	fmt.Printf("  分组4 删库策略   : %s\n", formatGuardStatus(pol.Guards.LocalAdmin))
}

func runVaultPolicyMenu(ctx context.Context, cli *client.Client) error {
	for {
		pol, err := cli.GetVaultPolicy(ctx)
		if err != nil {
			return err
		}
		state := "未启用"
		if pol.Enabled {
			state = "已启用"
		}
		subtitle := fmt.Sprintf("当前状态: %s | 调整策略或启停门禁需验证当前 Vault 密码（Esc 返回）", state)

		var opts []tui.Option
		if pol.Enabled {
			opts = append(opts,
				tui.Option{ID: "toggle_reveal", Label: "明文密码暴露门禁: " + formatGuardStatus(pol.Guards.Reveal), Detail: "单账号解密 (secret reveal)、重打或查看含业务密码的安全交付单"},
				tui.Option{ID: "toggle_secret", Label: "密钥与凭据变更门禁: " + formatGuardStatus(pol.Guards.SecretMutate), Detail: "key rotate、预设密码、探测密码池及已有密码的覆盖清空"},
				tui.Option{ID: "toggle_remote", Label: "远端集群与租户变更门禁: " + formatGuardStatus(pol.Guards.RemoteChange), Detail: "标准化建租户、断点续跑及基线一键修复 (baseline fix)"},
				tui.Option{ID: "toggle_local", Label: "本地资产删除与策略变更门禁: " + formatGuardStatus(pol.Guards.LocalAdmin), Detail: "下线集群/租户/OCP 数据源，以及修改或重置导数保护策略"},
				tui.Option{ID: "set_burn", Label: fmt.Sprintf("调整查密阅后即焚倒计时: %d 秒", pol.RevealBurnSeconds), Detail: "控制 obx secret reveal 终端展示明文密码的自动清屏时间 (5~300 秒)"},
				tui.Option{ID: "passwd", Label: "修改 Vault 密码", Detail: "验证当前密码后更新为新密码"},
				tui.Option{ID: "reset", Label: "恢复当前环境默认分组与倒计时", Detail: "prod 默认全开四组，test 默认仅开明文暴露，倒计时恢复 30 秒"},
				tui.Option{ID: "disable", Label: "关闭 Vault 密码门禁", Detail: "验证当前密码后关闭门禁并清除口令"},
			)
		} else {
			opts = append(opts,
				tui.Option{ID: "enable", Label: "启用并设置 Vault 密码门禁", Detail: "设置独立口令并立即激活高危操作保护"},
				tui.Option{ID: "set_burn", Label: fmt.Sprintf("调整查密阅后即焚倒计时: %d 秒", pol.RevealBurnSeconds), Detail: "控制 obx secret reveal 终端展示明文密码的自动清屏时间 (5~300 秒)"},
			)
		}

		sel, err := tui.SelectOne("Vault 安全门禁策略 (obx secret policy)", subtitle, opts, false)
		if err != nil {
			return err
		}
		if sel == nil {
			return nil
		}

		switch sel.ID {
		case "enable":
			newPass, err := promptNewVaultPassphraseFlow("设置新的 Vault 密码")
			if err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
					pauseBeforeMenu()
				}
				continue
			}
			_, err = callWithVaultGuard(ctx, "启用 Vault 安全门禁", func(gctx context.Context) (*protocol.VaultPolicyInfo, error) {
				return cli.UpdateVaultPolicy(gctx, protocol.VaultPolicyUpdateReq{
					Action:        "enable",
					NewPassphrase: newPass,
				})
			})
			newPass = ""
			if err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "启用失败: %v\n", err)
				pauseBeforeMenu()
			} else if err == nil {
				fmt.Println("✓ Vault 密码门禁已启用")
				pauseBeforeMenu()
			}

		case "passwd":
			newPass, err := promptNewVaultPassphraseFlow("输入新的 Vault 密码")
			if err != nil {
				if !errors.Is(err, tui.ErrCancelled) {
					fmt.Fprintf(os.Stderr, "操作失败: %v\n", err)
					pauseBeforeMenu()
				}
				continue
			}
			_, err = callWithVaultGuard(ctx, "修改 Vault 密码", func(gctx context.Context) (*protocol.VaultPolicyInfo, error) {
				return cli.UpdateVaultPolicy(gctx, protocol.VaultPolicyUpdateReq{
					Action:        "change_passphrase",
					NewPassphrase: newPass,
				})
			})
			newPass = ""
			if err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "修改失败: %v\n", err)
				pauseBeforeMenu()
			} else if err == nil {
				fmt.Println("✓ Vault 密码已修改")
				pauseBeforeMenu()
			}

		case "disable":
			yes, cancelled, cerr := askConfirm("确定关闭 Vault 密码门禁?", "关闭后 4 个高危分组操作将不再校验 Vault 密码", false)
			if cerr != nil || cancelled || !yes {
				continue
			}
			_, err := callWithVaultGuard(ctx, "关闭 Vault 安全门禁", func(gctx context.Context) (*protocol.VaultPolicyInfo, error) {
				return cli.UpdateVaultPolicy(gctx, protocol.VaultPolicyUpdateReq{Action: "disable"})
			})
			if err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "关闭失败: %v\n", err)
				pauseBeforeMenu()
			} else if err == nil {
				fmt.Println("✓ Vault 密码门禁已关闭")
				pauseBeforeMenu()
			}

		case "reset":
			yes, cancelled, cerr := askConfirm("恢复当前环境默认分组策略?", "将移除自定义分组覆写并即时生效", false)
			if cerr != nil || cancelled || !yes {
				continue
			}
			_, err := callWithVaultGuard(ctx, "恢复 Vault 默认门禁策略", func(gctx context.Context) (*protocol.VaultPolicyInfo, error) {
				return cli.UpdateVaultPolicy(gctx, protocol.VaultPolicyUpdateReq{Action: "reset", ResetOverrides: true})
			})
			if err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "恢复失败: %v\n", err)
				pauseBeforeMenu()
			} else if err == nil {
				fmt.Println("✓ 已恢复当前环境默认门禁分组")
				pauseBeforeMenu()
			}

		case "set_burn":
			val, back, err := askInput(
				"设置查密阅后即焚倒计时（秒）",
				"允许范围 5 ~ 300 秒",
				"30",
				strconv.Itoa(pol.RevealBurnSeconds),
				func(raw string) error {
					n, perr := strconv.Atoi(strings.TrimSpace(raw))
					if perr != nil || n < 5 || n > 300 {
						return fmt.Errorf("请输入 5 ~ 300 之间的整数")
					}
					return nil
				},
			)
			if err != nil {
				return err
			}
			if !back {
				sec, _ := strconv.Atoi(strings.TrimSpace(val))
				_, err = callWithVaultGuard(ctx, "调整查密阅后即焚倒计时", func(gctx context.Context) (*protocol.VaultPolicyInfo, error) {
					return cli.UpdateVaultPolicy(gctx, protocol.VaultPolicyUpdateReq{
						Action:            "update_guards",
						RevealBurnSeconds: &sec,
					})
				})
				if err != nil && !errors.Is(err, tui.ErrCancelled) {
					fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
					pauseBeforeMenu()
				}
			}

		case "toggle_reveal", "toggle_secret", "toggle_remote", "toggle_local":
			guards := pol.Guards
			switch sel.ID {
			case "toggle_reveal":
				guards.Reveal = !guards.Reveal
			case "toggle_secret":
				guards.SecretMutate = !guards.SecretMutate
			case "toggle_remote":
				guards.RemoteChange = !guards.RemoteChange
			case "toggle_local":
				guards.LocalAdmin = !guards.LocalAdmin
			}
			_, err := callWithVaultGuard(ctx, "修改 Vault 门禁分组开关", func(gctx context.Context) (*protocol.VaultPolicyInfo, error) {
				return cli.UpdateVaultPolicy(gctx, protocol.VaultPolicyUpdateReq{
					Action: "update_guards",
					Guards: &guards,
				})
			})
			if err != nil && !errors.Is(err, tui.ErrCancelled) {
				fmt.Fprintf(os.Stderr, "更新失败: %v\n", err)
				pauseBeforeMenu()
			}
		}
	}
}

type offlineResetAction struct {
	Mode          string // "reset" | "clear"
	NewPassphrase string
}

func checkDaemonStopped(sockPath string) error {
	if sockPath == "" {
		return nil
	}
	conn, err := net.DialTimeout("unix", sockPath, 800*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("检测到 obxd 正在运行 (%s)，离线重置 Vault 密码前必须先停止 obxd 服务", sockPath)
	}
	return nil
}

func runOfflineVaultPassphraseResetInteractive(cfgPath, sockOverride string) error {
	modeSel, err := tui.SelectOne(
		"本机停服应急重置 Vault 密码",
		"仅在忘记 Vault 密码且已停止 obxd 服务时使用（Esc 取消）",
		[]tui.Option{
			{ID: "reset", Label: "重设为新的 Vault 密码", Detail: "保留当前 4 组门禁配置，覆盖为新口令"},
			{ID: "clear", Label: "清除 Vault 密码并关闭门禁", Detail: "清空口令哈希并暂停门禁，重启后可重新启用"},
		},
		false,
	)
	if err != nil {
		return err
	}
	if modeSel == nil {
		return nil
	}

	act := offlineResetAction{Mode: modeSel.ID}
	if modeSel.ID == "reset" {
		p, err := promptNewVaultPassphraseFlow("输入新的 Vault 密码")
		if err != nil {
			return err
		}
		act.NewPassphrase = p
	}

	if !confirmTypedName("即将离线修改本地 SQLite 中的 Vault 密码策略并记录高危审计日志。", "RESET") {
		return nil
	}

	return runOfflineVaultPassphraseReset(cfgPath, sockOverride, act)
}

func runOfflineVaultPassphraseReset(cfgPath, sockOverride string, act offlineResetAction) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	sockPath := cfg.Daemon.SocketPath
	if sockOverride != "" {
		sockPath = sockOverride
	}
	if err := checkDaemonStopped(sockPath); err != nil {
		return err
	}

	// 校验当前操作者具备 master.key 与 obx.db 的主机文件系统权限
	mkFile, err := os.Open(cfg.Daemon.MasterKeyPath)
	if err != nil {
		return fmt.Errorf("无法读取主密钥 %s（请以具备 root/主密钥权限的用户执行）: %w", cfg.Daemon.MasterKeyPath, err)
	}
	_ = mkFile.Close()

	dbFile, err := os.OpenFile(cfg.Daemon.DBPath, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("无法读写数据库 %s: %w", cfg.Daemon.DBPath, err)
	}
	_ = dbFile.Close()

	st, err := store.Open(cfg.Daemon.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	switch act.Mode {
	case "reset":
		hash, err := vault.HashPassphrase(act.NewPassphrase)
		act.NewPassphrase = ""
		if err != nil {
			return err
		}
		if err := st.SetMeta(store.MetaKeyRevealPassphraseHash, hash); err != nil {
			return err
		}
		ov, _, _ := st.GetVaultPolicyOverride()
		if ov != nil && ov.Enabled != nil && !*ov.Enabled {
			en := true
			ov.Enabled = &en
			if err := st.SaveVaultPolicyOverride(*ov); err != nil {
				return err
			}
		}
	case "clear":
		if err := st.DeleteMeta(store.MetaKeyRevealPassphraseHash); err != nil {
			return err
		}
		ov, _, _ := st.GetVaultPolicyOverride()
		if ov == nil {
			ov = &store.VaultPolicyOverride{}
		}
		en := false
		ov.Enabled = &en
		if err := st.SaveVaultPolicyOverride(*ov); err != nil {
			return err
		}
	default:
		return fmt.Errorf("未知重置模式: %s", act.Mode)
	}

	var osUID uint32
	osUser := "unknown"
	if u, uerr := user.Current(); uerr == nil {
		osUser = u.Username
		if uidNum, perr := strconv.ParseUint(u.Uid, 10, 32); perr == nil {
			osUID = uint32(uidNum)
		}
	}
	_ = st.InsertAuditLog(protocol.AuditLogEntry{
		OSUID:      osUID,
		OSUser:     osUser,
		Role:       string(auth.RoleAdmin),
		Action:     "vault.passphrase.reset",
		DetailJSON: fmt.Sprintf(`{"mode":%q,"offline":true}`, act.Mode),
		Result:     "success",
	})

	if act.Mode == "reset" {
		fmt.Println("✓ 已离线重设 Vault 密码并记录审计日志。请启动 obxd 服务使其生效。")
	} else {
		fmt.Println("✓ 已离线清除 Vault 密码并关闭门禁，审计日志已记录。请启动 obxd 服务使其生效。")
	}
	return nil
}
