package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"obtool/internal/client"
	"obtool/internal/protocol"
	"obtool/internal/tui"
)

var (
	stdinPassOnce sync.Once
	stdinPassVal  string
	stdinPassErr  error
)

func readPassphraseFromReader(r io.Reader) (string, error) {
	br := bufio.NewReader(r)
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("读取 Vault 密码失败: %w", err)
	}
	pass := strings.TrimRight(line, "\r\n")
	if pass == "" {
		return "", fmt.Errorf("标准输入未提供有效的 Vault 密码")
	}
	return pass, nil
}

func readVaultPassphraseStdin() (string, error) {
	stdinPassOnce.Do(func() {
		stdinPassVal, stdinPassErr = readPassphraseFromReader(os.Stdin)
	})
	return stdinPassVal, stdinPassErr
}

// callWithVaultGuard 统一封装受 Vault 安全门禁保护的客户端调用：
// - 指定 --passphrase-stdin 时直接读取标准输入附着请求头；
// - 否则先发起请求，收到 vault_passphrase_required 后在交互终端弹出密码输入框并重试一次。
func callWithVaultGuard[T any](ctx context.Context, actionLabel string, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if flagPassphraseStdin {
		pass, err := readVaultPassphraseStdin()
		if err != nil {
			return zero, err
		}
		return fn(client.WithVaultPassphrase(ctx, pass))
	}

	res, err := fn(ctx)
	if err == nil || !client.IsVaultPassphraseRequired(err) {
		return res, err
	}

	if flagNonInteractive || !isInteractiveTTY() {
		return zero, fmt.Errorf("已启用 Vault 安全门禁（%s），请在交互终端执行或通过 --passphrase-stdin 传入 Vault 密码", actionLabel)
	}

	pass, cancelled, perr := askPassword("需要验证 Vault 密码", actionLabel)
	if perr != nil {
		return zero, perr
	}
	if cancelled {
		return zero, tui.ErrCancelled
	}
	if pass == "" {
		return zero, fmt.Errorf("Vault 密码不能为空")
	}
	defer func() { pass = "" }()

	return fn(client.WithVaultPassphrase(ctx, pass))
}

func execWithVaultGuard(ctx context.Context, actionLabel string, fn func(context.Context) error) error {
	_, err := callWithVaultGuard(ctx, actionLabel, func(gctx context.Context) (struct{}, error) {
		return struct{}{}, fn(gctx)
	})
	return err
}

func promptConfirmProvisionSecurityHandoff(ctx context.Context, cli *client.Client, resp *protocol.ProvisionExecResp) {
	if resp == nil || resp.Handoff == nil || !resp.Handoff.SecurityTextRedacted {
		return
	}
	devAlreadyPrinted := resp.Handoff.DevText != ""
	docName := "安全交付单"
	if !devAlreadyPrinted {
		docName = "交付单"
	}
	fmt.Printf("\n[!] 已开启 Vault 明文密码保护，含业务账号密码的%s已自动隐藏。\n", docName)
	if flagNonInteractive || !isInteractiveTTY() {
		fmt.Printf("提示: 稍后可通过「历史部署记录与重打交付单」验证 Vault 密码后查看%s。\n", docName)
		return
	}
	yes, cancelled, err := askConfirm("是否立即验证 Vault 密码并查看"+docName+"?", "也可稍后在历史部署记录中随时查看", true)
	if err != nil || cancelled || !yes {
		fmt.Printf("已跳过%s展示，稍后可在「历史部署记录与重打交付单」中提取。\n", docName)
		return
	}
	ho, err := callWithVaultGuard(ctx, "查看新建租户"+docName, func(gctx context.Context) (*protocol.ProvisionHandoffResp, error) {
		return cli.RenderProvisionHandoff(gctx, resp.Job.ID, protocol.ProvisionHandoffReq{
			IncludeROPass: true,
		})
	})
	if err != nil {
		if !errors.Is(err, tui.ErrCancelled) {
			fmt.Fprintf(os.Stderr, "获取%s失败: %v\n", docName, err)
		}
		return
	}
	if ho.SecurityText != "" {
		fmt.Println()
		fmt.Println(ho.SecurityText)
	}
	if !devAlreadyPrinted && ho.DevText != "" {
		fmt.Println()
		fmt.Println(ho.DevText)
	}
}
