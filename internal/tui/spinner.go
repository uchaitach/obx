package tui

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// RunWithSpinner executes fn while displaying a single-line animated spinner and elapsed timer on stderr.
// In --ui shell mode or non-TTY environments it degrades cleanly to a single static line.
func RunWithSpinner(ctx context.Context, label string, fn func(context.Context) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	interactive := !IsShellMode() && term.IsTerminal(int(os.Stderr.Fd()))
	return runWithSpinnerTo(ctx, os.Stderr, interactive, 120*time.Millisecond, label, fn)
}

func runWithSpinnerTo(ctx context.Context, w io.Writer, interactive bool, interval time.Duration, label string, fn func(context.Context) error) error {
	if w == nil {
		w = os.Stderr
	}
	if !interactive {
		fmt.Fprintf(w, "● %s...\n", label)
		return fn(ctx)
	}
	if interval <= 0 {
		interval = 120 * time.Millisecond
	}

	done := make(chan struct{})
	stopped := make(chan struct{})
	start := time.Now()

	go func() {
		defer close(stopped)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		idx := 0
		render := func() {
			elapsed := time.Since(start).Seconds()
			frame := RenderTone(ToneInfo, spinnerFrames[idx%len(spinnerFrames)])
			fmt.Fprintf(w, "\r\033[2K%s %s %s", frame, label, RenderTone(ToneMuted, fmt.Sprintf("(%.1fs)", elapsed)))
			idx++
		}
		render()
		for {
			select {
			case <-done:
				fmt.Fprint(w, "\r\033[2K")
				return
			case <-ctx.Done():
				fmt.Fprint(w, "\r\033[2K")
				return
			case <-ticker.C:
				render()
			}
		}
	}()

	err := fn(ctx)
	close(done)
	<-stopped
	return err
}
