package tui

import (
	"encoding/base64"
	"errors"
	"io"
	"os"

	"golang.org/x/term"
)

// ClipboardSoftLimitBytes is a conservative raw UTF-8 payload threshold (~70 KB raw / ~93 KB base64)
// above which some terminal emulators may truncate OSC 52 clipboard payloads.
const ClipboardSoftLimitBytes = 70000

// FormatOSC52 builds a standard OSC 52 escape sequence for writing UTF-8 text
// directly to the user's local clipboard over SSH / TTY without external tools.
func FormatOSC52(text string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(text))
	return "\x1b]52;c;" + encoded + "\x07"
}

// CopyToClipboard writes text to the controlling terminal clipboard via OSC 52.
// When w is nil, it targets os.Stderr (or os.Stdout if stderr is not a TTY).
func CopyToClipboard(w io.Writer, text string) error {
	if text == "" {
		return errors.New("复制内容为空")
	}
	if w == nil {
		if term.IsTerminal(int(os.Stderr.Fd())) {
			w = os.Stderr
		} else if term.IsTerminal(int(os.Stdout.Fd())) {
			w = os.Stdout
		} else {
			w = os.Stderr
		}
	}
	_, err := io.WriteString(w, FormatOSC52(text))
	return err
}
