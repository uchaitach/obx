package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
)

// obuds is a tiny zero-dependency HTTP-over-UDS helper used by devlab/e2e.sh.
func main() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr, "usage: obuds <METHOD> <PATH> [JSON_BODY]\n")
		os.Exit(2)
	}
	method := strings.ToUpper(os.Args[1])
	path := os.Args[2]
	var body io.Reader
	if len(os.Args) >= 4 {
		body = bytes.NewBufferString(os.Args[3])
	}
	sock := os.Getenv("OBX_SOCKET")
	if sock == "" {
		sock = "/run/obx/obxd.sock"
	}
	cli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
	req, err := http.NewRequest(method, "http://obxd"+path, body)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cli.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	fmt.Print(string(raw))
	if resp.StatusCode >= 400 {
		os.Exit(1)
	}
}
