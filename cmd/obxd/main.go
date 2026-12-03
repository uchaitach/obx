package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"obtool/internal/config"
	"obtool/internal/daemon"
	"obtool/internal/store"
	"obtool/internal/vault"
	"obtool/internal/version"
)

func main() {
	cfgPath := flag.String("config", config.DefaultConfigPath, "path to obx config.yaml")
	showVersion := flag.Bool("version", false, "print version information and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("obxd %s\n", version.Full())
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("load config failed: %v", err)
	}

	v, err := vault.LoadMasterKey(cfg.Daemon.MasterKeyPath)
	if err != nil {
		log.Fatalf("load master key failed: %v", err)
	}
	defer v.Close()

	st, err := store.Open(cfg.Daemon.DBPath)
	if err != nil {
		log.Fatalf("open store failed: %v", err)
	}
	defer st.Close()

	migWarnings, err := daemon.MigrateLegacyConfigToMetaKV(cfg, st)
	for _, w := range migWarnings {
		log.Printf("WARN: %s", w)
	}
	if err != nil {
		log.Fatalf("migrate legacy config failed: %v", err)
	}

	srv := daemon.NewServer(cfg, st, v)

	errCh := make(chan error, 1)
	go func() {
		log.Printf("obxd started (version=%s, env=%s, socket=%s)", version.Full(), cfg.Env, cfg.Daemon.SocketPath)
		errCh <- srv.Start()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("shutdown error: %v", err)
		}
	case err := <-errCh:
		if err != nil {
			fmt.Fprintf(os.Stderr, "obxd error: %v\n", err)
			os.Exit(1)
		}
	}
}
