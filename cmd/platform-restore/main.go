package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/recovery"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "platform standalone restore failed:", err)
		os.Exit(1)
	}
}

func run() error {
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: rivergate-platform-restore <32-character-backup-id>")
		fmt.Fprintln(flag.CommandLine.Output(), "Restores an authenticated backup into PLATFORM_RESTORE_DATABASE, which must be empty and isolated.")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		return errors.New("one backup ID is required")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 6*time.Hour)
	defer cancel()
	report, err := recovery.RestoreStandalone(ctx, cfg, flag.Arg(0), "")
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return errors.New("encode restore result")
	}
	fmt.Println(string(encoded))
	return nil
}
