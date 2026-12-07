package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"regexp"
	"time"

	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
)

const (
	defaultRecoveryWindow = 15 * time.Minute
	maximumRecoveryWindow = time.Hour
)

var operatorIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,254}$`)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "recovery-admin:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: recovery-admin activate [--duration 15m] [--operator ID] | deactivate [--operator ID]")
	}
	command := args[0]
	flags := flag.NewFlagSet("recovery-admin "+command, flag.ContinueOnError)
	window := flags.Duration("duration", defaultRecoveryWindow, "recovery activation window (maximum 1h)")
	operator := flags.String("operator", currentOperatorID(), "trusted operator identifier written to the audit record")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || !operatorIDPattern.MatchString(*operator) {
		return errors.New("provide valid flags and an operator identifier")
	}
	if command != "activate" && command != "deactivate" {
		return errors.New("command must be activate or deactivate")
	}
	if command == "activate" && (*window <= 0 || *window > maximumRecoveryWindow) {
		return errors.New("recovery duration must be greater than zero and no more than 1h")
	}
	if command == "deactivate" && flags.Lookup("duration").Value.String() != defaultRecoveryWindow.String() {
		return errors.New("--duration is only valid with activate")
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := postgres.NewPool(ctx, cfg.Database)
	if err != nil {
		return errors.New("configure PostgreSQL connection")
	}
	defer db.Close()
	auditStore, err := audit.NewPostgresStore(db)
	if err != nil {
		return err
	}
	store, err := identity.NewStore(db, auditStore)
	if err != nil {
		return err
	}
	var requestID [16]byte
	if _, err := rand.Read(requestID[:]); err != nil {
		return errors.New("generate recovery audit request identifier")
	}
	if command == "activate" {
		expires, err := store.ActivateLocalRecovery(ctx, *operator, *window, hex.EncodeToString(requestID[:]))
		if err != nil {
			return err
		}
		fmt.Printf("Local recovery is active until %s UTC. It expires automatically; change the bootstrap password and review the audit record.\n", expires.UTC().Format(time.RFC3339))
		return nil
	}
	if err := store.DeactivateLocalRecovery(ctx, *operator, hex.EncodeToString(requestID[:])); err != nil {
		return err
	}
	fmt.Println("Local recovery was deactivated and its sessions were revoked. Rotate the bootstrap password and review the audit record.")
	return nil
}

func currentOperatorID() string {
	entry, err := user.Current()
	if err != nil || entry == nil || !operatorIDPattern.MatchString(entry.Username) {
		return "operator-cli"
	}
	return entry.Username
}
