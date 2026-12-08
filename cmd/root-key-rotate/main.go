package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	keyDir := flag.String("key-dir", "", "override root key directory for local provider")
	operator := flag.String("operator", "", "operator identity to record in the audit event")
	jobID := flag.String("job", "", "read status for a root rotation job instead of starting one")
	flag.Parse()
	if flag.NArg() != 0 || (*jobID == "" && *operator == "") {
		return errors.New("usage: root-key-rotate --operator OPERATOR_ID [--key-dir DIR] or --job JOB_ID [--key-dir DIR]")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if *keyDir != "" {
		if cfg.RootKeyProvider != "" && !strings.EqualFold(cfg.RootKeyProvider, "local") {
			return errors.New("--key-dir can only be used with ROOT_KEY_PROVIDER=local")
		}
		cfg.RootKeyDir = *keyDir
	}
	root, closeRoot, err := keyprovider.LoadConfigured(context.Background(), cfg)
	if err != nil {
		return err
	}
	defer closeRoot()
	ctx := context.Background()
	db, err := postgres.NewPool(ctx, cfg.Database)
	if err != nil {
		return errors.New("connect to Rivergate PostgreSQL")
	}
	defer db.Close()
	auditStore, err := audit.NewPostgresStore(db)
	if err != nil {
		return errors.New("configure durable audit store")
	}
	service, err := keymanagement.NewService(db, root, auditStore)
	if err != nil {
		return err
	}
	if *jobID != "" {
		if *operator != "" {
			return errors.New("--operator is only used when starting a rotation")
		}
		job, err := service.GetHierarchyRotation(ctx, "root", "", *jobID)
		if err != nil {
			return errors.New("read root rotation status")
		}
		fmt.Printf("Root key rewrap job %s: %s (%d/%d records)\n", job.ID, job.Status, job.Processed, job.Total)
		return nil
	}
	if *operator == "" {
		return errors.New("--operator is required when starting a root rotation")
	}
	var requestBytes [16]byte
	if _, err := rand.Read(requestBytes[:]); err != nil {
		return errors.New("generate root rotation request ID")
	}
	job, err := service.StartRootKeyRotation(ctx, keymanagement.Actor{
		Type: "operator", ID: *operator, RequestID: "root-rotation-" + hex.EncodeToString(requestBytes[:]),
	})
	if err != nil {
		return err
	}
	fmt.Printf("Root key rewrap job %s accepted for target root version %d (%s); keep prior root backups until recovery and backup retention requirements are met.\n",
		job.ID, job.ToKeyVersion, job.Status)
	return nil
}
