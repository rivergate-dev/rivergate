package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "bootstrap-admin:", err)
		os.Exit(1)
	}
}

func run() error {
	output := flag.String("output", "", "owner-only file for the initial administrator credentials")
	flag.Parse()
	if *output == "" || flag.NArg() != 0 {
		return errors.New("provide --output for the owner-only initial credential file")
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
	material := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, material); err != nil {
		return errors.New("generate initial administrator password")
	}
	password := base64.RawURLEncoding.EncodeToString(material)
	clear(material)
	hash, err := identity.HashPassword(ctx, password)
	if err != nil {
		return errors.New("hash initial administrator password")
	}
	encoded := []byte("username=admin\npassword=" + password + "\n")
	defer clear(encoded)
	path := filepath.Clean(*output)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("create exclusive initial credential file")
	}
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		os.Remove(path)
		return errors.New("secure initial credential file")
	}
	if _, err := file.Write(encoded); err != nil {
		file.Close()
		os.Remove(path)
		return errors.New("write initial credential file")
	}
	if err := file.Sync(); err != nil {
		file.Close()
		os.Remove(path)
		return errors.New("persist initial credential file")
	}
	if err := file.Close(); err != nil {
		os.Remove(path)
		return errors.New("close initial credential file")
	}
	var requestID [16]byte
	if _, err := io.ReadFull(rand.Reader, requestID[:]); err != nil {
		os.Remove(path)
		return errors.New("generate bootstrap audit request identifier")
	}
	if _, err := store.InitializeLocalAdministrator(ctx, hash, fmt.Sprintf("%x", requestID[:])); err != nil {
		os.Remove(path)
		return err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return errors.New("persist initial credential directory entry")
	}
	fmt.Printf("Initial administrator credentials written to %s with owner-only permissions. The password was not printed.\n", path)
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
