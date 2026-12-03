package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/rivergate-dev/rivergate/internal/audit"
	"github.com/rivergate-dev/rivergate/internal/config"
	"github.com/rivergate-dev/rivergate/internal/identity"
	"github.com/rivergate-dev/rivergate/internal/platform/postgres"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "bootstrap-admin:", err)
		os.Exit(1)
	}
}

func run() error {
	output := flag.String("output", "", "owner-only file for the one-time bootstrap credential")
	ttl := flag.Duration("ttl", 15*time.Minute, "credential lifetime (maximum 1h)")
	flag.Parse()
	if *output == "" || flag.NArg() != 0 || *ttl < time.Second || *ttl > time.Hour {
		return errors.New("provide --output and a --ttl between 1s and 1h")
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
	random := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, random); err != nil {
		return errors.New("generate bootstrap credential")
	}
	token := []byte(base64.RawURLEncoding.EncodeToString(random))
	clear(random)
	defer clear(token)
	digest := sha256.Sum256(token)
	encoded := append(append([]byte(nil), token...), '\n')
	defer clear(encoded)
	expires := time.Now().UTC().Add(*ttl)
	file, err := os.OpenFile(filepath.Clean(*output), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("create bootstrap credential file with exclusive owner-only permissions")
	}
	filePath := file.Name()
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		os.Remove(filePath)
		return errors.New("secure bootstrap credential file permissions")
	}
	if _, err := file.Write(encoded); err != nil {
		file.Close()
		os.Remove(filePath)
		return errors.New("write bootstrap credential file")
	}
	if err := file.Sync(); err != nil {
		file.Close()
		os.Remove(filePath)
		return errors.New("persist bootstrap credential file")
	}
	if err := file.Close(); err != nil {
		os.Remove(filePath)
		return errors.New("close bootstrap credential file")
	}
	if err := syncDirectory(filepath.Dir(filePath)); err != nil {
		os.Remove(filePath)
		return errors.New("persist bootstrap credential directory entry")
	}
	var requestIDBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, requestIDBytes[:]); err != nil {
		os.Remove(filePath)
		return errors.New("generate request identifier")
	}
	if err := store.IssueBootstrap(ctx, digest[:], expires, hex.EncodeToString(requestIDBytes[:])); err != nil {
		os.Remove(filePath)
		return err
	}
	fmt.Printf("One-time bootstrap credential written to %s; expires at %s. Credential value was not printed.\n", filePath, expires.Format(time.RFC3339))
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
