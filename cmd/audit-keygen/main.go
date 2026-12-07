package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/rivergate-dev/rivergate/internal/platform/audit/signing"
)

func main() {
	keyFile := flag.String("key-file", "../rivergate-deployment/.dev/secrets/audit_signing_key", "private audit checkpoint signing key path")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected positional arguments")
		os.Exit(2)
	}
	if err := signing.Generate(*keyFile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stdout, "Audit signing key created at %s (public key: %s.pub). Protect and back up the private key separately.\n", *keyFile, *keyFile)
}
