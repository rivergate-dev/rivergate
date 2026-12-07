package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
)

func main() {
	directory := flag.String("key-dir", "../rivergate-deployment/.dev/secrets/root-keys", "protected root key directory")
	version := flag.Uint("version", 1, "new immutable root key version")
	activate := flag.Bool("activate", true, "make the new version active after creation")
	flag.Parse()
	if flag.NArg() != 0 || *version > 999999 {
		fmt.Fprintln(os.Stderr, "invalid root key generation arguments")
		os.Exit(2)
	}
	reference, err := keyprovider.GenerateRootVersion(*directory, uint32(*version), *activate)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stdout, "Root key version %d created with ID %s. Back up the key directory through the documented independent recovery procedure.\n", reference.Version, reference.ID)
}
