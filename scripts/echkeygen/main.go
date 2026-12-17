// Command echkeygen generates and rotates incoming ECH key files for AdGuard
// Home encrypted DNS listeners.
//
// It writes the private key material only to a restricted file and prints the
// non-secret publication artifact (ECHConfigList and an HTTPS DNS record).
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
)

func main() {
	err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "echkeygen:", err)
		os.Exit(1)
	}
}

func run(args []string) (err error) {
	fs := flag.NewFlagSet("echkeygen", flag.ContinueOnError)

	var (
		publicName = fs.String("public-name", "", "outer public name covered by the TLS certificate")
		privateOut = fs.String("private-out", "", "path to write the restricted private key file")
		publicOut  = fs.String("public-out", "", "optional path to write the public publication artifact")
		addTo      = fs.String("add-to", "", "existing private key file to add a rotated key to")
		keyID      = fs.Uint("id", 1, "ECH config ID (0-255, unique within the key file)")
		maxNameLen = fs.Uint("max-name-len", 64, "maximum inner ClientHello name length (1-255)")
		force      = fs.Bool("force", false, "overwrite an existing private key file")
	)

	err = fs.Parse(args)
	if err != nil {
		return err
	}
	if *keyID > 0xff {
		return errors.New("-id must be between 0 and 255")
	}
	if *maxNameLen == 0 || *maxNameLen > 0xff {
		return errors.New("-max-name-len must be between 1 and 255")
	}

	var (
		privateJSON []byte
		publicJSON  []byte
	)

	switch {
	case *addTo != "":
		if *privateOut == "" {
			*privateOut = *addTo
		}
		if *privateOut != *addTo && !*force {
			if _, statErr := os.Stat(*privateOut); statErr == nil {
				return fmt.Errorf("refusing to overwrite %q without -force", *privateOut)
			}
		}
		data, readErr := os.ReadFile(*addTo)
		if readErr != nil {
			return fmt.Errorf("reading existing key file: %w", readErr)
		}
		privateJSON, publicJSON, err = aghtls.AppendECHKeyFile(
			data,
			uint8(*keyID),
			uint8(*maxNameLen),
		)
		if err != nil {
			return err
		}
	default:
		if *publicName == "" {
			return errors.New("-public-name is required")
		}
		if *privateOut == "" {
			return errors.New("-private-out is required")
		}
		if !*force {
			if _, statErr := os.Stat(*privateOut); statErr == nil {
				return fmt.Errorf("refusing to overwrite %q without -force", *privateOut)
			}
		}
		privateJSON, publicJSON, err = aghtls.GenerateECHKeyFile(
			*publicName,
			uint8(*keyID),
			uint8(*maxNameLen),
		)
		if err != nil {
			return err
		}
	}

	err = writePrivateFile(*privateOut, privateJSON)
	if err != nil {
		return err
	}

	if *publicOut == "" {
		_, err = os.Stdout.Write(publicJSON)
		return err
	}
	err = os.WriteFile(*publicOut, publicJSON, 0o644)
	if err != nil {
		return fmt.Errorf("writing public config: %w", err)
	}
	fmt.Fprintf(os.Stderr, "wrote private key file %s and public config %s\n", *privateOut, *publicOut)

	return nil
}

func writePrivateFile(path string, data []byte) (err error) {
	err = os.MkdirAll(filepath.Dir(path), 0o700)
	if err != nil {
		return fmt.Errorf("creating key directory: %w", err)
	}
	err = os.WriteFile(path, data, 0o600)
	if err != nil {
		return fmt.Errorf("writing private key file: %w", err)
	}
	err = os.Chmod(path, 0o600)
	if err != nil {
		return fmt.Errorf("restricting private key file permissions: %w", err)
	}

	return nil
}
