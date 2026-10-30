// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

// certify emits fast adapter certification reports; it never accesses a cluster
// or accepts lifecycle attestations from command-line input.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/gobha-me/arcadectl/internal/games/conformance"
	"github.com/gobha-me/arcadectl/internal/games/factorio"
	"github.com/gobha-me/arcadectl/internal/games/sevendaystodie"
	"github.com/gobha-me/arcadectl/internal/games/synthetic"
	"github.com/gobha-me/arcadectl/internal/platform/game"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "adapter certification failed")
		os.Exit(1)
	}
}

func run(args []string, output io.Writer) error {
	flags := flag.NewFlagSet("certify", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	adapter := flags.String("adapter", "", "curated adapter ID")
	revision := flags.String("platform-revision", "unknown", "full candidate Git SHA")
	platformVersion := flags.String("platform-version", "unknown", "verified platform version, or unknown")
	gameVersion := flags.String("game-version", "unknown", "verified game version, or unknown")
	digest := flags.String("image-digest", "unknown", "registry-resolved candidate SHA-256 digest")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("invalid certification arguments")
	}
	var definition game.Definition
	var valid json.RawMessage
	switch *adapter {
	case "factorio":
		definition = factorio.Definition()
		valid = json.RawMessage(`{"name":"certification","visibility":"private"}`)
	case "conformance-echo":
		definition = synthetic.Definition()
		valid = json.RawMessage(`{}`)
	case "seven-days-to-die":
		definition = sevendaystodie.Definition()
		valid = json.RawMessage(`{"name":"certification"}`)
	default:
		return errors.New("unknown certification adapter")
	}
	r := conformance.Run(definition, conformance.Candidate{PlatformRevision: *revision, PlatformVersion: *platformVersion, GameVersion: *gameVersion, ImageDigest: *digest}, conformance.Fixtures{
		Valid: []json.RawMessage{valid}, Invalid: []json.RawMessage{json.RawMessage(`{"arcadectlUndeclaredCredential":"conformance-canary"}`), json.RawMessage(`null`)},
	}, nil)
	contents, err := r.JSON()
	if err != nil {
		return err
	}
	if _, err := output.Write(contents); err != nil {
		return err
	}
	if r.State == conformance.Rejected {
		return errors.New("adapter rejected")
	}
	return nil
}
