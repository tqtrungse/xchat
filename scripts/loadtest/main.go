/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

// Command loadtest prepares and checks the load test of IAM. See README.md.
//
// The module is not in go.work, because no service imports it. Run it with
// GOWORK=off go -C scripts/loadtest run . <command>.
package main

import (
	"fmt"
	"io"
	"os"
)

const usage = `usage: loadtest <command> [flags]

commands:
  keygen      make the issuer key, the TLS certificates, and the hub descriptor
  seed        make seed.sql and the vegeta targets for N users
  serve-jwks  serve the public key of the issuer as a JWKS
  secrets     create the IAM secrets in the local AWS Secrets Manager (moto)
  smoke       check that IAM answers a valid, a limited, and a forged request
  summarize   print the result table of one scenario run`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run starts one command and gives the exit code of the process.
func run(args []string, stdout io.Writer, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}

	var err error
	switch args[0] {
	case "keygen":
		err = runKeygen(args[1:])
	case "seed":
		err = runSeed(args[1:])
	case "serve-jwks":
		err = runServeJWKS(args[1:])
	case "secrets":
		err = runSecrets(args[1:])
	case "smoke":
		err = runSmoke(args[1:], stdout)
	case "summarize":
		err = runSummarize(args[1:], stdout)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s\n", args[0], usage)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "loadtest:", err)
		return 1
	}
	return 0
}
