// Command rhenium is the Rhenium Mail Gateway: an outbound SMTP relay for
// internal systems, with its web UI and REST API embedded.
package main

import (
	"os"

	"github.com/ArgonHC/rhenium-mail-gateway/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args[1:])) }
