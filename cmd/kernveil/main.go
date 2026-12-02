// Command kernveil is the CLI entrypoint for the KERNVEIL runtime security gateway.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/kernveil/kernveil/internal/cli"
	"github.com/kernveil/kernveil/internal/sandbox"
)

func main() {
	// The confining stage-2 process is not a CLI invocation: it is spawned by the trusted
	// supervisor with namespaces already created and private control pipes on fds 3-5. It must be
	// dispatched before any flag parsing, and it never reaches the public command surface.
	if len(os.Args) > 1 && os.Args[1] == sandbox.Stage2Subcommand {
		os.Exit(sandbox.Stage2Main())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], cli.IO{
		Stdin:   os.Stdin,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Environ: os.Environ(),
	})
	stop()
	os.Exit(code)
}
