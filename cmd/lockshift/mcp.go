package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/kekurttel/lockshift/internal/mcp"
	"github.com/kekurttel/lockshift/internal/report"
)

func cmdMCP(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	if code, stop := parseFlags(fs, args, 0, g.lang, stdout, stderr); stop {
		return code
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	srv, err := mcp.NewServer(mcp.Config{
		WorkspaceDir: root,
		ToolVersion:  toolVersion,
		RulesVersion: rulesVersion,
		Lang:         g.lang,
		IgnoreXDG:    g.ignoreXDG,
		Clock:        g.clock,
		Stdin:        os.Stdin,
		Stdout:       stdout,
		Stderr:       stderr,
		ContractProvider: func(lang, workspace string) any {
			return buildAgentGuide(lang, workspace)
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: mcp init: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(ctx); err != nil && err != context.Canceled {
		fmt.Fprintf(stderr, "error: mcp serve: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitFindings
	}
	return ExitOK
}
