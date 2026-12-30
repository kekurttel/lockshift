package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/kekurttel/lockshift/internal/pcap"
	"github.com/kekurttel/lockshift/internal/report"
)

func cmdPCAP(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pcap", flag.ContinueOnError)
	format := fs.String("format", "text", "output format: text|md|json")
	maxMB := fs.Int64("max-mb", 64, "maximum PCAP file size in MiB")
	if code, stop := parseFlags(fs, args, 1, g.lang, stdout, stderr); stop {
		return code
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: usage: lockshift pcap <file.pcap> [--format text|md|json] [--max-mb 64]")
		return ExitUsage
	}
	if *maxMB <= 0 {
		fmt.Fprintln(stderr, "error: --max-mb must be greater than 0")
		return ExitUsage
	}
	outFmt := strings.ToLower(strings.TrimSpace(*format))
	if g.jsonOut {
		outFmt = "json"
	}
	switch outFmt {
	case "text", "md", "markdown", "json":
	default:
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected text|md|json)\n", report.SanitizeTerminal(*format))
		return ExitUsage
	}

	opts := pcap.Options{
		MaxFileBytes: *maxMB << 20,
	}
	rep, err := pcap.AnalyzeFile(fs.Arg(0), opts)
	if err != nil {
		fmt.Fprintf(stderr, "error: pcap analysis failed: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	switch outFmt {
	case "json":
		data, err := pcap.FormatJSON(rep)
		if err != nil {
			fmt.Fprintf(stderr, "error: encode pcap JSON: %v\n", err)
			return ExitUsage
		}
		_, _ = stdout.Write(data)
	case "md", "markdown":
		_, _ = io.WriteString(stdout, report.SanitizeTerminalMultiline(pcap.FormatMarkdown(rep)))
	default:
		_, _ = io.WriteString(stdout, report.SanitizeTerminalMultiline(pcap.FormatText(rep)))
	}

	if !rep.Coverage.Complete {
		return ExitIncomplete
	}
	return ExitOK
}
