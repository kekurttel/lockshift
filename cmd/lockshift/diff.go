package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/kekurttel/lockshift/internal/diff"
	"github.com/kekurttel/lockshift/internal/report"
	"github.com/kekurttel/lockshift/internal/scan"
)

func readBoundedFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d bytes cap", path, maxBytes)
	}
	return data, nil
}

func resolveDiffFormat(g globalOpts, flagFmt string) (string, bool) {
	f := strings.ToLower(strings.TrimSpace(flagFmt))
	if g.jsonOut {
		return "json", true
	}
	switch f {
	case "text", "md", "markdown", "json":
		if f == "markdown" {
			f = "md"
		}
		return f, true
	default:
		return "", false
	}
}

func cmdDiff(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	kindFlag := fs.String("kind", "auto", "snapshot kind: auto|inventory|probe")
	formatFlag := fs.String("format", "text", "output format: text|md|json")
	failOnReg := fs.Bool("fail-on-regression", false, "exit 1 when regressions are detected")
	if code, stop := parseFlags(fs, args, 2, g.lang, stdout, stderr); stop {
		return code
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(stderr, "error: usage: lockshift diff <old.json> <new.json> [--kind auto|inventory|probe] [--format text|md|json] [--fail-on-regression]")
		return ExitUsage
	}
	outFmt, ok := resolveDiffFormat(g, *formatFlag)
	if !ok {
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected text|md|json)\n", report.SanitizeTerminal(*formatFlag))
		return ExitUsage
	}
	kind := strings.ToLower(strings.TrimSpace(*kindFlag))
	if kind != "auto" && kind != "inventory" && kind != "probe" {
		fmt.Fprintf(stderr, "error: unsupported --kind %q (expected auto|inventory|probe)\n", report.SanitizeTerminal(*kindFlag))
		return ExitUsage
	}

	oldBytes, err := readBoundedFileNoFollow(fs.Arg(0), diff.MaxSnapshotBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: read %s: %s\n", report.SanitizeTerminal(fs.Arg(0)), report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}
	newBytes, err := readBoundedFileNoFollow(fs.Arg(1), diff.MaxSnapshotBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: read %s: %s\n", report.SanitizeTerminal(fs.Arg(1)), report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	if kind == "auto" {
		kind, err = diff.AutoDetectKind(oldBytes, newBytes)
		if err != nil {
			fmt.Fprintf(stderr, "error: %s\n", report.SanitizeTerminal(err.Error()))
			return ExitUsage
		}
	}

	var hasReg bool
	switch kind {
	case "inventory":
		res, derr := diff.DiffInventory(oldBytes, newBytes)
		if derr != nil {
			fmt.Fprintf(stderr, "error: diff inventory: %s\n", report.SanitizeTerminal(derr.Error()))
			return ExitUsage
		}
		hasReg = res.Summary.HasRegression
		switch outFmt {
		case "json":
			if code := writeJSON(stdout, stderr, res); code != ExitOK {
				return code
			}
		case "md":
			_, _ = io.WriteString(stdout, res.FormatMarkdown())
		default:
			_, _ = io.WriteString(stdout, res.FormatText())
		}
	case "probe":
		res, derr := diff.DiffProbe(oldBytes, newBytes)
		if derr != nil {
			fmt.Fprintf(stderr, "error: diff probe: %s\n", report.SanitizeTerminal(derr.Error()))
			return ExitUsage
		}
		hasReg = res.Summary.HasRegression
		switch outFmt {
		case "json":
			if code := writeJSON(stdout, stderr, res); code != ExitOK {
				return code
			}
		case "md":
			_, _ = io.WriteString(stdout, res.FormatMarkdown())
		default:
			_, _ = io.WriteString(stdout, res.FormatText())
		}
	}

	if *failOnReg && hasReg {
		return ExitFindings
	}
	return ExitOK
}

func cmdDrift(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "server configuration file path (e.g. nginx.conf)")
	probePath := fs.String("probe", "", "live probe JSON file path")
	formatFlag := fs.String("format", "text", "output format: text|md|json")
	failOnDrift := fs.Bool("fail-on-drift", false, "exit 1 when config-vs-live drift is detected")
	if code, stop := parseFlags(fs, args, 0, g.lang, stdout, stderr); stop {
		return code
	}
	if strings.TrimSpace(*cfgPath) == "" || strings.TrimSpace(*probePath) == "" {
		fmt.Fprintln(stderr, "error: usage: lockshift drift --config <file> --probe <probe.json> [--format text|md|json] [--fail-on-drift]")
		return ExitUsage
	}
	outFmt, ok := resolveDiffFormat(g, *formatFlag)
	if !ok {
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected text|md|json)\n", report.SanitizeTerminal(*formatFlag))
		return ExitUsage
	}

	cfgBytes, err := readBoundedFileNoFollow(*cfgPath, diff.MaxSnapshotBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: read config %s: %s\n", report.SanitizeTerminal(*cfgPath), report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}
	probeBytes, err := readBoundedFileNoFollow(*probePath, diff.MaxSnapshotBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: read probe %s: %s\n", report.SanitizeTerminal(*probePath), report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	intendedGroup, err := diff.ExtractConfigGroup(*cfgPath, cfgBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: extract TLS group from %s: %s\n", report.SanitizeTerminal(*cfgPath), report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}
	rep, err := diff.CheckDrift(intendedGroup, probeBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: drift check: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	switch outFmt {
	case "json":
		if code := writeJSON(stdout, stderr, rep); code != ExitOK {
			return code
		}
	case "md":
		_, _ = io.WriteString(stdout, rep.FormatMarkdown())
	default:
		_, _ = io.WriteString(stdout, rep.FormatText())
	}

	if *failOnDrift && rep.Summary.HasDrift {
		return ExitFindings
	}
	return ExitOK
}

func cmdNginxStats(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nginx-stats", flag.ContinueOnError)
	formatFlag := fs.String("format", "text", "output format: text|md|json")
	if code, stop := parseFlags(fs, args, 1, g.lang, stdout, stderr); stop {
		return code
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: usage: lockshift nginx-stats <log-file> [--format text|md|json]")
		return ExitUsage
	}
	outFmt, ok := resolveDiffFormat(g, *formatFlag)
	if !ok {
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected text|md|json)\n", report.SanitizeTerminal(*formatFlag))
		return ExitUsage
	}

	logPath := fs.Arg(0)
	var (
		stats *scan.NginxLogStats
		err   error
	)
	if logPath == "-" {
		stats, err = scan.AnalyzeNginxLog(os.Stdin, scan.NginxLogOptions{})
	} else {
		stats, err = scan.AnalyzeNginxLogFile(logPath, scan.NginxLogOptions{})
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: analyze nginx log %s: %s\n", report.SanitizeTerminal(logPath), report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	switch outFmt {
	case "json":
		return writeJSON(stdout, stderr, stats)
	case "md":
		_, _ = io.WriteString(stdout, stats.FormatMarkdown())
	default:
		_, _ = io.WriteString(stdout, stats.FormatText())
	}
	return ExitOK
}
