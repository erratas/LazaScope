//go:build linux

// lazascope-cli prints what LazaScope finds on this PC, for a terminal or a
// script, and serves it as a web page for the Misty OS GUI. It reads and
// changes nothing. On Linux it reads running programs, connections and the
// hardware's health; the other areas are listed as not read yet.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"

	"lazascope"
	"lazascope/internal/model"
	"lazascope/internal/pcinfo"
	"lazascope/internal/report"
	"lazascope/internal/rules"
	"lazascope/internal/sample"
	"lazascope/internal/scan"
	"lazascope/internal/sensor"
	"lazascope/internal/serve"
	"lazascope/internal/view"
)

const usage = `LazaScope command-line tool (Linux)

Usage:
  lazascope-cli scan [--demo]               Take a look and list what is worth a look, with the reasons
  lazascope-cli report <file> [--demo]      Take a look and write the report (.html, .txt or .json)
  lazascope-cli serve [port=8790] [origin=URL]... [base=/path] [token=HEX] [--demo]
                                            Show LazaScope as a live web page on this PC only (127.0.0.1), for the
                                            Misty OS GUI to embed; prints the address with its token as one JSON line
  lazascope-cli version
  lazascope-cli help

Everything is read from this PC. Nothing is changed, and nothing is sent anywhere.
On Linux LazaScope reads what is running, what is connected, what starts by
itself, the protections, who can get in, and the hardware's health. What only
root may read is listed as not read, never as clean.
`

func main() {
	defer func() {
		if fault := recover(); fault != nil {
			fmt.Fprintf(os.Stderr, "lazascope-cli stopped on an error of its own: %v\nNothing on this PC was changed. Please report this, with the lines below.\n\n%s", fault, debug.Stack())
			os.Exit(3)
		}
	}()
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	var args []string
	flags := map[string]bool{}
	for _, a := range os.Args[2:] {
		if strings.HasPrefix(a, "--") {
			if a != "--demo" {
				fail(fmt.Errorf("unknown option %s; run \"lazascope-cli help\" for the list", a))
			}
			flags[a] = true
			continue
		}
		args = append(args, a)
	}
	var err error
	switch os.Args[1] {
	case "help", "--help", "-h":
		fmt.Print(usage)
		return
	case "version", "--version":
		fmt.Println("LazaScope", lazascope.Version())
		return
	case "scan":
		err = scanList(flags["--demo"])
	case "report":
		err = saveReport(strings.Join(args, " "), flags["--demo"])
	case "serve":
		err = serveWeb(args, flags["--demo"])
	default:
		err = fmt.Errorf("there is no command %q; run \"lazascope-cli help\" for the list", os.Args[1])
	}
	fail(err)
}

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "lazascope-cli: "+err.Error())
		os.Exit(1)
	}
}

func look(demo bool) (*model.Snapshot, []rules.Finding) {
	if demo {
		s := sample.PC()
		return s, rules.Check(s)
	}
	s := scan.Run(scan.Everything, func(stage string) { fmt.Fprintln(os.Stderr, stage) })
	return s, scan.Judge(s)
}

func scanList(demo bool) error {
	s, findings := look(demo)
	fmt.Printf("%s, %s\n\n", s.Computer, s.Windows)
	for _, f := range findings {
		fmt.Printf("[%s] %s: %s\n    %s\n", f.Severity, f.Title, f.Subject, f.Reason)
	}
	if len(findings) == 0 {
		fmt.Println("Nothing the rules look for was found.")
	}
	for _, g := range s.Gaps {
		fmt.Println("Could not see:", g.What)
	}
	return nil
}

func saveReport(path string, demo bool) error {
	if path == "" {
		return fmt.Errorf("name the file to write, ending in .html, .txt or .json")
	}
	if err := report.Fits(path); err != nil {
		return err
	}
	s, findings := look(demo)
	content, err := report.Render(view.Build(s, findings), lazascope.Version(), path)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Report written to", path)
	return nil
}

// serveWeb runs LazaScope as a web page on this PC only. Settings are
// name=value: port=, token=, origin= (once per page allowed to embed it)
// and base= (the path a proxy serves it under, such as /lazascope).
func serveWeb(args []string, demo bool) error {
	cfg := serve.Config{Port: serve.DefaultPort, Version: lazascope.Version(), OS: "linux",
		Elevated: pcinfo.Elevated(), Demo: demo, Announcer: func(line string) { fmt.Println(line) }}
	for _, a := range args {
		name, value, ok := strings.Cut(a, "=")
		if !ok {
			return fmt.Errorf("serve takes settings as name=value, such as port=8790; %q is not one", a)
		}
		switch name {
		case "port":
			n, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("port=%s is not a number", value)
			}
			cfg.Port = n
		case "token":
			cfg.Token = value
		case "origin":
			cfg.Origins = append(cfg.Origins, strings.TrimRight(value, "/"))
		case "base":
			cfg.Base = value
		default:
			return fmt.Errorf("serve has no setting %q; it takes port=, token=, origin= and base=", name)
		}
	}
	cfg.Look = func() (*model.Snapshot, []rules.Finding) { return look(demo) }
	if !demo {
		cfg.Watch = sensor.Watch
	}
	s, err := serve.New(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return s.Run(ctx)
}
