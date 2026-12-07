//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"lazascope"
	"lazascope/internal/model"
	"lazascope/internal/pcinfo"
	"lazascope/internal/rules"
	"lazascope/internal/sample"
	"lazascope/internal/scan"
	"lazascope/internal/sensor"
	"lazascope/internal/serve"
	"lazascope/internal/sysdll"
)

var shellExecute = sysdll.Load("shell32.dll").NewProc("ShellExecuteW")

// serveWeb runs LazaScope as a web page on this PC only, for the Misty OS
// GUI to embed. Its settings are given as name=value: port=, token=,
// origin= (once for each page allowed to embed it) and base= (the path a
// proxy serves it under, such as /lazascope).
func serveWeb(args []string, demo, handover bool) error {
	cfg := serve.Config{Port: serve.DefaultPort, Version: lazascope.Version(), OS: "windows",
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
	if handover {
		cfg.WaitPort = 20 * time.Second
	}
	if demo {
		cfg.Look = func() (*model.Snapshot, []rules.Finding) { s := sample.PC(); return s, rules.Check(s) }
	} else {
		cfg.Look = func() (*model.Snapshot, []rules.Finding) {
			s := scan.Run(scan.Everything, func(string) {})
			return s, scan.Judge(s)
		}
		cfg.Watch = sensor.Watch
	}
	if !cfg.Elevated && !demo {
		origins := cfg.Origins
		base := cfg.Base
		cfg.Elevate = func(port int, token string) error { return elevateCopy(port, token, origins, base) }
	}
	s, err := serve.New(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return s.Run(ctx)
}

// elevateCopy asks Windows to start this program again as administrator,
// with the same port and token, hidden. Windows shows its own prompt; the
// copy waits for this one to let go of the port.
func elevateCopy(port int, token string, origins []string, base string) error {
	program, err := os.Executable()
	if err != nil {
		return fmt.Errorf("could not find this program's file: %w", err)
	}
	arguments := fmt.Sprintf("serve port=%d token=%s --handover", port, token)
	for _, o := range origins {
		arguments += " origin=" + o
	}
	if base != "" {
		arguments += " base=" + base
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(program)
	params, _ := syscall.UTF16PtrFromString(arguments)
	const hidden = 0
	r, _, _ := shellExecute.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(params)), 0, hidden)
	// ShellExecute returns a number above 32 when it worked; 5 means the prompt was declined.
	switch {
	case r > 32:
		return nil
	case r == 5:
		return fmt.Errorf("the administrator prompt was declined")
	default:
		return fmt.Errorf("Windows could not start it as administrator (code %d)", r)
	}
}
