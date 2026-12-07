//go:build linux

// Package sensor watches programs start, live, and hands each one to the
// detections. On Linux it looks at /proc once a second, which needs no
// root; like the Windows watch, a program that starts and ends within the
// same second can be missed.
package sensor

import (
	"os"
	"strconv"
	"time"

	"lazascope/internal/detect"
	"lazascope/internal/procs"
)

// Watch reports every program that starts, until stop is closed.
func Watch(stop <-chan struct{}, each func(detect.Event)) error {
	boot := procs.BootTime()
	names := map[uint32]string{}
	known := map[uint32]bool{}
	list := func() []uint32 {
		entries, _ := os.ReadDir("/proc")
		pids := make([]uint32, 0, len(entries))
		for _, e := range entries {
			if n, err := strconv.ParseUint(e.Name(), 10, 32); err == nil {
				pids = append(pids, uint32(n))
			}
		}
		return pids
	}
	// What is already running gives later programs a parent with a name.
	for _, pid := range list() {
		known[pid] = true
		if p, ok := procs.Read(pid, boot, 100, nil); ok {
			names[pid] = p.Name
		}
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return nil
		case <-tick.C:
		}
		now := map[uint32]bool{}
		for _, pid := range list() {
			now[pid] = true
			if known[pid] {
				continue
			}
			p, ok := procs.Read(pid, boot, 100, nil)
			if !ok {
				continue
			}
			names[pid] = p.Name
			e := detect.Event{When: p.Started, PID: pid, Parent: p.Parent, Name: p.Name, Path: p.File.Path, Command: p.Command, By: names[p.Parent]}
			if e.When.IsZero() {
				e.When = time.Now()
			}
			each(e)
		}
		for pid := range names {
			if !now[pid] {
				delete(names, pid)
			}
		}
		known = now
	}
}
