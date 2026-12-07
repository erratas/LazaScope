//go:build linux

package scan

import (
	"os"
	"strings"
	"testing"

	"lazascope/internal/report"
	"lazascope/internal/view"
)

// A real look at the Linux PC the tests run on: it must read the running
// programs, name its own process, mark itself as Linux, read every area,
// and say plainly what it could not read.
func TestLinuxLook(t *testing.T) {
	s := Run(Everything, nil)
	if s.OS != "linux" || s.Windows == "" || s.Computer == "" {
		t.Fatalf("look is not described: os %q system %q computer %q", s.OS, s.Windows, s.Computer)
	}
	self := false
	for _, p := range s.Processes {
		if p.Self {
			self = true
		}
	}
	if len(s.Processes) == 0 || !self {
		t.Fatalf("running programs not read (%d, self %v)", len(s.Processes), self)
	}
	for _, g := range s.Gaps {
		if strings.Contains(g.What, "not read yet") {
			t.Errorf("an area is still left unread: %s", g.What)
		}
	}
	kernelGap := false
	for _, g := range s.Gaps {
		kernelGap = kernelGap || strings.Contains(g.What, "kernel log")
	}
	if !s.Linux.KernelRead && !kernelGap {
		t.Error("the kernel log was neither read nor said to be unreadable")
	}
	if len(s.Linux.Accounts.Root) == 0 {
		t.Error("accounts not read")
	}
	if s.Linux == nil || len(s.Linux.Startup) == 0 || s.Linux.Protection.AppArmor == 0 && s.Linux.Protection.Firewall == "" && s.Linux.Protection.AutoUpdates == 0 {
		t.Errorf("start-up or protection not read: %+v", s.Linux)
	}
	page := string(report.HTML(view.Build(s, Judge(s)), "test"))
	if os.Getenv("LAZASCOPE_KEEP") != "" {
		os.WriteFile(os.Getenv("LAZASCOPE_KEEP"), []byte(page), 0o600)
	}
	for _, want := range []string{"Who can get in", "How this PC is protected", "Starts and shutdowns"} {
		if !strings.Contains(page, want) && !(want == "Starts and shutdowns" && !s.Linux.KernelRead) {
			t.Errorf("the report lacks %q", want)
		}
	}
}
