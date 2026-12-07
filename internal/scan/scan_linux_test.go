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
// programs, name its own process, mark itself as Linux, and say plainly
// which areas it has not read.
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
	gaps := 0
	for _, g := range s.Gaps {
		if strings.Contains(g.What, "not read yet on Linux") {
			gaps++
		}
	}
	if gaps < 1 {
		t.Errorf("the parts not read yet are not stated (%d)", gaps)
	}
	if s.Linux == nil || len(s.Linux.Startup) == 0 || s.Linux.Protection.AppArmor == 0 && s.Linux.Protection.Firewall == "" && s.Linux.Protection.AutoUpdates == 0 {
		t.Errorf("start-up or protection not read: %+v", s.Linux)
	}
	page := string(report.HTML(view.Build(s, Judge(s)), "test"))
	if os.Getenv("LAZASCOPE_KEEP") != "" {
		os.WriteFile(os.Getenv("LAZASCOPE_KEEP"), []byte(page), 0o600)
	}
	if !strings.Contains(page, "not read yet on Linux") {
		t.Error("the report hides the unread areas")
	}
}
