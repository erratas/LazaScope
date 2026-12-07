//go:build linux

package pcinfo

import (
	"bufio"
	"os"
	"os/user"
	"strings"

	"lazascope/internal/model"
)

// Elevated reports whether the program runs as root.
func Elevated() bool { return os.Geteuid() == 0 }

// Describe names this PC, the account in use and the system, such as
// "Ubuntu 26.04.1 LTS". The system's name comes from /etc/os-release.
func Describe() (computer, account, system string) {
	computer, _ = os.Hostname()
	if u, err := user.Current(); err == nil {
		account = u.Username
	}
	system = osRelease("/etc/os-release")
	return computer, account, system
}

// osRelease reads PRETTY_NAME, the name a distribution gives itself.
func osRelease(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "Linux"
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		if value, ok := strings.CutPrefix(scan.Text(), "PRETTY_NAME="); ok {
			return strings.Trim(value, `"'`)
		}
	}
	return "Linux"
}

// Folders names the user's folders. The Windows-only fields stay empty.
func Folders() model.Folders {
	home, _ := os.UserHomeDir()
	return model.Folders{Users: "/home", Profile: home, Temp: os.TempDir(), Downloads: home + "/Downloads"}
}
