package protect

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"

	"lazascope/internal/model"
)

// LinuxRoot is where the system's files are; tests point it at a made-up tree.
var LinuxRoot = "/"

func lat(rel string) string { return filepath.Join(LinuxRoot, rel) }

// Linux reads how a Linux PC is protected, from configuration files and
// /sys only. running names the programs running now, to tell a firewall
// or antivirus that is set up from one that runs.
func Linux(running map[string]bool) (model.LinuxProtection, []model.Gap) {
	var p model.LinuxProtection
	var gaps []model.Gap

	// Firewall: ufw, firewalld or a hand-written nftables set-up.
	switch {
	case fileExists(lat("etc/ufw/ufw.conf")):
		p.Firewall = "ufw"
		p.FirewallOn = model.Say(confValue(lat("etc/ufw/ufw.conf"), "ENABLED") == "yes")
		if policy := confValue(lat("etc/default/ufw"), "DEFAULT_INPUT_POLICY"); policy != "" {
			p.FirewallNote = "Connections from other computers: " + map[string]string{"DROP": "blocked unless a rule lets them in", "REJECT": "refused unless a rule lets them in", "ACCEPT": "let in unless a rule blocks them"}[policy]
		}
		if !readable(lat("etc/ufw/user.rules")) {
			gaps = append(gaps, model.Gap{Area: model.Protection, What: "The firewall's own rules (which ports ufw lets in) can only be read as root."})
		}
	case fileExists(lat("etc/firewalld/firewalld.conf")):
		p.Firewall = "firewalld"
		p.FirewallOn = model.Say(running["firewalld"])
	case enabledUnit("nftables.service"):
		p.Firewall = "nftables"
		p.FirewallOn = model.Yes
		p.FirewallNote = "Set up by hand in /etc/nftables.conf"
	default:
		p.FirewallOn = model.No
	}

	// AppArmor limits what each program may touch.
	if raw, err := os.ReadFile(lat("sys/module/apparmor/parameters/enabled")); err == nil {
		p.AppArmor = model.Say(strings.TrimSpace(string(raw)) == "Y")
	}
	if entries, err := os.ReadDir(lat("etc/apparmor.d")); err == nil {
		for _, e := range entries {
			if e.Type().IsRegular() {
				p.AppArmorFiles++
			}
		}
	}

	// Disk encryption: does the system disk sit on a LUKS layer?
	p.SystemDevice, p.SystemEncrypted = rootEncryption()

	// Automatic security updates.
	auto := confValue(lat("etc/apt/apt.conf.d/20auto-upgrades"), `APT::Periodic::Unattended-Upgrade`)
	switch {
	case !fileExists(lat("usr/bin/unattended-upgrade")) && fileExists(lat("usr/bin/apt")):
		p.AutoUpdates = model.No
	case auto == "1":
		p.AutoUpdates = model.Yes
	case auto != "":
		p.AutoUpdates = model.No
	}
	if info, err := os.Stat(lat("var/lib/apt/periodic/update-success-stamp")); err == nil {
		p.LastUpdateCheck = info.ModTime()
	}
	for _, f := range []string{"var/log/apt/history.log", "var/lib/dpkg/status"} {
		if info, err := os.Stat(lat(f)); err == nil && info.ModTime().After(p.LastUpgrade) {
			p.LastUpgrade = info.ModTime()
		}
	}
	if fileExists(lat("var/run/reboot-required")) || fileExists(lat("run/reboot-required")) {
		p.RebootNeeded = true
		for _, f := range []string{"var/run/reboot-required.pkgs", "run/reboot-required.pkgs"} {
			p.RebootFor = append(p.RebootFor, readLines(lat(f))...)
		}
	}

	// Antivirus: ClamAV is the one Linux desktops use.
	if fileExists(lat("usr/bin/clamscan")) || fileExists(lat("usr/sbin/clamd")) {
		p.Antivirus = "ClamAV"
		p.AntivirusOn = model.Say(running["clamd"] || running["clamonacc"])
		for _, db := range []string{"daily.cld", "daily.cvd"} {
			if info, err := os.Stat(lat("var/lib/clamav/" + db)); err == nil && info.ModTime().After(p.SignaturesDate) {
				p.SignaturesDate = info.ModTime()
			}
		}
	}

	// Secure Boot, from the firmware's own variable (its last byte is 1 when on).
	matches, _ := filepath.Glob(lat("sys/firmware/efi/efivars/SecureBoot-*"))
	if len(matches) > 0 {
		if raw, err := os.ReadFile(matches[0]); err == nil && len(raw) > 0 {
			p.SecureBoot = model.Say(raw[len(raw)-1] == 1)
		}
	} else if !fileExists(lat("sys/firmware/efi")) {
		p.SecureBoot = model.No // started the old (BIOS) way, which has no Secure Boot
	}
	return p, gaps
}

// rootEncryption finds the device mounted at / and whether a LUKS layer is
// underneath it.
func rootEncryption() (string, model.Answer) {
	dev := ""
	for _, line := range readLines(lat("proc/mounts")) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[1] == "/" {
			dev = f[0]
		}
	}
	if dev == "" {
		return "", model.NotKnown
	}
	real, err := filepath.EvalSymlinks(lat(strings.TrimPrefix(dev, "/")))
	if err != nil {
		real = dev
	}
	name := filepath.Base(real)
	if encrypted(name, 0) {
		return dev, model.Yes
	}
	return dev, model.No
}

// encrypted walks a block device down to what it is built on, looking for
// a LUKS layer (a device-mapper device whose id starts with CRYPT-).
func encrypted(name string, depth int) bool {
	if depth > 6 {
		return false
	}
	if raw, err := os.ReadFile(lat("sys/class/block/" + name + "/dm/uuid")); err == nil && strings.HasPrefix(string(raw), "CRYPT-") {
		return true
	}
	slaves, _ := os.ReadDir(lat("sys/class/block/" + name + "/slaves"))
	for _, s := range slaves {
		if encrypted(s.Name(), depth+1) {
			return true
		}
	}
	return false
}

func enabledUnit(name string) bool {
	m, _ := filepath.Glob(lat("etc/systemd/system/*.wants/" + name))
	return len(m) > 0
}

// confValue reads a value from a KEY=value or apt-style KEY "value"; file.
func confValue(path, key string) string {
	for _, line := range readLines(path) {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.Trim(v, `"'`)
		}
		if v, ok := strings.CutPrefix(line, key+" "); ok {
			return strings.Trim(strings.TrimSpace(v), `";`)
		}
	}
	return ""
}

func readLines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		l := strings.TrimSpace(scan.Text())
		if l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "//") {
			out = append(out, l)
		}
	}
	return out
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func readable(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	f.Close()
	return true
}
