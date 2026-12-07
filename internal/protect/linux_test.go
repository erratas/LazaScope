package protect

import (
	"os"
	"path/filepath"
	"testing"

	"lazascope/internal/model"
)

func TestLinuxProtection(t *testing.T) {
	root := t.TempDir()
	write := func(rel, text string) {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/ufw/ufw.conf", "# comment\nENABLED=yes\nLOGLEVEL=low\n")
	write("etc/default/ufw", "DEFAULT_INPUT_POLICY=\"DROP\"\n")
	write("sys/module/apparmor/parameters/enabled", "Y\n")
	write("etc/apparmor.d/usr.bin.a", "x")
	write("etc/apparmor.d/usr.bin.b", "x")
	write("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n")
	write("usr/bin/unattended-upgrade", "x")
	write("usr/bin/apt", "x")
	write("var/lib/apt/periodic/update-success-stamp", "")
	write("var/run/reboot-required", "")
	write("var/run/reboot-required.pkgs", "linux-image-6.20\n")
	// The system disk: nvme0n1p3 under a LUKS layer dm-0, mounted as /dev/mapper/root.
	write("proc/mounts", "/dev/mapper/root / ext4 rw 0 0\nproc /proc proc rw 0 0\n")
	write("sys/class/block/dm-0/dm/uuid", "CRYPT-LUKS2-abc-root\n")
	write("sys/class/block/nvme0n1p3/size", "1")
	os.MkdirAll(filepath.Join(root, "dev/mapper"), 0o755)
	os.Symlink("../dm-0", filepath.Join(root, "dev/mapper/root"))
	write("dev/dm-0", "")
	write("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", "\x06\x00\x00\x00\x01")

	LinuxRoot = root
	defer func() { LinuxRoot = "/" }()
	p, gaps := Linux(map[string]bool{})
	if p.Firewall != "ufw" || p.FirewallOn != model.Yes || p.FirewallNote == "" {
		t.Errorf("firewall: %q %v %q", p.Firewall, p.FirewallOn, p.FirewallNote)
	}
	if len(gaps) != 1 {
		t.Errorf("unreadable ufw rules not stated: %v", gaps)
	}
	if p.AppArmor != model.Yes || p.AppArmorFiles != 2 {
		t.Errorf("apparmor: %v %d", p.AppArmor, p.AppArmorFiles)
	}
	if p.SystemEncrypted != model.Yes {
		t.Errorf("LUKS system disk not seen: %v %q", p.SystemEncrypted, p.SystemDevice)
	}
	if p.AutoUpdates != model.Yes || p.LastUpdateCheck.IsZero() {
		t.Errorf("updates: %v %v", p.AutoUpdates, p.LastUpdateCheck)
	}
	if !p.RebootNeeded || len(p.RebootFor) != 1 {
		t.Errorf("reboot: %v %v", p.RebootNeeded, p.RebootFor)
	}
	if p.SecureBoot != model.Yes {
		t.Errorf("secure boot: %v", p.SecureBoot)
	}
	if p.Antivirus != "" {
		t.Errorf("antivirus claimed: %q", p.Antivirus)
	}

	// A plain partition, no firewall, no automatic updates.
	os.RemoveAll(filepath.Join(root, "etc/ufw"))
	write("proc/mounts", "/dev/nvme0n1p2 / ext4 rw 0 0\n")
	write("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"0\";\n")
	p, _ = Linux(map[string]bool{})
	if p.FirewallOn != model.No || p.SystemEncrypted != model.No || p.AutoUpdates != model.No {
		t.Errorf("off states: firewall %v, encryption %v, updates %v", p.FirewallOn, p.SystemEncrypted, p.AutoUpdates)
	}
}
