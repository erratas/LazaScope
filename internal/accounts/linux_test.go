package accounts

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lazascope/internal/model"
)

func write(t *testing.T, root, rel, text string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

// record builds one 384-byte utmp record.
func record(kind int16, line, user, host string, when int64) []byte {
	b := make([]byte, recordSize)
	binary.LittleEndian.PutUint16(b[0:], uint16(kind))
	copy(b[8:40], line)
	copy(b[44:76], user)
	copy(b[76:332], host)
	binary.LittleEndian.PutUint32(b[340:], uint32(when))
	return b
}

func TestLinuxAccounts(t *testing.T) {
	root := t.TempDir()
	Root = root
	defer func() { Root = "/" }()

	write(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nalex:x:1000:1000::/home/alex:/bin/bash\nsvc:x:1001:1001::/home/svc:/usr/sbin/nologin\n", 0o644)
	write(t, root, "etc/group", "sudo:x:27:alex\nadm:x:4:alex,syslog\n", 0o644)
	write(t, root, "etc/sudoers", "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", 0o644)
	write(t, root, "etc/sudoers.d/model-swap", "alex ALL=(root) NOPASSWD: /usr/local/bin/swap\n", 0o644)
	write(t, root, "etc/sudoers.d/secret", "x ALL=(ALL) ALL\n", 0o000)
	write(t, root, "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nMatch User bob\n  PermitRootLogin yes\n", 0o644)
	write(t, root, "etc/ssh/sshd_config.d/50-local.conf", "PasswordAuthentication no\n", 0o644)
	write(t, root, "home/alex/.ssh/authorized_keys", "# mine\nssh-ed25519 AAAA one\nssh-rsa BBBB two\n", 0o600)

	var wtmp []byte
	wtmp = append(wtmp, record(bootTime, "~", "reboot", "6.17.0-1", 1000)...)
	wtmp = append(wtmp, record(userProcess, "pts/0", "alex", "100.77.1.2", 1100)...)
	wtmp = append(wtmp, record(runLevel, "~", "shutdown", "6.17.0-1", 1200)...)
	wtmp = append(wtmp, record(bootTime, "~", "reboot", "6.17.0-2", 1300)...)
	wtmp = append(wtmp, record(bootTime, "~", "reboot", "6.17.0-2", 1400)...) // no shutdown before it: a crash
	write(t, root, "var/log/wtmp", string(wtmp), 0o644)
	write(t, root, "var/log/btmp", "", 0o000)

	procs := []model.Process{{PID: 10, Name: "sshd"}, {PID: 11, Name: "xrdp"}, {PID: 12, Name: "bash"}}
	conns := []model.Connection{{PID: 11, Listening: true, LocalPort: 3389, Reach: model.Internet}, {PID: 10, Listening: true, LocalPort: 22, Reach: model.Internet}, {PID: 10, Listening: true, LocalPort: 22, Reach: model.Internet}}
	a, gaps := Linux(procs, conns)

	if len(a.Root) != 2 || a.Root[1] != "toor" {
		t.Errorf("accounts with user id 0: %v", a.Root)
	}
	if len(a.People) != 1 || a.People[0] != "alex" || len(a.Admins) != 1 || a.Admins[0] != "alex" {
		t.Errorf("people %v admins %v", a.People, a.Admins)
	}
	nopass := 0
	for _, r := range a.SudoRules {
		if r.NoPassword {
			nopass++
		}
	}
	want := 3
	if os.Getuid() == 0 {
		want = 4 // root reads the locked file too
	}
	if len(a.SudoRules) != want || nopass != 1 || a.SudoRules[2].File != "/etc/sudoers.d/model-swap" {
		t.Errorf("sudo rules: %+v", a.SudoRules)
	}
	if os.Getuid() != 0 && (len(a.SudoUnread) != 1 || len(gaps) == 0) {
		t.Errorf("an unreadable sudoers file is not reported: %v %v", a.SudoUnread, gaps)
	}
	// sshd takes the first value it reads: the drop-in's "no" wins, and a
	// setting under Match does not count for everyone.
	if a.SSHPassword != model.No || a.SSHRoot != "prohibit-password" || !a.SSHRunning {
		t.Errorf("ssh: password %v root %q running %v", a.SSHPassword, a.SSHRoot, a.SSHRunning)
	}
	if len(a.SSHKeys) != 1 || a.SSHKeys[0].User != "alex" || a.SSHKeys[0].Keys != 2 {
		t.Errorf("authorized keys: %+v", a.SSHKeys)
	}
	if len(a.Remote) != 2 || a.Remote[0].Name != "sshd" || len(a.Remote[0].Ports) != 1 || a.Remote[1].Ports[0] != 3389 {
		t.Errorf("remote tools: %+v", a.Remote)
	}
	if !a.LoginsRead || len(a.Logins) != 1 || a.Logins[0].From != "100.77.1.2" || !a.Logins[0].When.Equal(time.Unix(1100, 0)) {
		t.Errorf("logins: %+v", a.Logins)
	}

	boots, err := Boots()
	if err != nil || len(boots) != 3 {
		t.Fatalf("boots: %v %+v", err, boots)
	}
	if boots[0].CleanBefore != model.No || boots[1].CleanBefore != model.Yes || boots[2].CleanBefore != model.NotKnown || boots[0].Kernel != "6.17.0-2" {
		t.Errorf("boots, newest first: %+v", boots)
	}
}
