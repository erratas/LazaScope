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
	write(t, root, "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 2222\nPasswordAuthentication yes\nMatch User bob\n  PermitRootLogin yes\n", 0o644)
	write(t, root, "etc/ssh/sshd_config.d/50-local.conf", "PasswordAuthentication no\n", 0o644)
	write(t, root, "home/alex/.ssh/authorized_keys", "# mine\nssh-ed25519 AAAA one\nssh-rsa BBBB two\n", 0o600)

	var wtmp []byte
	wtmp = append(wtmp, record(8, "pts/0", "", "", 1000)...) // a closed session
	wtmp = append(wtmp, record(userProcess, "pts/0", "alex", "100.77.1.2", 1100)...)
	write(t, root, "var/log/wtmp", string(wtmp), 0o644)
	write(t, root, "var/log/btmp", "", 0o000)

	// As on Venus: sshd and xrdp run as root, so without root their own
	// sockets show up with no owner; kdeconnectd runs as the user.
	procs := []model.Process{{PID: 10, Name: "sshd", User: "root"}, {PID: 11, Name: "xrdp", User: "root"}, {PID: 12, Name: "bash", User: "alex"}, {PID: 13, Name: "kdeconnectd", User: "alex"}, {PID: 14, Name: "x11vnc", User: "root"}}
	conns := []model.Connection{
		{Protocol: "TCP", Listening: true, LocalPort: 3389, Reach: model.Internet},
		{Protocol: "TCP", Listening: true, LocalPort: 2222, Reach: model.Internet},
		{Protocol: "TCP", Listening: true, LocalPort: 2222, Reach: model.Internet},
		{Protocol: "TCP", Listening: true, LocalPort: 22, Reach: model.Internet}, // not sshd's: its config moved it to 2222
		{PID: 13, Process: "kdeconnectd", Protocol: "TCP", Listening: true, LocalPort: 1716, Reach: model.LocalNetwork},
		{PID: 13, Process: "kdeconnectd", Protocol: "UDP", Listening: true, LocalPort: 1716, Reach: model.LocalNetwork},
		{PID: 13, Process: "kdeconnectd", Protocol: "UDP", Listening: true, LocalPort: 41640, Reach: model.LocalNetwork},
		{PID: 13, Process: "kdeconnectd", Protocol: "UDP", Listening: true, LocalPort: 53704, Reach: model.LocalNetwork},
	}
	a, gaps := Linux(procs, conns, "alex", false)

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
	tools := map[string]model.RemoteTool{}
	for _, tool := range a.Remote {
		tools[tool.Name] = tool
	}
	if ssh := tools["sshd"]; !ssh.Guessed || len(ssh.Ports) != 1 || ssh.Ports[0] != 2222 {
		t.Errorf("sshd, on the port its config names: %+v", ssh)
	}
	if rdp := tools["xrdp"]; !rdp.Guessed || len(rdp.Ports) != 1 || rdp.Ports[0] != 3389 {
		t.Errorf("xrdp: %+v", rdp)
	}
	if kde := tools["kdeconnectd"]; kde.Guessed || len(kde.Ports) != 1 || kde.Ports[0] != 1716 || kde.ShortLived != 2 {
		t.Errorf("kdeconnectd, its own sockets seen: %+v", kde)
	}
	if vnc := tools["x11vnc"]; !vnc.PortsUnknown || len(vnc.Ports) != 0 {
		t.Errorf("x11vnc, nothing on its usual port: %+v", vnc)
	}
	// As root every socket has its owner, and nothing is guessed.
	b, _ := Linux(procs, conns, "root", true)
	for _, tool := range b.Remote {
		if tool.Guessed || tool.PortsUnknown {
			t.Errorf("guessed as root: %+v", tool)
		}
	}
	if !a.LoginsRead || len(a.Logins) != 1 || a.Logins[0].From != "100.77.1.2" || !a.Logins[0].When.Equal(time.Unix(1100, 0)) {
		t.Errorf("logins: %+v", a.Logins)
	}

}
