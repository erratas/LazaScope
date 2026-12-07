// Package accounts reads who can get into a Linux PC: who may become root,
// whether SSH lets people in with a password, which remote-access programs
// run, and who signed in lately. It also reads the PC's starts and clean
// shutdowns from the same login records. It reads files only.
package accounts

import (
	"bufio"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"lazascope/internal/model"
)

// Root is where the system's files are; tests point it at a made-up tree.
var Root = "/"

func at(rel string) string { return filepath.Join(Root, rel) }

// shown is a path as it is on the PC, without the test root.
func shown(p string) string {
	rel, err := filepath.Rel(Root, p)
	if err != nil {
		return p
	}
	return "/" + filepath.ToSlash(rel)
}

// remoteTools are programs that let someone use or reach the PC from elsewhere.
var remoteTools = map[string]string{
	"sshd": "SSH server: remote sign-in to a terminal", "xrdp": "Remote Desktop (RDP) server",
	"krfb": "KDE desktop sharing (VNC)", "krfb-virtualmonitor": "KDE desktop sharing (VNC)", "x11vnc": "VNC server", "Xvnc": "VNC server",
	"vino-server": "GNOME desktop sharing (VNC)", "gnome-remote-de": "GNOME Remote Desktop", "kdeconnectd": "KDE Connect: links phones to the PC",
	"rustdesk": "RustDesk remote control", "anydesk": "AnyDesk remote control", "teamviewerd": "TeamViewer remote control",
	"tailscaled": "Tailscale private network", "zerotier-one": "ZeroTier private network", "ngrok": "ngrok tunnel to the internet",
	"cloudflared": "Cloudflare tunnel to the internet", "frpc": "frp tunnel to the internet", "chisel": "chisel tunnel",
}

// Linux reads the accounts and remote access. processes are the running
// programs and connections the look already read, to see what runs and listens.
func Linux(processes []model.Process, connections []model.Connection) (model.LinuxAccounts, []model.Gap) {
	var a model.LinuxAccounts
	var gaps []model.Gap

	for _, line := range lines(at("etc/passwd")) {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		if f[2] == "0" {
			a.Root = append(a.Root, f[0])
		}
		uid := atoi(f[2])
		if uid >= 1000 && uid < 60000 && !strings.HasSuffix(f[6], "nologin") && !strings.HasSuffix(f[6], "false") {
			a.People = append(a.People, f[0])
		}
	}
	seen := map[string]bool{}
	for _, line := range lines(at("etc/group")) {
		f := strings.Split(line, ":")
		if len(f) < 4 || (f[0] != "sudo" && f[0] != "admin" && f[0] != "wheel") {
			continue
		}
		for _, m := range strings.Split(f[3], ",") {
			if m != "" && !seen[m] {
				seen[m] = true
				a.Admins = append(a.Admins, m)
			}
		}
	}

	for _, file := range append([]string{at("etc/sudoers")}, glob("etc/sudoers.d/*")...) {
		if filepath.Base(file) == "README" {
			continue
		}
		f, err := os.Open(file)
		if err != nil {
			a.SudoUnread = append(a.SudoUnread, shown(file))
			continue
		}
		scan := bufio.NewScanner(f)
		for scan.Scan() {
			l := strings.TrimSpace(scan.Text())
			if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "Defaults") || strings.HasPrefix(l, "@include") || strings.Contains(l, "_Alias") {
				continue
			}
			if strings.Contains(l, "=") {
				a.SudoRules = append(a.SudoRules, model.SudoRule{File: shown(file), Line: l, NoPassword: strings.Contains(l, "NOPASSWD")})
			}
		}
		f.Close()
	}
	if len(a.SudoUnread) > 0 {
		gaps = append(gaps, model.Gap{Area: model.Accounts, What: "Some sudo rules can only be read as root (" + strings.Join(a.SudoUnread, ", ") + ")."})
	}

	// SSH: what the server allows. sshd takes the first value it reads, and
	// reads the files in sshd_config.d before the rest of sshd_config.
	password, root := "", ""
	var conf []string
	main := lines(at("etc/ssh/sshd_config"))
	for _, l := range main {
		if strings.HasPrefix(strings.ToLower(l), "include") {
			for _, pattern := range strings.Fields(l)[1:] {
				if !strings.HasPrefix(pattern, "/") {
					pattern = "/etc/ssh/" + pattern
				}
				matches, _ := filepath.Glob(at(pattern))
				sort.Strings(matches)
				for _, m := range matches {
					conf = append(conf, lines(m)...)
				}
			}
		}
	}
	conf = append(conf, main...)
	for _, l := range conf {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "passwordauthentication":
			if password == "" {
				password = strings.ToLower(f[1])
			}
		case "permitrootlogin":
			if root == "" {
				root = f[1]
			}
		case "match":
			goto done // settings after Match apply to some connections only
		}
	}
done:
	if len(conf) > 0 {
		a.SSHPassword = model.Say(password != "no")
		if root == "" {
			root = "prohibit-password"
		}
		a.SSHRoot = root
	}

	homes := map[string]string{}
	for _, line := range lines(at("etc/passwd")) {
		f := strings.Split(line, ":")
		if len(f) >= 6 && (f[0] == "root" || contains(a.People, f[0])) {
			homes[f[0]] = f[5]
		}
	}
	names := make([]string, 0, len(homes))
	for n := range homes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := at(strings.TrimPrefix(homes[n], "/") + "/.ssh/authorized_keys")
		f, err := os.Open(p)
		if err != nil {
			if !os.IsNotExist(err) {
				a.SSHKeys = append(a.SSHKeys, model.AuthorizedKeys{User: n})
			}
			continue
		}
		keys := 0
		scan := bufio.NewScanner(f)
		for scan.Scan() {
			if l := strings.TrimSpace(scan.Text()); l != "" && !strings.HasPrefix(l, "#") {
				keys++
			}
		}
		f.Close()
		a.SSHKeys = append(a.SSHKeys, model.AuthorizedKeys{User: n, Keys: keys, Readable: true})
	}

	// Remote access programs that run, and the ports they wait on.
	ports := map[uint32][]int{}
	for _, c := range connections {
		if c.Listening && c.Reach != model.ThisPC {
			ports[c.PID] = append(ports[c.PID], c.LocalPort)
		}
	}
	tools := map[string]*model.RemoteTool{}
	for _, p := range processes {
		what, ok := remoteTools[p.Name]
		if !ok {
			continue
		}
		t := tools[p.Name]
		if t == nil {
			t = &model.RemoteTool{Name: p.Name, What: what, Running: true}
			tools[p.Name] = t
		}
		for _, port := range ports[p.PID] {
			if !containsInt(t.Ports, port) {
				t.Ports = append(t.Ports, port)
			}
		}
		if p.Name == "sshd" {
			a.SSHRunning = true
		}
	}
	for _, t := range tools {
		sort.Ints(t.Ports)
		a.Remote = append(a.Remote, *t)
	}
	sort.Slice(a.Remote, func(i, j int) bool { return a.Remote[i].Name < a.Remote[j].Name })

	// Sign-ins: wtmp for successful ones, btmp (root only) for failed ones.
	if records, err := ReadUtmp(at("var/log/wtmp")); err == nil {
		a.LoginsRead = true
		for i := len(records) - 1; i >= 0 && len(a.Logins) < 50; i-- {
			r := records[i]
			if r.Type == userProcess && r.User != "" {
				a.Logins = append(a.Logins, model.Login{When: r.When, User: r.User, From: r.Host, Terminal: r.Line})
			}
		}
	}
	if records, err := ReadUtmp(at("var/log/btmp")); err == nil {
		a.FailedRead = true
		a.Failed = len(records)
		for i := len(records) - 1; i >= 0 && len(a.FailedRecent) < 20; i-- {
			r := records[i]
			a.FailedRecent = append(a.FailedRecent, model.Login{When: r.When, User: r.User, From: r.Host, Terminal: r.Line})
		}
	} else if !os.IsNotExist(err) {
		gaps = append(gaps, model.Gap{Area: model.Accounts, What: "Failed sign-in attempts (in /var/log/btmp) can only be read as root."})
	}
	return a, gaps
}

// Utmp record types.
const (
	runLevel    = 1
	bootTime    = 2
	userProcess = 7
)

// Utmp is one record of wtmp or btmp.
type Utmp struct {
	Type int16
	Line string
	User string
	Host string
	When time.Time
}

// recordSize is the size of a glibc utmp record on 64-bit x86 and ARM.
const recordSize = 384

// ReadUtmp reads a wtmp or btmp file, oldest record first.
func ReadUtmp(path string) ([]Utmp, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Utmp
	buf := make([]byte, recordSize)
	for {
		if _, err := io.ReadFull(f, buf); err != nil {
			break
		}
		le := binary.LittleEndian
		r := Utmp{
			Type: int16(le.Uint16(buf[0:])),
			Line: cstr(buf[8:40]),
			User: cstr(buf[44:76]),
			Host: cstr(buf[76:332]),
			When: time.Unix(int64(int32(le.Uint32(buf[340:]))), int64(int32(le.Uint32(buf[344:])))*1000),
		}
		out = append(out, r)
	}
	return out, nil
}

// Boots reads the PC's starts from wtmp, newest first, each with whether
// the PC was shut down properly before it: a start with no shutdown
// record since the start before it means a crash, a freeze or lost power.
func Boots() ([]model.Boot, error) {
	records, err := ReadUtmp(at("var/log/wtmp"))
	if err != nil {
		return nil, err
	}
	var boots []model.Boot
	sawBoot, shutdown := false, false
	for _, r := range records {
		switch {
		case r.Type == runLevel && r.User == "shutdown":
			shutdown = true
		case r.Type == bootTime:
			b := model.Boot{When: r.When, Kernel: r.Host, CleanBefore: model.NotKnown}
			if sawBoot {
				b.CleanBefore = model.Say(shutdown)
			}
			boots = append(boots, b)
			sawBoot, shutdown = true, false
		}
	}
	for i, j := 0, len(boots)-1; i < j; i, j = i+1, j-1 {
		boots[i], boots[j] = boots[j], boots[i]
	}
	return boots, nil
}

func cstr(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return strings.TrimSpace(string(b))
}

func lines(p string) []string {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		l := strings.TrimSpace(scan.Text())
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func glob(rel string) []string {
	m, _ := filepath.Glob(at(rel))
	return m
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return -1
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func containsInt(list []int, n int) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}
