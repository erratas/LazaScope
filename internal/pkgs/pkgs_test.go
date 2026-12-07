package pkgs

import (
	"os"
	"path/filepath"
	"testing"
)

// A made-up system: coreutils owns /bin/ls (recorded the pre-merge way) and
// /usr/bin/cat, with checksums; /usr/bin/cat has been changed since.
func fakeRoot(t *testing.T) string {
	root := t.TempDir()
	write := func(rel, text string) {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("usr/bin/ls", "ls program")
	write("usr/bin/cat", "cat program, altered")
	write("usr/local/bin/mine", "my own")
	write("var/lib/dpkg/info/coreutils.list", "/.\n/bin\n/bin/ls\n/usr/bin/cat\n")
	// md5("ls program") and md5("cat program")
	write("var/lib/dpkg/info/coreutils.md5sums", "2e1fd2c7a6ac7d9b5e55c5d2aa1f4b4f  bin/ls\n8cbd6b4ad73d3e44e39cdf8d8ee39fd5  usr/bin/cat\n")
	write("var/lib/dpkg/info/libfoo1:amd64.list", "/usr/lib/x86_64-linux-gnu/libfoo.so.1\n")
	return root
}

func TestIdentify(t *testing.T) {
	Root = fakeRoot(t)
	defer func() { Root = "/" }()
	lsSum, _ := md5File(filepath.Join(Root, "usr/bin/ls"))
	os.WriteFile(filepath.Join(Root, "var/lib/dpkg/info/coreutils.md5sums"), []byte(lsSum+"  bin/ls\n8cbd6b4ad73d3e44e39cdf8d8ee39fd5  usr/bin/cat\n"), 0o644)

	got := Identify([]string{"/usr/bin/ls", "/usr/bin/cat", "/usr/local/bin/mine", "/snap/firefox/7000/usr/lib/firefox/firefox", "/snap/hello/x1/bin/hello", "/usr/bin/gone (deleted)"})
	if p := got["/usr/bin/ls"]; p.Source != "apt" || p.Name != "coreutils" || !p.Checked || p.Changed {
		t.Errorf("ls: %+v", p)
	}
	if p := got["/usr/bin/cat"]; !p.Checked || !p.Changed {
		t.Errorf("cat should show as changed: %+v", p)
	}
	if p := got["/usr/local/bin/mine"]; p.Source != "" {
		t.Errorf("own program claimed by a package: %+v", p)
	}
	if p := got["/snap/firefox/7000/usr/lib/firefox/firefox"]; p.Source != "snap" || p.Name != "firefox" {
		t.Errorf("snap: %+v", p)
	}
	if p := got["/snap/hello/x1/bin/hello"]; p.Source != "local snap" {
		t.Errorf("local snap: %+v", p)
	}
	if _, ok := got["/usr/bin/gone (deleted)"]; ok {
		t.Error("a deleted file was looked up")
	}
}

func TestIdentifyOnThisSystem(t *testing.T) {
	if _, err := os.Stat("/var/lib/dpkg/info"); err != nil {
		t.Skip("not a Debian-family system")
	}
	got := Identify([]string{"/usr/bin/ls"})
	if p := got["/usr/bin/ls"]; p.Source != "apt" || !p.Checked || p.Changed {
		t.Errorf("/usr/bin/ls on this system: %+v", p)
	}
}
