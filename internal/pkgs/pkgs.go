// Package pkgs finds out where a Linux program file came from: an apt
// package (and whether the file still matches the checksum apt recorded
// when it was installed), a snap from the Snap Store, a snap installed
// without the store's signature, or none of these.
//
// It reads apt's own records in /var/lib/dpkg/info and the snaps mounted
// under /snap. It starts no other program and changes nothing. A checksum
// that matches says the file is the one the package shipped; it is not a
// signature, but on Linux it is the closest thing every system has.
package pkgs

import (
	"bufio"
	"crypto/md5"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"

	"lazascope/internal/model"
)

// Root is where the system's files are; tests point it at a made-up one.
var Root = "/"

// usrMerged lists the folders that live under /usr on a merged system,
// where apt may record /bin/ls for the file at /usr/bin/ls.
var usrMerged = []string{"bin", "sbin", "lib", "lib32", "lib64", "libx32"}

// names gives every spelling apt may have used for a path.
func names(path string) []string {
	out := []string{path}
	for _, dir := range usrMerged {
		if rest, ok := strings.CutPrefix(path, "/usr/"+dir+"/"); ok {
			out = append(out, "/"+dir+"/"+rest)
		}
		if rest, ok := strings.CutPrefix(path, "/"+dir+"/"); ok {
			out = append(out, "/usr/"+dir+"/"+rest)
		}
	}
	return out
}

// Identify says where each of the given files came from. Files that are
// not on disk, or that no package names, get an empty Package.
func Identify(paths []string) map[string]model.Package {
	found := map[string]model.Package{}
	want := map[string]string{} // spelling -> path asked about
	for _, p := range paths {
		if p == "" || strings.HasSuffix(p, " (deleted)") {
			continue
		}
		if snap, ok := snapOf(p); ok {
			found[p] = snap
			continue
		}
		for _, n := range names(p) {
			want[n] = p
		}
	}
	if len(want) == 0 {
		return found
	}
	info := filepath.Join(Root, "var/lib/dpkg/info")
	lists, _ := filepath.Glob(filepath.Join(info, "*.list"))
	owner := map[string]string{} // path -> .list base name without .list
	for _, list := range lists {
		f, err := os.Open(list)
		if err != nil {
			continue
		}
		scan := bufio.NewScanner(f)
		scan.Buffer(make([]byte, 64*1024), 1024*1024)
		base := strings.TrimSuffix(filepath.Base(list), ".list")
		for scan.Scan() {
			if p, ok := want[scan.Text()]; ok {
				if _, done := owner[p]; !done {
					owner[p] = base
				}
			}
		}
		f.Close()
	}
	// Each owning package's checksums, read once.
	sums := map[string]map[string]string{}
	for p, base := range owner {
		pkg := model.Package{Source: "apt", Name: strings.SplitN(base, ":", 2)[0]}
		if _, read := sums[base]; !read {
			sums[base] = readSums(filepath.Join(info, base+".md5sums"))
		}
		var recorded string
		for _, n := range names(p) {
			if sum, ok := sums[base][strings.TrimPrefix(n, "/")]; ok {
				recorded = sum
				break
			}
		}
		if recorded != "" {
			if actual, err := md5File(filepath.Join(Root, p)); err == nil {
				pkg.Checked, pkg.Changed = true, actual != recorded
			}
		}
		found[p] = pkg
	}
	return found
}

// snapOf names the snap a file under /snap/<name>/<revision>/ belongs to.
// A revision that starts with x was installed from a file, without the
// Snap Store's signature.
func snapOf(path string) (model.Package, bool) {
	rest, ok := strings.CutPrefix(path, "/snap/")
	if !ok {
		return model.Package{}, false
	}
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 3 || parts[0] == "bin" {
		return model.Package{}, false
	}
	name, revision := parts[0], parts[1]
	if strings.HasPrefix(revision, "x") {
		return model.Package{Source: "local snap", Name: name}, true
	}
	return model.Package{Source: "snap", Name: name}, true
}

func readSums(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	scan.Buffer(make([]byte, 64*1024), 1024*1024)
	for scan.Scan() {
		sum, file, ok := strings.Cut(scan.Text(), "  ")
		if ok && len(sum) == 32 {
			out[file] = sum
		}
	}
	return out
}

func md5File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Describe puts a package in a few words, for the Maker column.
func Describe(p model.Package) string {
	switch p.Source {
	case "apt":
		switch {
		case p.Changed:
			return "apt: " + p.Name + " (changed since installed)"
		case p.Checked:
			return "apt: " + p.Name
		}
		return "apt: " + p.Name + " (no checksum to compare)"
	case "snap":
		return "Snap Store: " + p.Name
	case "local snap":
		return "Snap installed from a file: " + p.Name
	}
	return "Not from a package"
}
