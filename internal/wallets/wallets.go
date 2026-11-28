// Package wallets knows the cryptocurrency side of a PC: which wallets are
// on it, whether a wallet extension is the real one or a copy dressed up
// as it, where the wallet files are, and the names of the sites thieves
// copy. It never reads a wallet's contents, and never sends anything.
//
// Its catalogue is pure, so the rules that use it can be tested with
// made-up PCs. What it reads from the disk is in collect_windows.go.
package wallets

import (
	"strconv"
	"strings"
	"sync"

	"lazascope/internal/lists"
	"lazascope/internal/model"
	"lazascope/internal/winpath"
)

// brand is a wallet that comes as a browser extension, and how an
// extension's name claims to be it. The numbers its maker publishes for it
// are in the list wallet-extensions (internal/lists/plain/wallet-extensions.txt),
// which also says where they were read. A brand without numbers for a
// browser is not judged in that browser: a guess would call a real wallet
// a fake.
type brand struct {
	name   string
	claims func(name string) bool
}

// brands are those wallets, as the list wallet-brands has them
// (internal/lists/plain/wallet-brands.txt), which says for each how a name
// is recognised as its own.
var brands = sync.OnceValue(func() []brand {
	var out []brand
	for _, row := range lists.Rows("wallet-brands", 3) {
		theirs := lists.Items(row[2])
		some := func(fits func(name, word string) bool) func(string) bool {
			return func(name string) bool {
				for _, word := range theirs {
					if fits(name, word) {
						return true
					}
				}
				return false
			}
		}
		b := brand{name: row[0]}
		switch row[1] {
		case "has":
			b.claims = some(strings.Contains)
		case "word":
			b.claims = some(func(name, word string) bool { return words(name)[word] })
		case "own name":
			// A common word, so only a name that is the wallet's own counts:
			// the word alone, or as a whole word in a name with "wallet" in it.
			b.claims = some(func(name, word string) bool {
				return name == word || (words(name)[word] && strings.Contains(name, "wallet"))
			})
		default:
			panic("lazascope: the list wallet-brands does not say how the name of " + row[0] + " is recognised: " + row[1])
		}
		out = append(out, b)
	}
	return out
})

// words returns the words of a name, in small letters.
func words(name string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.FieldsFunc(name, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
		out[w] = true
	}
	return out
}

// Claim is what can be said about an extension's claim to be a wallet.
type Claim struct {
	Brand    string // the wallet it is, or says it is; "" when it is no wallet the catalogue knows
	Verified bool   // its number is one the wallet's maker publishes
	Fake     bool   // it takes the wallet's name, and its number is none of the maker's
}

// family is the store an extension's number comes from.
func family(browser string) string {
	b := strings.ToLower(browser)
	switch {
	case strings.Contains(b, "firefox"):
		return "firefox"
	case strings.Contains(b, "opera"):
		// Opera has a store of its own, with numbers of its own, which the
		// catalogue does not hold: no Opera extension is judged.
		return ""
	}
	return "chromium" // Chrome, Edge, Brave and Vivaldi take Chrome Web Store numbers
}

// numbers holds the real numbers of each wallet, by the wallet's name and
// then by the kind of browser, chromium or firefox.
var numbers = sync.OnceValue(func() map[string]map[string][]string {
	out := map[string]map[string][]string{}
	for _, row := range lists.Rows("wallet-extensions", 3) {
		if out[row[0]] == nil {
			out[row[0]] = map[string][]string{}
		}
		out[row[0]][row[1]] = append(out[row[0]][row[1]], row[2])
	}
	return out
})

func (b brand) ids(family string) []string { return numbers()[b.name][family] }

// Number returns the first number that a wallet's maker publishes for a
// browser, so that the made-up PC can show a real wallet. It is "" for a
// wallet or a browser the catalogue has no number for.
func Number(wallet, browser string) string {
	if ids := numbers()[wallet][family(browser)]; len(ids) > 0 {
		return ids[0]
	}
	return ""
}

// Judge says whether an extension is a wallet, and whether it is the real
// one. An extension is called a fake only for a wallet whose real numbers
// for that browser are known.
func Judge(x model.Extension) Claim {
	f := family(x.Browser)
	id := strings.ToLower(strings.TrimSpace(x.ID))
	for _, b := range brands() {
		for _, real := range b.ids(f) {
			if id == strings.ToLower(real) {
				return Claim{Brand: b.name, Verified: true}
			}
		}
	}
	name := strings.ToLower(x.Name)
	for _, b := range brands() {
		if b.claims(name) {
			return Claim{Brand: b.name, Fake: len(b.ids(f)) > 0}
		}
	}
	return Claim{}
}

// walletName reports whether an extension calls itself a wallet, for the
// list of wallets: a name with "wallet" or "crypto" in it.
func walletName(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "wallet") || words(n)["crypto"] || words(n)["web3"]
}

// folder is where a wallet program keeps its files, under one of the
// account's folders. The places are the programs' defaults, the same that
// published studies of password-stealing malware list as its targets.
type folder struct {
	wallet string
	under  string // appdata, localappdata or documents
	path   string
	keys   bool // the files can hold the keys to coins
}

// folders are those places, as the list wallet-folders has them.
var folders = sync.OnceValue(func() []folder {
	var out []folder
	for _, row := range lists.Rows("wallet-folders", 4) {
		out = append(out, folder{wallet: row[0], under: row[1], path: row[2], keys: row[3] == "keys"})
	}
	return out
})

// program is a wallet program: the wallet it belongs to, and whether it
// holds the keys to coins. The programs that go with a hardware wallet
// hold none.
type program struct {
	wallet string
	keys   bool
}

// programs are the wallet programs known by the name of their file, as
// the list wallet-programs has them (internal/lists/plain/wallet-programs.txt).
// A name with a star in it stands for every name that begins and ends as
// it does.
var programs = sync.OnceValue(func() (out struct {
	named map[string]program
	alike []struct {
		begins, ends string
		program
	}
}) {
	out.named = map[string]program{}
	for _, row := range lists.Rows("wallet-programs", 3) {
		p := program{wallet: row[1], keys: row[2] == "keys"}
		if begins, ends, star := strings.Cut(row[0], "*"); star {
			out.alike = append(out.alike, struct {
				begins, ends string
				program
			}{begins, ends, p})
			continue
		}
		out.named[row[0]] = p
	}
	return out
})

// programFor returns the wallet program a file is, going by its name.
func programFor(path string) (program, bool) {
	base := strings.ToLower(winpath.Base(path))
	all := programs()
	if p, ok := all.named[base]; ok {
		return p, true
	}
	for _, like := range all.alike {
		if len(base) >= len(like.begins)+len(like.ends) && strings.HasPrefix(base, like.begins) && strings.HasSuffix(base, like.ends) {
			return like.program, true
		}
	}
	return program{}, false
}

// Program returns the wallet a program file belongs to, if it is a wallet
// program the catalogue knows. Electrum's file carries its version in its
// name, such as electrum-4.5.8.exe.
func Program(path string) (string, bool) {
	p, ok := programFor(path)
	return p.wallet, ok
}

// Inventory lists the wallets in a look: the extensions that are wallets or
// say they are, the wallet programs that run or start, and the folders of
// wallet files found. found holds those folders, by wallet, as Collect
// reads them from the disk.
func Inventory(s *model.Snapshot, found []model.Wallet) []model.Wallet {
	var out []model.Wallet
	for i, e := range s.Startup {
		x := e.Extension
		if x == nil {
			continue
		}
		c := Judge(*x)
		if c.Brand == "" && !walletName(x.Name) {
			continue
		}
		name := x.Name
		if c.Verified {
			name = c.Brand
		}
		out = append(out, model.Wallet{Name: name, Kind: "Browser extension", Where: x.Browser + ", profile " + x.Profile,
			Verified: c.Verified, Keys: true, Ref: "startup:" + strconv.Itoa(i)})
	}
	seen := map[string]bool{}
	for _, p := range s.Processes {
		found, ok := programFor(p.File.Path)
		if !ok || seen[strings.ToLower(p.File.Path)] {
			continue
		}
		seen[strings.ToLower(p.File.Path)] = true
		out = append(out, model.Wallet{Name: found.wallet, Kind: "Program", Where: p.File.Path, Keys: found.keys, Ref: "process:" + strconv.Itoa(int(p.PID))})
	}
	for _, e := range s.Startup {
		found, ok := programFor(e.Works().Path)
		if !ok || seen[strings.ToLower(e.Works().Path)] || !e.Enabled {
			continue
		}
		seen[strings.ToLower(e.Works().Path)] = true
		out = append(out, model.Wallet{Name: found.wallet, Kind: "Program", Where: e.Works().Path, Keys: found.keys})
	}
	for _, w := range found {
		w.Synced = Synced(w.Where, s.Clouds)
		out = append(out, w)
	}
	return out
}

// Synced returns the cloud service that copies a path off the PC, if any.
func Synced(path string, clouds []model.CloudFolder) string {
	for _, c := range clouds {
		if c.Path != "" && (winpath.Under(path, c.Path) || winpath.Same(path, c.Path)) {
			return c.Service
		}
	}
	return ""
}
