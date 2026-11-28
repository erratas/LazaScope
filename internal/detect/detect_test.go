package detect

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	"lazascope/internal/lists"
)

// example is one program starting, and the detections it must set off.
type example struct {
	what string
	e    Event
	want string // the detections that fire, in order, or ""
}

// examples reads the commands the tests use. They are kept packed, in
// testdata/commands.pack, because a readable file of them is a list of
// attackers' commands: Microsoft Defender takes such a file off the disk,
// and with it the test. To read them, or to add one, see tools/lists.
func examples(t *testing.T) []example {
	t.Helper()
	data, err := os.ReadFile("testdata/commands.pack")
	if err != nil {
		t.Fatal(err)
	}
	packed, err := lists.Unpack(data)
	if err != nil {
		t.Fatal("testdata/commands.pack: ", err)
	}
	var out []example
	for _, line := range strings.Split(packed["commands"], "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 6 || parts[5] == "" {
			t.Fatalf("an example needs 6 parts, the last of them the detections it sets off or the word quiet: it has %d: %q", len(parts), line)
		}
		if parts[5] == "quiet" {
			parts[5] = "" // honest work, which must set nothing off
		}
		out = append(out, example{parts[0], Event{Name: parts[1], By: parts[2], Path: parts[3], Command: parts[4]}, parts[5]})
	}
	if len(out) == 0 {
		t.Fatal("testdata/commands.pack holds no examples")
	}
	return out
}

// Each detection fires on what it is written for and stays quiet on the
// honest work that looks most like it.
func TestDetections(t *testing.T) {
	fired := map[string]bool{}
	quiet := 0
	for _, c := range examples(t) {
		var got []string
		for _, a := range Check(c.e) {
			got = append(got, a.ID)
			fired[a.ID] = true
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: got %q, want %q", c.what, strings.Join(got, " "), c.want)
		}
		if c.want == "" {
			quiet++
		}
	}
	if quiet == 0 {
		t.Error("no example is honest work that must stay quiet")
	}
	for _, d := range All {
		if !fired[d.ID] {
			t.Errorf("no test makes %s fire", d.ID)
		}
		if d.Title == "" || d.Why == "" || len(d.Attack) == 0 {
			t.Errorf("%s is missing its title, its reason or its technique", d.ID)
		}
		for _, id := range d.Attack {
			if Techniques[id] == "" {
				t.Errorf("%s names %s, which has no name in the list", d.ID, id)
			}
		}
		text := strings.NewReplacer("antivirus", "").Replace(strings.ToLower(d.Title + d.Why))
		if strings.Contains(text, "virus") || strings.Contains(text, "infected") {
			t.Errorf("%s calls something a virus", d.ID)
		}
	}
}

// The pieces named in words.go are the pieces written in the list
// watch-words: the same names, in the same order, each with something to
// look for, and all in small letters, as a command line is when it is read.
func TestWordsMatchTheList(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "words.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var named []string
	for _, declared := range file.Decls {
		group, ok := declared.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			for _, name := range spec.(*ast.ValueSpec).Names {
				named = append(named, name.Name)
			}
		}
	}
	if len(named) == 0 || named[len(named)-1] != "words" {
		t.Fatalf("words.go should end its names with the count, words; it names %v", named)
	}
	named = named[:len(named)-1]
	pairs := lists.Pairs("watch-words")
	if len(pairs) != len(named) || len(named) != int(words) {
		t.Fatalf("the list has %d pieces, words.go names %d and counts %d", len(pairs), len(named), int(words))
	}
	seen := map[string]bool{}
	for i, pair := range pairs {
		if pair.Name != named[i] {
			t.Errorf("piece %d is %q in the list and %q in words.go", i+1, pair.Name, named[i])
		}
		if strings.TrimSpace(pair.Value) == "" {
			t.Errorf("the piece %s has nothing to look for", pair.Name)
		}
		if pair.Value != strings.ToLower(pair.Value) {
			t.Errorf("the piece %s (%q) would never match: it is not in small letters", pair.Name, pair.Value)
		}
		if seen[pair.Name] {
			t.Errorf("the piece %s is in the list twice", pair.Name)
		}
		seen[pair.Name] = true
		if word(i).text() != pair.Value {
			t.Errorf("the piece %s reads %q, not %q", pair.Name, word(i).text(), pair.Value)
		}
	}
}
