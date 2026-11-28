package rules

import (
	"os"
	"regexp"
	"testing"
)

// Every group that Scrambled asks the list command-signs for is there, and
// every group of the list is asked for. Two of the groups are only asked
// for on some command lines, so a name typed wrongly would otherwise stop
// the program on those lines alone.
func TestCommandSignGroups(t *testing.T) {
	code, err := os.ReadFile("scrambled.go")
	if err != nil {
		t.Fatal(err)
	}
	asked := map[string]bool{}
	for _, found := range regexp.MustCompile(`hidingWords\("([^"]+)"\)`).FindAllStringSubmatch(string(code), -1) {
		asked[found[1]] = true
	}
	if len(asked) == 0 {
		t.Fatal("scrambled.go asks for no group of the list command-signs")
	}
	have := commandSigns()
	for group := range asked {
		if len(have[group]) == 0 {
			t.Errorf("scrambled.go asks for the group %q, which the list command-signs does not have", group)
			continue
		}
		if len(hidingWords(group)) == 0 {
			t.Errorf("the group %q has no words", group)
		}
	}
	for group := range have {
		if !asked[group] {
			t.Errorf("the list command-signs has a group %q that scrambled.go never asks for", group)
		}
	}
}
