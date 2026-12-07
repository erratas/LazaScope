// Package scan takes one look at this PC: it runs the collectors, ties
// what they found together, then finds out who made every file they came
// across.
package scan

import (
	"fmt"

	"lazascope/internal/model"
)

// Parts chooses what a look takes in. The window asks for everything; the
// command-line tool can ask for one part.
type Parts struct {
	Startup, Processes, Connections, Guard, Health bool
}

// Everything is a look at all five.
var Everything = Parts{true, true, true, true, true}

// guard runs one collector. A fault inside it must not take the whole look
// down with it: the part it was reading is left empty, which the lights
// show as "could not be read", and a note says why.
func guard(area model.Area, what string, gaps *[]model.Gap, collect func()) {
	defer func() {
		if fault := recover(); fault != nil {
			*gaps = append(*gaps, model.Gap{Area: area, What: fmt.Sprintf("%s could not be read, because of an error inside LazaScope itself (%v). Please report it.", what, fault)})
		}
	}()
	collect()
}
