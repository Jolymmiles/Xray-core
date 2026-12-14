package version

import "fmt"

// The fork stamps a release as year.month.day (Major.Minor.Patch, the
// numbers REALITY sends) and the UTC hour and minute (HHMM), which only
// core.Version() shows (.claude/skills/release/SKILL.md).
const (
	Major byte = 26
	Minor byte = 11
	Patch byte = 10
	HHMM       = 1249
)

func String() string {
	return fmt.Sprintf("%d.%d.%d", Major, Minor, Patch)
}
