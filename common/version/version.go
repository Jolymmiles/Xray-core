package version

import "fmt"

// The fork stamps a release as year.month.day (Major.Minor.Patch, the
// numbers REALITY sends) and the UTC hour and minute (HHMM), which only
// core.Version() shows (.claude/skills/release/SKILL.md).
const (
	Major byte = 26
	Minor byte = 12
	Patch byte = 23
	HHMM       = 1733
)

func String() string {
	return fmt.Sprintf("%d.%d.%d", Major, Minor, Patch)
}
