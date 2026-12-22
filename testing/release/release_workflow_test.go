package release

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// releaseWorkflows build or gate what the fork publishes.
var releaseWorkflows = []string{
	".github/workflows/release.yml",
	".github/workflows/pre-release-validation.yml",
}

// The fork publishes Linux binaries only (e4280d48): every job of the release
// workflow that sets GOOS, in its matrix or its env, sets linux. A synced
// upstream job that builds Windows, BSD or another OS fails here.
func TestReleaseWorkflowBuildsLinuxOnly(t *testing.T) {
	root := repositoryRoot(t)
	var workflow struct {
		Jobs map[string]struct {
			Env      map[string]string
			Strategy struct {
				Matrix map[string]any
			}
		}
	}
	content := readFile(t, filepath.Join(root, ".github", "workflows", "release.yml"))
	if err := yaml.Unmarshal(content, &workflow); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}
	if len(workflow.Jobs) == 0 {
		t.Fatal("release.yml has no jobs")
	}
	sawLinux := false
	for name, job := range workflow.Jobs {
		for _, goos := range matrixValues(job.Strategy.Matrix, "goos") {
			if goos != "linux" {
				t.Errorf("release.yml job %s builds GOOS %s, want linux only", name, goos)
				continue
			}
			sawLinux = true
		}
		if goos, ok := job.Env["GOOS"]; ok && !strings.HasPrefix(goos, "${{") && goos != "linux" {
			t.Errorf("release.yml job %s sets GOOS %s, want linux only", name, goos)
		}
	}
	if !sawLinux {
		t.Error("release.yml has no job whose matrix builds linux")
	}
}

// matrixValues returns the values a strategy matrix gives key, from its own
// list and from every include entry.
func matrixValues(matrix map[string]any, key string) []string {
	var values []string
	if list, ok := matrix[key].([]any); ok {
		for _, value := range list {
			values = append(values, fmt.Sprint(value))
		}
	}
	if includes, ok := matrix["include"].([]any); ok {
		for _, include := range includes {
			if entry, ok := include.(map[string]any); ok {
				if value, ok := entry[key]; ok {
					values = append(values, fmt.Sprint(value))
				}
			}
		}
	}
	sort.Strings(values)
	return values
}

var (
	usesLine      = regexp.MustCompile(`^\s*(?:- )?uses:\s*['"]?([^'"\s#]+)`)
	pinnedByShaRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$`)
)

// Every action a release workflow uses is pinned by a full commit SHA, so a
// moved tag cannot change what builds or uploads a release. Local actions
// (./path) are part of the checkout and need no pin.
func TestReleaseWorkflowActionsArePinnedBySHA(t *testing.T) {
	root := repositoryRoot(t)
	for _, path := range releaseWorkflows {
		lines := strings.Split(string(readFile(t, filepath.Join(root, filepath.FromSlash(path)))), "\n")
		uses := 0
		for number, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			match := usesLine.FindStringSubmatch(line)
			if match == nil {
				continue
			}
			uses++
			if strings.HasPrefix(match[1], "./") {
				continue
			}
			if !pinnedByShaRe.MatchString(match[1]) {
				t.Errorf("%s:%d uses %s, want an action pinned by a 40-hex commit SHA", path, number+1, match[1])
			}
		}
		if uses == 0 {
			t.Errorf("%s uses no action; the pin check found nothing to check", path)
		}
	}
}
