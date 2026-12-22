package release

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Go-version contract counts every way a workflow step runs go: a go
// command after -C <dir>, go tool and the other subcommands, and a tracked
// script that runs go, directly or through another script. A step that does
// any of these before setup-go fails the contract.
func TestWorkflowJobsSeeEveryGoInvocation(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "scripts/gate.sh", "#!/bin/sh\nset -eu\n# go test in a comment does not count\nscripts/inner.sh\n")
	writeFixture(t, root, "scripts/inner.sh", "#!/bin/sh\nif [ \"$(go env GOOS)\" = linux ]; then echo ok; fi\n")
	writeFixture(t, root, "scripts/plain.sh", "#!/bin/sh\necho no toolchain here\n")
	writeFixture(t, root, "scripts/loop-a.sh", "#!/bin/sh\nscripts/loop-b.sh\n")
	writeFixture(t, root, "scripts/loop-b.sh", "#!/bin/sh\nscripts/loop-a.sh\n")

	for _, tc := range []struct {
		name, run string
		runsGo    bool
	}{
		{"go -C dir build", "go -C .interop/sing-box build -trimpath ./cmd/sing-box", true},
		{"go -C=dir build", "go -C=.interop/mihomo build .", true},
		{"go tool", "go tool gotestsum --format testname -- ./...", true},
		{"go env in a substitution", `echo "$(go env GOOS)"`, true},
		{"go version", "go version -m build_assets/xray", true},
		{"script that runs go", "scripts/gate.sh linux", true},
		{"script run with ./ and bash", "bash ./scripts/gate.sh", true},
		{"script that runs no go", "scripts/plain.sh", false},
		{"scripts that only call each other", "scripts/loop-a.sh", false},
		{"missing script", "scripts/absent.sh", false},
		{"no go", "echo go-version-file go.mod", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jobs := workflowJobs(goFixtureWorkflow(tc.run), newGoDetector(root))
			if len(jobs) != 1 {
				t.Fatalf("jobs = %d, want 1", len(jobs))
			}
			job := jobs[0]
			if job.runsGo != tc.runsGo {
				t.Fatalf("runsGo = %v, want %v for %q", job.runsGo, tc.runsGo, tc.run)
			}
			if tc.runsGo && !job.goBeforeSetup {
				t.Fatalf("a step before setup-go runs %q, but the job does not count it before setup", tc.run)
			}
		})
	}
}

// goFixtureWorkflow is one job whose first step runs run and whose second
// sets Go up from go.mod.
func goFixtureWorkflow(run string) []string {
	return strings.Split(`name: fixture
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Run before setup
        run: |
          `+run+`
      - name: Set up Go
        uses: actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e # v7
        with:
          go-version-file: go.mod
`, "\n")
}

func writeFixture(t *testing.T, root, path, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}
