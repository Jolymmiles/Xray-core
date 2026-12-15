package release

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Every shipped or release-tested binary is built with Go 1.27.5. Builds no
// longer pass -tags http2legacy (docs/FORK.md): x/net wraps net/http for
// HTTP/2 since Go 1.27, as in upstream builds, and since v0.60.0 its client
// shares one pending dial again while a TLS handshake hangs, which the tag
// was added for (XTLS/Xray-core#6797). Every setup-go step of the workflows
// takes the version from go.mod, so no job builds with another toolchain.
func TestReleaseBuildsUseGo1275(t *testing.T) {
	root := repositoryRoot(t)
	for _, check := range []struct {
		path     string
		required []string
	}{
		{"go.mod", []string{"\ngo 1.27.5\n"}},
		{".github/workflows/test.yml", []string{"check-vet:", "run: go vet ./..."}},
		{".github/docker/Dockerfile", []string{"golang:1.27.5 "}},
		{".github/docker/Dockerfile.usa", []string{"golang:1.27.5 "}},
	} {
		assertFileContains(t, filepath.Join(root, filepath.FromSlash(check.path)), check.required)
	}
	if regexp.MustCompile(`(?m)^toolchain `).Match(readFile(t, filepath.Join(root, "go.mod"))) {
		t.Error("go.mod names a toolchain other than its go version")
	}
	workflows, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range workflows {
		lines := strings.Split(string(readFile(t, path)), "\n")
		for i, line := range lines {
			name := filepath.Base(path)
			if strings.Contains(line, "go-version:") {
				t.Errorf("%s:%d sets a Go version instead of go.mod's: %s", name, i+1, strings.TrimSpace(line))
			}
			if !strings.Contains(line, "uses: actions/setup-go") {
				continue
			}
			found := false
			for _, next := range lines[i+1 : min(i+6, len(lines))] {
				if strings.Contains(next, "go-version-file: go.mod") {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s:%d sets up Go without go-version-file: go.mod", name, i+1)
			}
		}
	}
}

// x/net v0.60.0 is the first whose wrapped HTTP/2 client coalesces the dials
// of requests that wait on one hung TLS handshake; an older one would bring
// the XHTTP connection burst back without the http2legacy tag
// (TestHTTP2ClientSharesOneDialWhileHandshakeHangs). The version checked is
// the one the build selects, a replace directive included.
func TestXNetCoalescesHTTP2Dials(t *testing.T) {
	command := exec.Command("go", "list", "-m", "-f", "{{if .Replace}}{{.Replace.Version}}{{else}}{{.Version}}{{end}}", "golang.org/x/net")
	command.Dir = repositoryRoot(t)
	output, err := command.Output()
	if err != nil {
		t.Fatalf("go list golang.org/x/net: %v", err)
	}
	version := strings.TrimSpace(string(output))
	match := regexp.MustCompile(`^v0\.(\d+)\.`).FindStringSubmatch(version)
	if match == nil {
		t.Fatalf("the build selects golang.org/x/net %q, want v0.60.0 or later", version)
	}
	if minor, _ := strconv.Atoi(match[1]); minor < 60 {
		t.Fatalf("the build selects golang.org/x/net %s, want v0.60.0 or later", version)
	}
}

// Nothing that builds, tests or gates a release passes the http2legacy tag,
// by flag or GOFLAGS: binaries of one release use one HTTP/2 stack and one
// client fingerprint, and the gates test that stack.
func TestShippedBuildsUseOneHTTP2Stack(t *testing.T) {
	root := repositoryRoot(t)
	paths := []string{
		".github/docker/Dockerfile",
		".github/docker/Dockerfile.usa",
		"testing/gates.sh",
		"testing/release/structural_presence.sh",
	}
	workflows, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range workflows {
		rel, _ := filepath.Rel(root, path)
		paths = append(paths, filepath.ToSlash(rel))
	}
	for _, path := range paths {
		for number, line := range strings.Split(string(readFile(t, filepath.Join(root, filepath.FromSlash(path)))), "\n") {
			if strings.Contains(line, "http2legacy") {
				t.Errorf("%s:%d passes the http2legacy tag: %s", path, number+1, strings.TrimSpace(line))
			}
		}
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}
