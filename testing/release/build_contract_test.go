package release

import (
	"os"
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
// was added for (XTLS/Xray-core#6797).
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
}

// x/net v0.60.0 is the first whose wrapped HTTP/2 client coalesces the dials
// of requests that wait on one hung TLS handshake; an older one would bring
// the XHTTP connection burst back without the http2legacy tag
// (TestHTTP2ClientSharesOneDialWhileHandshakeHangs).
func TestXNetCoalescesHTTP2Dials(t *testing.T) {
	content, err := os.ReadFile(filepath.Join(repositoryRoot(t), "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`(?m)^\s*golang\.org/x/net v0\.(\d+)\.`).FindSubmatch(content)
	if match == nil {
		t.Fatal("go.mod requires no golang.org/x/net")
	}
	if minor, _ := strconv.Atoi(string(match[1])); minor < 60 {
		t.Fatalf("go.mod requires golang.org/x/net v0.%d, want v0.60.0 or later", minor)
	}
}

// No shipped build passes the http2legacy tag: binaries of one release use
// one HTTP/2 stack and one client fingerprint.
func TestShippedBuildsUseOneHTTP2Stack(t *testing.T) {
	root := repositoryRoot(t)
	for _, path := range []string{
		".github/workflows/release.yml",
		".github/docker/Dockerfile",
		".github/docker/Dockerfile.usa",
	} {
		content, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		builds := 0
		for number, line := range strings.Split(string(content), "\n") {
			if !strings.Contains(line, "go build ") {
				continue
			}
			builds++
			if strings.Contains(line, "http2legacy") {
				t.Errorf("%s:%d builds with the http2legacy tag: %s", path, number+1, strings.TrimSpace(line))
			}
		}
		if builds == 0 {
			t.Errorf("%s has no go build", path)
		}
	}
}
