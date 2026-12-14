package release

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Every shipped or release-tested binary is built with Go 1.27.3 and
// `-tags http2legacy`, which keeps x/net's own HTTP/2 client and server.
// Without the tag, Go 1.27's x/net http2.Transport wraps net/http: before
// x/net v0.60.0 it dialed once per request while a TLS handshake hung,
// defeating XHTTP's xmux.maxConnections (XTLS/Xray-core#6797), and it still
// changes the XHTTP client's SETTINGS and its redial pacing after a reset
// (docs/FORK.md).
func TestReleaseBuildsUseGo1273AndHTTP2Legacy(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("source path unavailable")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "..", ".."))
	for _, check := range []struct {
		path     string
		required []string
	}{
		{"go.mod", []string{"\ngo 1.27.3\n"}},
		{".github/workflows/release.yml", []string{"go build -tags http2legacy "}},
		{".github/workflows/test.yml", []string{"GOFLAGS: -tags=http2legacy", "check-vet:", "run: go vet ./..."}},
		{".github/workflows/pre-release-validation.yml", []string{"GOFLAGS: -tags=http2legacy"}},
		{".github/docker/Dockerfile", []string{"golang:1.27.3 ", "go build -tags http2legacy "}},
		{".github/docker/Dockerfile.usa", []string{"golang:1.27.3 ", "go build -tags http2legacy "}},
		{"testing/release/structural_presence.sh", []string{"-tags=http2legacy"}},
	} {
		assertFileContains(t, filepath.Join(root, filepath.FromSlash(check.path)), check.required)
	}
}

// Each `go build` of a shipped binary carries the tag, not only one of them:
// the release workflow's build-release-only job, taken from upstream's
// c4561418, built every 32-bit and non-Linux asset without it.
func TestEveryShippedGoBuildUsesHTTP2Legacy(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("source path unavailable")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "..", ".."))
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
			if !strings.Contains(line, "-tags http2legacy ") {
				t.Errorf("%s:%d builds without the http2legacy tag: %s", path, number+1, strings.TrimSpace(line))
			}
		}
		if builds == 0 {
			t.Errorf("%s has no go build", path)
		}
	}
}
