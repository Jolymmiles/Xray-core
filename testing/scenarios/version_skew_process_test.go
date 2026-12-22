//go:build integration

package scenarios

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/common"
	core "github.com/xtls/xray-core/core"
	"google.golang.org/protobuf/proto"
)

// versionSkewReleases are the old releases the version-skew tests run
// against, each both ways: the oldest the fork keeps compatibility with, and
// the fork's and upstream's last releases before upstream rewrote Mux.Cool and
// reverse (e17392a9), which clients still run.
var versionSkewReleases = []struct{ label, revision string }{
	{"fork-v26.8.15", "745404174339d5360fc912abb0710103baf00d69"},
	{"fork-v26.11.10-1249", "297fef3a284910ef307df67978a748a6f71be275"},
	{"upstream-v26.11.9", "676eaf66f8f05d4d558ee7a74b4736623d3feeb9"},
}

// versionSkewCell pairs the binary a cell runs as server with the one it runs
// as client.
type versionSkewCell struct{ serverBinary, clientBinary string }

// forEachVersionSkewCell runs test once with the new binary on both sides,
// then, for each old release, built once, with the old binary as client and
// as server, in subtests named after the release and the pairing.
func forEachVersionSkewCell(t *testing.T, test func(t *testing.T, cell versionSkewCell)) {
	t.Helper()
	t.Run("new-client-new-server", func(t *testing.T) {
		test(t, versionSkewCell{serverBinary: testBinaryPath, clientBinary: testBinaryPath})
	})
	for _, release := range versionSkewReleases {
		t.Run(release.label, func(t *testing.T) {
			oldBinary := buildVersionSkewBinary(t, release.revision)
			t.Run("old-client-new-server", func(t *testing.T) {
				test(t, versionSkewCell{serverBinary: testBinaryPath, clientBinary: oldBinary})
			})
			t.Run("new-client-old-server", func(t *testing.T) {
				test(t, versionSkewCell{serverBinary: oldBinary, clientBinary: testBinaryPath})
			})
		})
	}
}

// buildVersionSkewBinary builds ./main of revision from the local git objects.
func buildVersionSkewBinary(t *testing.T, revision string) string {
	t.Helper()
	source, binary := t.TempDir(), filepath.Join(t.TempDir(), "xray-old")
	archive := exec.Command("git", "-C", filepath.Join("..", ".."), "archive", revision)
	extract := exec.Command("tar", "-x", "-C", source)
	pipe, err := archive.StdoutPipe()
	common.Must(err)
	extract.Stdin, archive.Stderr, extract.Stderr = pipe, os.Stderr, os.Stderr
	common.Must(extract.Start())
	common.Must(archive.Run())
	common.Must(extract.Wait())
	build := exec.Command("go", "build", "-trimpath", "-o", binary, "./main")
	build.Dir, build.Stdout, build.Stderr = source, os.Stdout, os.Stderr
	common.Must(build.Run())
	return binary
}

func startReverseVersionSkewProcess(t *testing.T, binary string, config *core.Config) *exec.Cmd {
	t.Helper()
	encoded, err := proto.Marshal(withDefaultApps(config))
	common.Must(err)
	process := exec.Command(binary, "-config=stdin:", "-format=pb")
	process.Stdin, process.Stdout, process.Stderr = bytes.NewReader(encoded), os.Stdout, os.Stderr
	common.Must(process.Start())
	return process
}
