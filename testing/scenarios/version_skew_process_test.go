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

// reverseCompatibilityRevision is the old release the version-skew tests run
// against. The name predates the legacy reverse, which upstream removed.
const reverseCompatibilityRevision = "745404174339d5360fc912abb0710103baf00d69" // v26.8.15

func buildReverseCompatibilityBinary(t *testing.T) string {
	t.Helper()
	source, binary := t.TempDir(), filepath.Join(t.TempDir(), "xray-old")
	archive := exec.Command("git", "-C", filepath.Join("..", ".."), "archive", reverseCompatibilityRevision)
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
