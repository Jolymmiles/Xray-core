package release

import (
	"path/filepath"
	"testing"
)

// repositoryRoot returns the checkout this test file belongs to.
func repositoryRoot(t *testing.T) string {
	t.Helper()
	// go test runs in the package directory. runtime.Caller has no usable path under -trimpath.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}
