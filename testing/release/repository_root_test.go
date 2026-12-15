package release

import (
	"path/filepath"
	"runtime"
	"testing"
)

// repositoryRoot returns the checkout this test file belongs to.
func repositoryRoot(t *testing.T) string {
	t.Helper()
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("source path unavailable")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "..", ".."))
}
