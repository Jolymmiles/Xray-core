package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A round that did not run must not pass for a comparison.
func TestRunFailsWithoutABuild(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "./run.sh", "-n 1", "missing="+filepath.Join(t.TempDir(), "no xray"))
	cmd.Env = append(os.Environ(), "MIHOMO=/bin/true", "ROUNDS=1")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("run.sh succeeded without a server:\n%s", out)
	}
}

// A download that ends while the load measures is a failure, although the
// others go on.
func TestLoadCountsADownloadThatEnds(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		_, _ = server.Read(make([]byte, 16))
		_, _ = server.Write(make([]byte, 100))
		_ = server.Close()
	}()
	var l loadState
	l.download(client, 0)
	if l.got.Load() != 100 || l.fails.Load() != 1 {
		t.Fatalf("%d bytes, %d failures", l.got.Load(), l.fails.Load())
	}
	client, server = net.Pipe()
	_ = server.Close()
	l.stopped.Store(true)
	l.download(client, 0)
	if l.fails.Load() != 1 {
		t.Fatal("the end of the measurement counts as a failure")
	}
}
