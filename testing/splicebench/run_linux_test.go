package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A round that failed after a good one must not leave a comparison. The rounds
// themselves are stubs: they need namespaces, a client and a server.
func TestRunFailsAfterAFailedRound(t *testing.T) {
	stubs := t.TempDir()
	stub := "#!/bin/sh\ncase \"$*\" in *good=*) echo good 300 10 0 8 30 ;; *) echo broken round >&2; exit 3 ;; esac\n"
	if err := os.WriteFile(filepath.Join(stubs, "unshare"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(builds ...string) (string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", append([]string{"./run.sh", "-n 1"}, builds...)...)
		cmd.Env = append(os.Environ(), "PATH="+stubs+":"+os.Getenv("PATH"), "TMPDIR="+t.TempDir(), "MIHOMO=/bin/true", "ROUNDS=1")
		// A timeout ends the children too, or they would hold the output open.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 5 * time.Second
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			t.Fatalf("run.sh did not end: %v\n%s", ctx.Err(), out)
		}
		return string(out), err
	}
	if out, err := run("good=x"); err != nil || !strings.Contains(out, "1 rounds") {
		t.Fatalf("a good round: %v\n%s", err, out)
	}
	if out, err := run("good=x", "bad=x"); err == nil || !strings.Contains(out, "broken round") || strings.Contains(out, "1 rounds") {
		t.Fatalf("a failed round after a good one: %v\n%s", err, out)
	}
}

// A server that cannot be measured is an error, not one that used nothing.
func TestCPUOfNoProcess(t *testing.T) {
	if used, err := cpu(0); err == nil {
		t.Errorf("no process used %v ms", used)
	}
	if used, err := cpu(os.Getpid()); err != nil || used <= 0 {
		t.Errorf("this process used %v ms, %v", used, err)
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
