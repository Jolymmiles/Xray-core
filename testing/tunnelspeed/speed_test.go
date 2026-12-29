//go:build integration && linux

// Package tunnelspeed measures how fast a WireGuard tunnel of Xray is on a path that it makes itself.
package tunnelspeed

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	serverIP = "10.9.0.1"
	clientIP = "10.9.0.2"
	// siteIP is only on the side of the server: nothing but the tunnel leads there
	siteIP = "10.10.0.1"
)

// path is a network namespace behind a path with a delay in one direction and a loss
type path struct{ pid int }

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatal(name, " ", strings.Join(args, " "), ": ", err, "\n", string(out))
	}
	return string(out)
}

// in returns what runs name in the namespace
func (p path) in(name string, args ...string) (string, []string) {
	return "nsenter", append([]string{"-t", strconv.Itoa(p.pid), "-n", name}, args...)
}

func newPath(t *testing.T, rtt time.Duration, loss float64) path {
	t.Helper()
	if os.Getuid() != 0 {
		t.Fatal("run this in a network of its own: unshare -rnm go test ...")
	}
	if links := run(t, "ip", "-o", "link"); strings.Count(links, "\n") != 1 {
		t.Fatal("this is not a network of its own:\n", links)
	}
	ns := exec.Command("unshare", "-n", "sleep", "600")
	if err := ns.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ns.Process.Kill()
		ns.Wait()
	})
	p := path{ns.Process.Pid}
	own, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	for start := time.Now(); ; time.Sleep(time.Millisecond) {
		if its, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", p.pid)); err == nil && its != own {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("no network for the client")
		}
	}
	client := func(name string, args ...string) {
		t.Helper()
		name, args = p.in(name, args...)
		run(t, name, args...)
	}
	run(t, "ip", "link", "set", "lo", "up")
	run(t, "ip", "addr", "add", siteIP+"/32", "dev", "lo")
	t.Cleanup(func() { undo(t, "ip", "addr", "del", siteIP+"/32", "dev", "lo") })
	run(t, "ip", "link", "add", "v0", "type", "veth", "peer", "name", "v1", "netns", strconv.Itoa(p.pid))
	// before the other network ends, which takes v0 with it at some time
	t.Cleanup(func() { undo(t, "ip", "link", "del", "v0") })
	run(t, "ip", "addr", "add", serverIP+"/24", "dev", "v0")
	run(t, "ip", "link", "set", "v0", "up")
	client("ip", "addr", "add", clientIP+"/24", "dev", "v1")
	client("ip", "link", "set", "v1", "up")
	client("ip", "link", "set", "lo", "up")
	half := strconv.Itoa(int(rtt.Microseconds()/2)) + "us"
	run(t, "tc", "qdisc", "add", "dev", "v0", "root", "netem", "delay", half, "limit", "20000")
	client("tc", "qdisc", "add", "dev", "v1", "root", "netem", "delay", half, "limit", "20000")
	if loss != 0 {
		// netem would drop what the kernel has joined as one packet. After the path each is by itself
		rule := func(dev string) string {
			return fmt.Sprintf("add table inet l; add chain inet l c { type filter hook prerouting priority -300; }; add rule inet l c iifname %s numgen random mod 10000 < %d drop", dev, int(loss*100))
		}
		run(t, "nft", rule("v0"))
		t.Cleanup(func() { undo(t, "nft", "delete table inet l") })
		client("nft", rule("v1"))
	}
	return p
}

// undo is for a cleanup: what is left behind would spoil the next samples.
func undo(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
	}
}

func start(t *testing.T, name string, args ...string) {
	t.Helper()
	var log bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Log(name, " ", strings.Join(args, " "), ":\n", log.String())
		}
	})
}

func newKey(t *testing.T) (private, public string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}

func binaries(t *testing.T) map[string]string {
	t.Helper()
	b := map[string]string{"candidate": os.Getenv("XRAY_E2E_BIN")}
	if b["candidate"] == "" {
		b["candidate"] = filepath.Join(t.TempDir(), "xray")
		cmd := exec.Command("go", "build", "-trimpath", "-o", b["candidate"], "github.com/xtls/xray-core/main")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal(err, "\n", string(out))
		}
	}
	if baseline := os.Getenv("XRAY_TUNNEL_BASELINE"); baseline != "" {
		b["baseline"] = baseline
	}
	return b
}

// TestWireGuardSpeed sends a file through a WireGuard tunnel between two Xray in both directions, where the userspace
// stack of the one that sends is what is measured. XRAY_TUNNEL_BASELINE names the binary of another revision to compare
// with, XRAY_TUNNEL_SAMPLES how often each is measured. See proxy/tun/BASELINE.md
func TestWireGuardSpeed(t *testing.T) {
	builds := binaries(t)
	samples := 1
	if s := os.Getenv("XRAY_TUNNEL_SAMPLES"); s != "" {
		var err error
		if samples, err = strconv.Atoi(s); err != nil || samples < 1 {
			t.Fatal("XRAY_TUNNEL_SAMPLES: ", s)
		}
	}
	for _, test := range []struct {
		name   string
		rtt    time.Duration
		loss   float64
		size   int
		upload bool
	}{
		{"download 40 ms", 40 * time.Millisecond, 0, 40e6, false},
		{"download 40 ms 0.3% lost", 40 * time.Millisecond, 0.3, 15e6, false},
		{"download 40 ms 1% lost", 40 * time.Millisecond, 1, 8e6, false},
		{"download 4 ms", 4 * time.Millisecond, 0, 100e6, false},
		{"upload 40 ms", 40 * time.Millisecond, 0, 40e6, true},
		{"upload 40 ms 0.3% lost", 40 * time.Millisecond, 0.3, 15e6, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			speeds := map[string][]float64{}
			for i := range samples {
				for _, build := range []string{"baseline", "candidate"} {
					if builds[build] == "" {
						continue
					}
					// the subtest takes the path down again
					t.Run(fmt.Sprint(build, " ", i+1), func(t *testing.T) {
						speeds[build] = append(speeds[build], measure(t, builds[build], newPath(t, test.rtt, test.loss), test.size, test.upload))
					})
				}
			}
			for _, build := range []string{"baseline", "candidate"} {
				if s := speeds[build]; len(s) != 0 {
					slices.Sort(s)
					t.Logf("%s: median %.0f Mbit/s (%.0f to %.0f, %d samples)", build, s[(len(s)-1)/2], s[0], s[len(s)-1], len(s))
				}
			}
		})
	}
}

func measure(t *testing.T, xray string, p path, size int, upload bool) float64 {
	data := make([]byte, size)
	rand.Read(data)
	received := make(chan bool, 1)
	listener, err := net.Listen("tcp", siteIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	site := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/data":
			w.Header().Set("Content-Length", strconv.Itoa(size))
			w.Write(data)
		case "/upload":
			got, err := io.ReadAll(r.Body)
			received <- err == nil && bytes.Equal(got, data)
		}
	})}
	served := make(chan error, 1)
	go func() { served <- site.Serve(listener) }()
	t.Cleanup(func() {
		site.Close()
		if err := <-served; err != http.ErrServerClosed {
			t.Error("the site: ", err)
		}
	})

	dir := t.TempDir()
	serverKey, serverPublic := newKey(t)
	clientKey, clientPublic := newKey(t)
	write := func(name, content string) string {
		name = filepath.Join(dir, name)
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	start(t, xray, "run", "-c", write("server.json", fmt.Sprintf(`{"log":{"loglevel":"warning"},
"inbounds":[{"listen":"%s","port":443,"protocol":"wireguard","settings":{"secretKey":"%s","address":["10.14.0.1/32"],"mtu":1280,"peers":[{"publicKey":"%s","allowedIPs":["10.14.0.2/32"]}]}}],
"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}`, serverIP, serverKey, clientPublic)))
	name, args := p.in(xray, "run", "-c", write("client.json", fmt.Sprintf(`{"log":{"loglevel":"warning"},
"inbounds":[{"listen":"127.0.0.1","port":1080,"protocol":"socks"}],
"outbounds":[{"protocol":"wireguard","settings":{"noKernelTun":true,"secretKey":"%s","address":["10.14.0.2/32"],"mtu":1280,"peers":[{"publicKey":"%s","endpoint":"%s:443"}]}}]}`, clientKey, serverPublic, serverIP)))
	start(t, name, args...)

	curl := func(seconds int, args ...string) (string, error) {
		name, args := p.in("curl", append([]string{"-q", "-sS", "-f", "-m", strconv.Itoa(seconds), "--noproxy", "", "-x", "socks5://127.0.0.1:1080"}, args...)...)
		out, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput()
		return string(out), err
	}
	url := "http://" + listener.Addr().String()
	for began := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		// the whole way, to the site
		out, err := curl(2, url+"/")
		if err == nil {
			break
		}
		if time.Since(began) > 20*time.Second {
			t.Fatal("the tunnel does not work: ", out)
		}
	}
	file := filepath.Join(dir, "data")
	args = []string{"-o", file, "-w", "%{speed_download}", url + "/data"}
	if upload {
		args = []string{"-T", write("data", string(data)), "-H", "Expect:", "-o", os.DevNull, "-w", "%{speed_upload}", url + "/upload"}
	}
	out, err := curl(120, args...)
	if err != nil {
		t.Fatal(err, ": ", out)
	}
	if upload {
		select {
		case same := <-received:
			if !same {
				t.Fatal("something else has come")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("nothing has come")
		}
	} else if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, data) {
		t.Fatal("something else has come: ", err)
	}
	speed, err := strconv.ParseFloat(strings.TrimSpace(out), 64)
	if err != nil {
		t.Fatal(err)
	}
	return speed * 8 / 1e6
}
