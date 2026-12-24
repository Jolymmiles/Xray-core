//go:build integration && stress && performance

package singmux_test

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	// vlessDownloadPerformanceRevision is the last release whose server
	// spliced no accepted connection.
	vlessDownloadPerformanceRevision = "698f219e41ec652ee65aab103121707e589d804a"

	vlessDownloadWarmup  = 250 * time.Millisecond
	vlessDownloadSample  = 700 * time.Millisecond
	vlessRoundTrips      = 2000
	vlessIdleConnections = 200
)

// TestVLESSDownloadPerformanceAgainstBaseline compares what a download costs a
// baseline and a candidate Xray server: the server's CPU time per GiB that
// reached the clients, the throughput, the round trip of 64 bytes and the
// descriptors of an idle connection. The server is a SOCKS inbound or one of
// the raw TCP carriers of VLESS, behind the same Xray client. Set
// XRAY_VLESS_DOWNLOAD_BASELINE to compare another revision.
func TestVLESSDownloadPerformanceAgainstBaseline(t *testing.T) {
	if testing.Short() {
		t.Skip("VLESS download performance comparison")
	}
	if runtime.GOOS != "linux" {
		t.Skip("reads the process CPU clock of Linux")
	}
	workDir := t.TempDir()
	xrayRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	revision := vlessDownloadPerformanceRevision
	if override := os.Getenv("XRAY_VLESS_DOWNLOAD_BASELINE"); override != "" {
		revision = override
	}
	candidate := buildE2EBinary(t, "XRAY_E2E_BIN", filepath.Join(workDir, "xray-candidate"), xrayRoot, "./main", "-trimpath", "-buildvcs=false")
	baseline := buildXrayRevision(t, workDir, "download-baseline", revision)
	certificate, privateKey := generateCertificate(t, workDir)
	target := startDownloadTarget(t, certificate, privateKey)

	for _, mode := range append([]vlessDownloadMode{{name: "socks"}}, vlessDownloadModes...) {
		t.Run(mode.name, func(t *testing.T) {
			start := func(server string) *stressTopology {
				if mode.security == "" {
					return startSOCKSDownloadTopology(t, workDir, server, target)
				}
				return startVLESSDownloadTopology(t, workDir, server, candidate, certificate, privateKey, mode, target)
			}
			servers := []*stressTopology{start(baseline), start(candidate)}
			for _, load := range []struct {
				name        string
				connections int
				pause       time.Duration
			}{
				{"1 connection", 1, 0},
				{"64 connections", 64, 0},
				{"200 connections, 2 Gbit/s in all", 200, 13 * time.Millisecond},
			} {
				var cost, speed [2][]float64
				for round := range performanceRounds {
					for turn := range servers {
						index := (round + turn) % len(servers)
						perGiB, gigabits := sampleDownloads(t, servers[index], target, load.connections, load.pause)
						cost[index] = append(cost[index], perGiB)
						speed[index] = append(speed[index], gigabits)
					}
				}
				t.Logf("%s: server CPU ms/GiB %s, candidate %s; Gbit/s %s, candidate %s", load.name,
					medianAndRange(cost[0]), medianAndRange(cost[1]), medianAndRange(speed[0]), medianAndRange(speed[1]))
			}
			var middle, slow [2][]float64
			for round := range performanceRounds {
				for turn := range servers {
					index := (round + turn) % len(servers)
					p50, p99 := sampleRoundTrips(t, servers[index], target)
					middle[index] = append(middle[index], p50)
					slow[index] = append(slow[index], p99)
				}
			}
			t.Logf("round trip of 64 bytes, us: p50 %s, candidate %s; p99 %s, candidate %s",
				medianAndRange(middle[0]), medianAndRange(middle[1]), medianAndRange(slow[0]), medianAndRange(slow[1]))
			t.Logf("descriptors per idle connection: %.2f, candidate %.2f",
				descriptorsPerIdleConnection(t, start(baseline), target), descriptorsPerIdleConnection(t, start(candidate), target))
		})
	}
}

// startSOCKSDownloadTopology starts a server that the downloads reach without
// a client, as a SOCKS inbound in front of freedom.
func startSOCKSDownloadTopology(t *testing.T, workDir, binary string, target *net.TCPAddr) *stressTopology {
	t.Helper()
	port := freeTCPPort(t)
	config, err := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "warning", "access": "none"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": map[string]any{"auth": "noauth"},
		}},
		"outbounds": []any{map[string]any{
			"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(workDir, "download-socks-")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "server.json")
	writeConfig(t, path, config)
	server := startE2EProcess(t, binary, "run", "-config", path)
	waitSOCKS(t, server, port)
	if err := runDownload(port, target, wholeDownload); err != nil {
		t.Fatalf("SOCKS-to-target path is not ready: %v\n%s", err, server.logs.String())
	}
	return &stressTopology{server: server, socksPort: port}
}

// sampleDownloads returns the server's CPU time in ms per GiB that reached the
// clients and the throughput in Gbit/s.
func sampleDownloads(t *testing.T, topology *stressTopology, target *net.TCPAddr, connections int, pause time.Duration) (float64, float64) {
	t.Helper()
	pid := topology.server.command.Process.Pid
	waitServerAtRest(t, pid)
	var received atomic.Int64
	var closing atomic.Bool
	broken := make(chan error, connections)
	open := openDownloads(t, topology.socksPort, target, connections, downloadRequest{size: math.MaxInt64, pause: pause})
	var readers sync.WaitGroup
	for _, connection := range open {
		readers.Go(func() {
			buffer := make([]byte, 64<<10)
			for {
				n, err := connection.Read(buffer)
				received.Add(int64(n))
				if err != nil {
					if !closing.Load() {
						broken <- err
					}
					return
				}
			}
		})
	}
	time.Sleep(vlessDownloadWarmup)
	bytes, cpu, started := received.Load(), processCPUTime(t, pid), time.Now()
	time.Sleep(vlessDownloadSample)
	bytes, cpu = received.Load()-bytes, processCPUTime(t, pid)-cpu
	elapsed := time.Since(started)
	closing.Store(true)
	for _, connection := range open {
		// A reset drops what is queued, so that the next sample starts clean.
		_ = connection.NetConn().(*net.TCPConn).SetLinger(0)
		_ = connection.NetConn().Close()
	}
	readers.Wait()
	clear(open) // the cleanup would hold them until the mode is done
	select {
	case err := <-broken:
		t.Fatalf("a download without an end ended: %v", err)
	default:
	}
	if bytes == 0 || cpu <= 0 {
		t.Fatalf("empty sample: %d bytes, server CPU %v", bytes, cpu)
	}
	return cpu.Seconds() * 1000 / (float64(bytes) / (1 << 30)), float64(bytes) * 8 / 1e9 / elapsed.Seconds()
}

func sampleRoundTrips(t *testing.T, topology *stressTopology, target *net.TCPAddr) (p50, p99 float64) {
	t.Helper()
	connection := openDownloads(t, topology.socksPort, target, 1, downloadRequest{size: -1})[0]
	defer connection.Close()
	message := make([]byte, 64)
	samples := make([]float64, 0, vlessRoundTrips)
	for trip := range vlessRoundTrips + vlessRoundTrips/10 {
		started := time.Now()
		if _, err := connection.Write(message); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(connection, message); err != nil {
			t.Fatal(err)
		}
		if trip >= vlessRoundTrips/10 {
			samples = append(samples, float64(time.Since(started).Nanoseconds())/1000)
		}
	}
	slices.Sort(samples)
	return samples[len(samples)/2], samples[len(samples)*99/100]
}

// descriptorsPerIdleConnection counts what a connection holds that waits for
// more after its first 16 KiB. The server has to be a fresh one: a used one has
// pipes left over, which hide those that the connections hold. The download
// that proved the server ready may leave one, 0.01 descriptors per connection.
func descriptorsPerIdleConnection(t *testing.T, topology *stressTopology, target *net.TCPAddr) float64 {
	t.Helper()
	pid := topology.server.command.Process.Pid
	before := waitServerAtRest(t, pid)
	message := make([]byte, 16<<10)
	idle := openDownloads(t, topology.socksPort, target, vlessIdleConnections, downloadRequest{size: -1})
	for _, connection := range idle {
		defer connection.Close()
		if _, err := connection.Write(message); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(connection, message); err != nil {
			t.Fatal(err)
		}
	}
	after, err := openDescriptors(pid)
	if err != nil {
		t.Fatal(err)
	}
	return float64(after.sockets+after.pipes-before.sockets-before.pipes) / vlessIdleConnections
}

func medianAndRange(samples []float64) string {
	return fmt.Sprintf("%.1f [%.1f-%.1f]", medianFloat(samples), slices.Min(samples), slices.Max(samples))
}
