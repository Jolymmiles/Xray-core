//go:build integration && stress && performance

package singmux_test

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

const (
	// throughputSettles is how long a connection carries its load before it is
	// measured for throughputTime.
	throughputSettles = 500 * time.Millisecond
	throughputTime    = 2 * time.Second
)

// TestVLESSConnectionThroughputAgainstBaseline reports what one VLESS TLS
// connection of a Mihomo client carries through the server before ReadVReader
// waited without buffers and through the candidate, in alternating rounds, and
// what CPU time the server takes for it. XRAY_SILENT_BASELINE names another
// baseline. It is a diagnostic without a limit; its results are in
// common/buf/BASELINE.md.
func TestVLESSConnectionThroughputAgainstBaseline(t *testing.T) {
	workDir := t.TempDir()
	binaries := buildE2EBinaries(t, workDir)
	revision := silentConnectionsRevision
	if override := os.Getenv("XRAY_SILENT_BASELINE"); override != "" {
		revision = override
	}
	names := []string{"baseline", "candidate"}
	servers := []string{buildXrayRevision(t, workDir, "throughput-baseline", revision), binaries.xray}
	certificate, privateKey := generateCertificate(t, workDir)
	processes := make([]*e2eProcess, len(servers))
	socksPorts := make([]int, len(servers))
	for i, server := range servers {
		scenarioDir := filepath.Join(workDir, "throughput-"+names[i])
		if err := os.MkdirAll(scenarioDir, 0o700); err != nil {
			t.Fatal(err)
		}
		processes[i], _, socksPorts[i] = startSilentTopology(t, scenarioDir, "vless", server, binaries, certificate, privateKey)
	}

	for _, direction := range []string{"download", "upload"} {
		t.Run(direction, func(t *testing.T) {
			speeds, costs := make([][]float64, len(servers)), make([][]float64, len(servers))
			for round := range performanceRounds {
				for turn := range servers {
					i := (round + turn) % len(servers)
					speed, cost := measureConnection(t, socksPorts[i], processes[i].command.Process.Pid, direction == "upload")
					speeds[i], costs[i] = append(speeds[i], speed), append(costs[i], cost)
				}
			}
			for i, name := range names {
				slices.Sort(speeds[i])
				slices.Sort(costs[i])
				last := performanceRounds - 1
				cost := "server CPU not measured on " + runtime.GOOS
				if runtime.GOOS == "linux" { // processCPUTime knows it there only
					cost = fmt.Sprintf("server CPU %.0f ms per GB (%.0f to %.0f)", medianFloat(costs[i]), costs[i][0], costs[i][last])
				}
				t.Logf("%s, %s: median of %d rounds %.0f Mbit/s (%.0f to %.0f), %s",
					direction, name, performanceRounds, medianFloat(speeds[i]), speeds[i][0], speeds[i][last], cost)
			}
		})
	}
}

// measureConnection opens a connection to a target that sends or takes all it
// can, and returns the Mbit/s that arrive and the milliseconds of CPU time that
// the server takes for a GB.
func measureConnection(t *testing.T, socksPort, server int, upload bool) (speed, cost float64) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(30 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr)
	client, err := dialSOCKSTCPAttempt(socksPort, address.IP.String(), address.Port)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	target, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	for _, conn := range []net.Conn{client, target} {
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}

	from, to := target, client
	if upload {
		from, to = client, target
	}
	var received atomic.Int64
	ended := make(chan error, 2)
	go func() {
		for block := make([]byte, 256<<10); ; {
			if _, err := from.Write(block); err != nil {
				ended <- err
				return
			}
		}
	}()
	go func() {
		for block := make([]byte, 256<<10); ; {
			n, err := to.Read(block)
			received.Add(int64(n))
			if err != nil {
				ended <- err
				return
			}
		}
	}()
	time.Sleep(throughputSettles)
	bytes, cpu, start := received.Load(), processCPUTime(t, server), time.Now()
	time.Sleep(throughputTime)
	bytes, cpu, elapsed := received.Load()-bytes, processCPUTime(t, server)-cpu, time.Since(start)
	select {
	case err := <-ended:
		t.Fatalf("the load ended early: %v", err)
	default:
	}
	if bytes == 0 {
		t.Fatal("nothing arrived")
	}
	return float64(bytes) * 8 / 1e6 / elapsed.Seconds(), float64(cpu.Microseconds()) / 1e3 / (float64(bytes) / 1e9)
}
