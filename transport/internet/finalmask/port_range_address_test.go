package finalmask_test

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/header/custom"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
	"github.com/xtls/xray-core/transport/internet/finalmask/sudoku"
)

// listenOnRange returns a masked listener on two ports and a client of the second.
func listenOnRange(t *testing.T, mask internet.UDPMask) (net.PacketConn, *net.UDPConn) {
	t.Helper()
	var ports []xnet.Port
	var reserved []*net.UDPConn
	for range 2 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		reserved = append(reserved, conn)
		ports = append(ports, xnet.Port(conn.LocalAddr().(*net.UDPAddr).Port))
	}
	for _, conn := range reserved { // together, or the second may be the first again
		_ = conn.Close()
	}
	masks := internet.NewFinalMask(nil, []internet.UDPMask{mask}, nil).WithListenPorts(ports)
	server, err := masks.ListenUDP(context.Background(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(ports[0])})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(ports[1])})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return server, client
}

// What a mask makes of a client's address has the client's own port, also when
// the listener is on several ports and notes in the address which one was used.
// The port of the server is that one, not the first of the range.
func TestMasksOfAPortRangeSeeTheClientsPort(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("listeners on several ports are Linux only")
	}
	script := filepath.Join(t.TempDir(), "noise.lua")
	if err := os.WriteFile(script, []byte("function HandleNoise(plan, address) plan:Add(address) end"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, mask := range map[string]internet.UDPMask{
		"noise script": &noise.Config{Script: script},
		"header custom": &custom.UDPConfig{
			Client: []*custom.UDPItem{{Packet: []byte("hi")}},
			Server: []*custom.UDPItem{{Expr: portOf("remote_port")}, {Expr: portOf("local_port")}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			server, client := listenOnRange(t, mask)
			own := client.LocalAddr().(*net.UDPAddr)
			deadline := time.Now().Add(5 * time.Second)
			_ = client.SetDeadline(deadline)
			_ = server.SetReadDeadline(deadline)
			if _, err := client.Write([]byte("hi, server")); err != nil {
				t.Fatal(err)
			}
			_, from, err := server.ReadFrom(make([]byte, 2048))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := server.WriteTo([]byte("answer"), from); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 2048)
			n, err := client.Read(got)
			if err != nil {
				t.Fatal(err)
			}
			want := own.String()
			if name == "header custom" {
				server := client.RemoteAddr().(*net.UDPAddr)
				ports := binary.BigEndian.AppendUint16(nil, uint16(own.Port))
				want = string(binary.BigEndian.AppendUint16(ports, uint16(server.Port))) + "answer"
			}
			if string(got[:n]) != want {
				t.Errorf("the client got %q, want %q", got[:n], want)
			}
		})
	}
}

func portOf(metadata string) *custom.Expr {
	return &custom.Expr{Op: "be16", Args: []*custom.ExprArg{{Value: &custom.ExprArg_Metadata{Metadata: metadata}}}}
}

// logLines is a log handler that keeps the lines about dropped datagrams.
type logLines chan string

func (l logLines) Handle(message log.Message) {
	if line := message.String(); strings.Contains(line, "drop packet from") {
		select {
		case l <- line:
		default:
		}
	}
}

// The log names the address the client has, without the note of the port.
func TestMasksOfAPortRangeLogTheClientsPort(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("listeners on several ports are Linux only")
	}
	lines := make(logLines, 16)
	log.RegisterHandler(lines)
	t.Cleanup(func() { log.RegisterHandler(log.NewLogger(log.CreateStdoutLogWriter())) })
	for name, mask := range map[string]internet.UDPMask{
		"sudoku":        &sudoku.Config{Password: "secret"},
		"header custom": &custom.UDPConfig{Client: []*custom.UDPItem{{Packet: []byte("hi")}}, Server: []*custom.UDPItem{{Packet: []byte("hi")}}},
	} {
		t.Run(name, func(t *testing.T) {
			server, client := listenOnRange(t, mask)
			_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
			go server.ReadFrom(make([]byte, 2048))
			every := make([]byte, 256) // no mask makes this
			for i := range every {
				every[i] = byte(i)
			}
			if _, err := client.Write(every); err != nil {
				t.Fatal(err)
			}
			select {
			case line := <-lines:
				if want := " " + client.LocalAddr().String() + " "; !strings.Contains(line, want) {
					t.Errorf("the log says %q, want the address%s", line, want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the log says nothing of a datagram the mask does not know")
			}
		})
	}
}
