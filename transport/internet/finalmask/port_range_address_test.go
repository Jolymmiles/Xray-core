package finalmask_test

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/header/custom"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
)

// What a mask makes of a client's address has the client's own port, also when
// the listener is on several ports and notes in the address which one was used.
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
			Server: []*custom.UDPItem{{Expr: &custom.Expr{Op: "be16", Args: []*custom.ExprArg{{Value: &custom.ExprArg_Metadata{Metadata: "remote_port"}}}}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var ports []xnet.Port
			for range 2 {
				conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				ports = append(ports, xnet.Port(conn.LocalAddr().(*net.UDPAddr).Port))
				_ = conn.Close()
			}
			masks := internet.NewFinalMask(nil, []internet.UDPMask{mask}, nil).WithListenPorts(ports)
			server, err := masks.ListenUDP(context.Background(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(ports[0])})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(ports[1])})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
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
				want = string(binary.BigEndian.AppendUint16(nil, uint16(own.Port))) + "answer"
			}
			if string(got[:n]) != want {
				t.Errorf("the client got %q, want %q", got[:n], want)
			}
		})
	}
}
