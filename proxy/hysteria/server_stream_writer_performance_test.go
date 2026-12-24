package hysteria

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	hysteriatransport "github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// BenchmarkServerStreamWriter sends what a TCP outbound reads at once, eight
// buffers, over a QUIC connection on loopback.
func BenchmarkServerStreamWriter(b *testing.B) {
	settings := newHysteriaTestSettings()
	port := reserveUDPPort(b)
	conns := make(chan stat.Connection, 1)
	listener, err := hysteriatransport.Listen(hysteriatransport.ContextWithValidator(context.Background(), account.NewValidator(context.Background())), net.LocalHostIP, port, settings, func(_ context.Context, conn stat.Connection) { conns <- conn })
	if err != nil {
		b.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := dialHysteria(b, ctx, net.TCPDestination(net.DomainAddress("localhost"), port), settings)
	defer client.Close()
	if _, err := client.Write([]byte("x")); err != nil {
		b.Fatal(err)
	}
	go io.Copy(io.Discard, client)
	var server stat.Connection
	select {
	case server = <-conns:
	case <-ctx.Done():
		b.Fatal("the stream did not reach the listener")
	}
	defer server.Close()
	writer := newServerStreamWriter(server)
	payload := make([]byte, 8*buf.Size)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		if err := writer.WriteMultiBuffer(buf.MergeBytes(nil, payload)); err != nil {
			b.Fatal(err)
		}
	}
}
