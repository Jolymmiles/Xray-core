package inbound

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/transport/internet"
)

// startUDPReads opens the UDP listener of an inbound on loopback with
// settings and runs its read loop alone: the test takes the packets it passes
// on from l.cache, as the dispatch loop does.
func startUDPReads(t *testing.T, settings *internet.MemoryStreamConfig) *udpListener {
	t.Helper()
	w := &inboundWorker{
		gateway: net.UDPDestination(net.LocalHostIP, 0),
		handler: &AlwaysOnInboundHandler{StreamSettings: settings},
	}
	l, err := w.newUDPListener(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	go l.readLoop()
	t.Cleanup(func() { stopUDPReads(l) })
	return l
}

// startUDPReadsOn runs the read loop of a listener over conn, whose reads
// the test scripts.
func startUDPReadsOn(t *testing.T, conn net.PacketConn) *udpListener {
	t.Helper()
	l := &udpListener{conn: conn, cache: make(chan *udp.Packet, 1)}
	go l.readLoop()
	t.Cleanup(func() { stopUDPReads(l) })
	return l
}

// stopUDPReads closes the socket, which ends the read loop, and releases
// what it passed on that the test did not take.
func stopUDPReads(l *udpListener) {
	if l.cancel != nil {
		l.cancel()
	}
	_ = l.conn.Close()
	for packet := range l.cache {
		packet.Payload.Release()
	}
}
