package inbound

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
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

// Hold the consumer while the real session pipe admits a burst. It checks
// the queued byte count before each write and drops only above 64 KiB, so
// the ninth whole 8 KiB datagram fits and the tenth must be discarded.
func TestUDPSessionBurstKeepsWholeDatagrams(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	consumer := &contextInbound{started: make(chan struct{}, 1), ended: make(chan struct{}, 1)}
	listener := &udpListener{
		ctx:        ctx,
		local:      net.UDPDestination(net.LocalHostIP, 1234),
		worker:     testWorker(net.Network_UDP, net.LocalHostIP, consumer, nil),
		activeConn: make(map[net.Destination]*udpSessionConn),
	}
	source := net.UDPDestination(net.LocalHostIP, 4321)
	const size = 8 * 1024
	for i := range 10 {
		payload := buf.New()
		if _, err := payload.Write(bytes.Repeat([]byte{byte(i)}, size)); err != nil {
			payload.Release()
			t.Fatal(err)
		}
		listener.handlePacket(&udp.Packet{Source: source, Payload: payload})
	}
	receiveWithin(t, consumer.started, "session did not start")
	listener.mu.Lock()
	conn := listener.activeConn[source]
	listener.mu.Unlock()
	if conn == nil {
		t.Fatal("no active session")
	}
	defer conn.Close()
	got, err := conn.reader.ReadMultiBufferTimeout(time.Second)
	defer buf.ReleaseMulti(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 9 {
		t.Fatalf("retained %d datagrams from a burst of ten, want 9", len(got))
	}
	for i, packet := range got {
		if !bytes.Equal(packet.Bytes(), bytes.Repeat([]byte{byte(i)}, size)) {
			t.Fatalf("datagram %d was truncated, reordered or corrupted", i)
		}
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	receiveWithin(t, consumer.ended, "session did not stop")
}
