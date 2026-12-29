//go:build !openbsd

package buf

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// tcpPair returns a reader of one end of a TCP connection and the other end.
func tcpPair(tb testing.TB) (*ReadVReader, net.Conn) {
	tb.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		tb.Fatal(err)
	}
	server, err := listener.Accept()
	if err != nil {
		client.Close()
		tb.Fatal(err)
	}
	tb.Cleanup(func() { client.Close(); server.Close() })
	for _, conn := range []net.Conn{client, server} {
		if err := conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
			tb.Fatal(err)
		}
	}
	rawConn, err := server.(*net.TCPConn).SyscallConn()
	if err != nil {
		tb.Fatal(err)
	}
	return NewReadVReader(server, rawConn, nil), client
}

// BenchmarkReadVReaderRead is one read of data that is already there (ready),
// and one of an answer that is asked for first and has mostly not come (waiting).
func BenchmarkReadVReaderRead(b *testing.B) {
	for _, size := range []int{100, Size, 8 * Size} {
		message := make([]byte, size)
		b.Run(fmt.Sprintf("ready/%d", size), func(b *testing.B) {
			reader, client := tcpPair(b)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := client.Write(message); err != nil {
					b.Fatal(err)
				}
				for left := size; left > 0; {
					mb, err := reader.ReadMultiBuffer()
					if err != nil {
						b.Fatal(err)
					}
					left -= int(mb.Len())
					ReleaseMulti(mb)
				}
			}
		})
		b.Run(fmt.Sprintf("waiting/%d", size), func(b *testing.B) {
			reader, client := tcpPair(b)
			go func() { // answers every byte with a message
				defer client.Close()
				ask := make([]byte, 1)
				for {
					if _, err := io.ReadFull(client, ask); err != nil {
						return
					}
					if _, err := client.Write(message); err != nil {
						return
					}
				}
			}()
			server := reader.Reader.(net.Conn)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := server.Write(message[:1]); err != nil {
					b.Fatal(err)
				}
				for left := size; left > 0; {
					mb, err := reader.ReadMultiBuffer()
					if err != nil {
						b.Fatal(err)
					}
					left -= int(mb.Len())
					ReleaseMulti(mb)
				}
			}
		})
	}
}
