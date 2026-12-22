package splithttp

import (
	"io"
	"net"
)

// H1Conn is a pooled HTTP/1.1 upload socket. Posts are pipelined, as
// upstream's: a post returns once its request is written and never waits
// for an answer.
//
// Fork: the socket's responses are read and discarded, where upstream never
// reads them. Unread responses fill the client's receive window until the
// server blocks writing one and stops reading the next post, which stalls the
// upload for good (docs/FORK.md). The drain parses nothing, so no answer is
// attributed to a post or a session, and it closes the socket once the server
// ends it or the read fails.
type H1Conn struct {
	net.Conn
}

func NewH1Conn(conn net.Conn) *H1Conn {
	// The drain holds conn, not the H1Conn, so a socket the pool drops still
	// becomes unreachable and its cleanup closes conn, which ends the drain.
	go drainH1Responses(conn)
	return &H1Conn{Conn: conn}
}

func drainH1Responses(conn net.Conn) {
	_, _ = io.Copy(io.Discard, conn)
	_ = conn.Close()
}
