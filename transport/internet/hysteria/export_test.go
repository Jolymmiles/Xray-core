package hysteria

import (
	"runtime"
	"strings"
)

// OpenQUICConnections returns how many QUIC connections, of either side,
// run in this process: each runs one quic-go loop until it closes.
func OpenQUICConnections() int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	return strings.Count(string(buf), "quic-go.(*Conn).run(")
}
