package masque

import (
	"context"
	"io"
	stdnet "net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// endedTLS is the connection of a visitor who has said something and ended his side of
// TLS, but not that of TCP.
type endedTLS struct {
	stdnet.Conn // takes the answer
	said        io.Reader
	tcp         stdnet.Conn
}

func (c *endedTLS) Read(p []byte) (int, error) { return c.said.Read(p) }
func (c *endedTLS) NetConn() stdnet.Conn       { return c.tcp }
func (c *endedTLS) Close() error {
	c.tcp.Close()
	return c.Conn.Close()
}

// toldSite notes when it hears of the end of the visitor.
type toldSite struct {
	stdnet.Conn
	told chan struct{}
}

func (c *toldSite) CloseWrite() error {
	close(c.told)
	return nil
}

// nginx closes the connection of a visitor who has ended his side of TLS as soon as it
// owes him nothing, and not before. The site has to hear of him just then.
func TestMasqueradeHTTP1TellsTheSiteWhenItOwesNothing(t *testing.T) {
	const (
		get     = "GET / HTTP/1.1\r\nHost: a\r\n\r\n"
		head    = "HEAD / HTTP/1.1\r\nHost: a\r\n\r\n"
		post    = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n"
		chunked = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
		ok      = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"
	)
	type part struct {
		after time.Duration
		says  string
	}
	for name, tt := range map[string]struct {
		said   string
		site   []part
		after  time.Duration
		edited bool
	}{
		"nothing said":            {"", nil, 0, false},
		"half a line":             {"GET / HT", nil, 0, false},
		"half a header":           {"GET / HTTP/1.1\r\nHost: a\r\n", nil, 0, false},
		"half an upload":          {post + "ab", nil, 0, false},
		"half a chunked upload":   {chunked + "4\r\nab", nil, 0, false},
		"answered":                {get, []part{{0, ok + "page"}}, 0, false},
		"answered in pieces":      {get, []part{{0, "HTTP/1."}, {time.Second, ok[7:20]}, {time.Second, ok[20:] + "pa"}, {time.Second, "ge"}}, 3 * time.Second, false},
		"answered late":           {get, []part{{30 * time.Second, ok + "page"}}, 30 * time.Second, false},
		"upload answered late":    {post + "body", []part{{time.Second, ok + "page"}}, time.Second, false},
		"chunks answered late":    {chunked + "4;x=y\r\nbody\r\n0\r\nTrailer: a\r\n\r\n", []part{{time.Second, ok + "page"}}, time.Second, false},
		"refused during upload":   {post + "ab", []part{{0, "HTTP/1.1 405 No\r\nContent-Length: 4\r\n\r\npage"}}, 0, false},
		"chunked answer":          {get, []part{{0, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\npa\r\n"}, {time.Second, "2\r\nge\r\n0\r\n"}, {time.Second, "\r\n"}}, 2 * time.Second, false},
		"HEAD":                    {head, []part{{0, ok}}, 0, false},
		"not modified":            {get, []part{{0, "HTTP/1.1 304 Not Modified\r\nContent-Length: 4\r\n\r\n"}}, 0, false},
		"interim answer":          {post + "body", []part{{0, "HTTP/1.1 100 Continue\r\n\r\n"}, {time.Second, ok + "page"}}, time.Second, false},
		"two requests":            {get + "\r\n" + head, []part{{0, ok + "page"}, {time.Second, ok}}, time.Second, false},
		"one and a half":          {get + "GET", []part{{time.Second, ok + "page"}}, time.Second, false},
		"another protocol":        {get, []part{{0, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\nhello"}}, 0, false},
		"two lengths":             {"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", nil, answerPause, false},
		"unclear after a request": {get + "POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n", []part{{time.Second, ok + "page"}}, time.Second + answerPause, false},
		"unclear answer":          {get, []part{{0, "page\r\n"}}, answerPause, false},
		"unclear while edited":    {get + "POST / HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n", []part{{time.Second, ok + "page"}}, time.Second + answerPause, true},
	} {
		t.Run(name, func(t *testing.T) {
			captureLogs(t)
			synctest.Test(t, func(t *testing.T) {
				siteEnd, atSite := stdnet.Pipe()
				visitor, conn := stdnet.Pipe()
				_, tcp := stdnet.Pipe()
				told := make(chan struct{})
				s := &webSite{forwarded: tt.edited, dial: func(context.Context) (stdnet.Conn, error) { return &toldSite{siteEnd, told}, nil }}
				go func() {
					defer atSite.Close()
					heard := make([]byte, len(tt.said))
					if tt.edited { // more than was said comes, but a part of it will do
						go io.Copy(io.Discard, atSite)
					} else if _, err := io.ReadFull(atSite, heard); err != nil {
						return
					}
					for _, part := range tt.site {
						time.Sleep(part.after)
						io.WriteString(atSite, part.says)
					}
					<-told
				}()
				answer := make(chan string, 1)
				go func() {
					got, _ := io.ReadAll(visitor)
					answer <- string(got)
				}()
				start := time.Now()
				go s.handHTTP1(t.Context(), &endedTLS{conn, strings.NewReader(tt.said), tcp})
				<-told
				require.GreaterOrEqual(t, time.Since(start), tt.after)
				require.LessOrEqual(t, time.Since(start), tt.after+max(0, min(tt.after%time.Second, answerPause/2)))
				var want strings.Builder
				for _, part := range tt.site {
					want.WriteString(part.says)
				}
				require.Equal(t, want.String(), <-answer)
			})
		})
	}
}
