package masque

import (
	"context"
	"io"
	stdnet "net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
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
		said  string
		site  []part
		after time.Duration
	}{
		"nothing said":            {"", nil, 0},
		"half a line":             {"GET / HT", nil, 0},
		"half a header":           {"GET / HTTP/1.1\r\nHost: a\r\n", nil, 0},
		"half an upload":          {post + "ab", nil, 0},
		"half a chunked upload":   {chunked + "4\r\nab", nil, 0},
		"answered":                {get, []part{{0, ok + "page"}}, 0},
		"answered in pieces":      {get, []part{{0, "HTTP/1."}, {time.Second, ok[7:20]}, {time.Second, ok[20:] + "pa"}, {time.Second, "ge"}}, 3 * time.Second},
		"answered late":           {get, []part{{30 * time.Second, ok + "page"}}, 30 * time.Second},
		"upload answered late":    {post + "body", []part{{time.Second, ok + "page"}}, time.Second},
		"chunks answered late":    {chunked + "4;x=y\r\nbody\r\n0\r\nTrailer: a\r\n\r\n", []part{{time.Second, ok + "page"}}, time.Second},
		"refused during upload":   {post + "ab", []part{{0, "HTTP/1.1 405 No\r\nContent-Length: 4\r\n\r\npage"}}, 0},
		"chunked answer":          {get, []part{{0, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\npa\r\n"}, {time.Second, "2\r\nge\r\n0\r\n"}, {time.Second, "\r\n"}}, 2 * time.Second},
		"version in the path":     {"GET /HTTP/1.1/a HTTP/1.1\r\n\r\n", []part{{time.Second, ok + "page"}}, time.Second},
		"long path":               {"GET /" + strings.Repeat("a", 5000) + " HTTP/1.1\r\n\r\n", []part{{time.Second, ok + "page"}}, time.Second},
		"Caddy":                   {get + get, []part{{0, strings.Replace(ok, "\r\n", "\r\nServer: Caddy\r\n", 1) + "page"}, {time.Second, ok + "page"}}, 0},
		"something before Caddy":  {get + get, []part{{0, strings.Replace(ok, "\r\n", "\r\nServer: x\r\nVia: 1.1 Caddy\r\n", 1) + "page"}, {time.Second, ok + "page"}}, 0},
		"HTTP/0.9":                {"GET /\r\n", []part{{time.Second, "page"}}, time.Second + answerPause},
		"HEAD":                    {head, []part{{0, ok}}, 0},
		"not modified":            {get, []part{{0, "HTTP/1.1 304 Not Modified\r\nContent-Length: 4\r\n\r\n"}}, 0},
		"interim answer":          {post + "body", []part{{0, "HTTP/1.1 100 Continue\r\n\r\n"}, {time.Second, ok + "page"}}, time.Second},
		"two requests":            {get + "\r\n" + head, []part{{0, ok + "page"}, {time.Second, ok}}, time.Second},
		"one and a half":          {get + "GET", []part{{time.Second, ok + "page"}}, time.Second},
		"another protocol":        {get, []part{{0, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\nhello"}}, 0},
		"the same length twice":   {"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nbody", []part{{time.Second, ok + "page"}}, time.Second},
		"two lengths":             {"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", nil, answerPause},
		"unclear after a request": {get + "POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n", []part{{time.Second, ok + "page"}}, time.Second + answerPause},
		"unclear answer":          {get, []part{{0, "page\r\n"}}, answerPause},
		"unclear while edited":    {get + "POST / HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n", []part{{time.Second, ok + "page"}}, time.Second + answerPause},
	} {
		edited := name == "unclear while edited"
		t.Run(name, func(t *testing.T) {
			captureLogs(t)
			synctest.Test(t, func(t *testing.T) {
				siteEnd, atSite := stdnet.Pipe()
				visitor, conn := stdnet.Pipe()
				_, tcp := stdnet.Pipe()
				told := make(chan struct{})
				t.Cleanup(func() {
					for _, end := range []stdnet.Conn{siteEnd, atSite, visitor, conn, tcp} {
						end.Close()
					}
				})
				s := &webSite{forwarded: edited, dial: func(context.Context) (stdnet.Conn, error) { return &toldSite{siteEnd, told}, nil }}
				go func() {
					defer atSite.Close()
					heard := make([]byte, len(tt.said))
					if edited { // more than was said comes, but a part of it will do
						go io.Copy(io.Discard, atSite)
					} else if _, err := io.ReadFull(atSite, heard); err != nil {
						return
					}
					for _, part := range tt.site {
						time.Sleep(part.after)
						io.WriteString(atSite, part.says)
					}
					select {
					case <-told:
					case <-t.Context().Done():
					}
				}()
				answer := make(chan string, 1)
				go func() {
					got, _ := io.ReadAll(visitor)
					answer <- string(got)
				}()
				start := time.Now()
				go s.handHTTP1(t.Context(), &endedTLS{conn, strings.NewReader(tt.said), tcp})
				select {
				case <-told:
				case <-time.After(time.Minute): // longer than any site here takes
					t.Fatal("the site does not hear that the visitor has ended")
				}
				assert.GreaterOrEqual(t, time.Since(start), tt.after)
				assert.LessOrEqual(t, time.Since(start), tt.after+max(0, min(tt.after%time.Second, answerPause/2)))
				var want strings.Builder
				for _, part := range tt.site {
					want.WriteString(part.says)
				}
				assert.Equal(t, want.String(), receive(t, answer))
			})
		})
	}
}
