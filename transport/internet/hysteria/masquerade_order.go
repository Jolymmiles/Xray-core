package hysteria

import (
	"bytes"
	"context"
	"maps"
	"net"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"sync"
)

// HeaderField is a field of a header, in its place.
type HeaderField struct {
	Name, Value string
}

// AnswerOrder knows in which order the site has sent the header of its answer.
// http.Header has none, and what Go makes of it, by name or at random, is not what
// nginx sends.
type AnswerOrder struct {
	names      []string // as often as they came
	hidesHTTP3 bool     // the visitor is not told of HTTP/3, which he uses
}

type answerOrderKey struct{}

// WithAnswerOrder returns a context for a request to the site and what will know
// the order of its answer.
func WithAnswerOrder(ctx context.Context) (context.Context, *AnswerOrder) {
	order := &AnswerOrder{}
	return context.WithValue(ctx, answerOrderKey{}, order), order
}

// What nginx sends first, whatever else there is.
var nginxOrder = []string{"Server", "Date", "Content-Type", "Content-Length", "Last-Modified", "Location", "Vary"}

// Fields returns header as a server of the kind the site is sends it over HTTP/2
// or HTTP/3, or nil if that is in random order, as http3 does it. nginx keeps the
// order it has over HTTP/1.1, and so does whoever is not known. Caddy, and all that
// is made in Go, orders by name for HTTP/2.
func (o *AnswerOrder) Fields(header http.Header, major int) []HeaderField {
	var names []string // as often as they came, or none if the site was asked over HTTP/2
	if o != nil {
		names = o.names
	}
	caddy, _ := IsCaddy(header)
	switch {
	case !caddy && isNginx(header.Get("Server")):
		if len(names) == 0 {
			names = repeat(nginxOrder, header)
		}
	case len(names) == 0 || caddy || madeByGo(names):
		if major == 3 {
			return nil
		}
		names = goOrder(names, header)
	}
	lowerVary := major == 3 && !caddy && isNginx(header.Get("Server")) && varyByNginx(names)
	fields := make([]HeaderField, 0, len(header)+2)
	taken := make(map[string]int, len(header))
	for _, name := range names {
		if i := taken[name]; i < len(header[name]) {
			value := header[name][i]
			if lowerVary && name == "Vary" && i == 0 && value == "Accept-Encoding" {
				value = "accept-encoding"
			}
			fields = append(fields, HeaderField{name, value})
			taken[name]++
		}
	}
	for _, name := range slices.Sorted(maps.Keys(header)) {
		for _, value := range header[name][taken[name]:] {
			fields = append(fields, HeaderField{name, value})
		}
	}
	return fields
}

// varyByNginx reports whether Vary comes from the gzip_vary of nginx, which writes it
// after what else it says itself. Over HTTP/3 it takes the entry of the static table
// of QPACK for it, in lower case; what an application says stays as it is.
func varyByNginx(names []string) bool {
	for _, name := range names {
		switch name {
		case "Vary":
			return true
		case "Connection", "Keep-Alive", "Transfer-Encoding":
		default:
			if !slices.Contains(nginxOrder, name) {
				return false
			}
		}
	}
	return false
}

// repeat returns each of names as often as header has it.
func repeat(names []string, header http.Header) (all []string) {
	for _, name := range names {
		for range header[name] {
			all = append(all, name)
		}
	}
	return all
}

// What net/http adds to a header over HTTP/1.1, in this order. The rest it sorts.
var goTail = []string{"Date", "Content-Length", "Content-Type", "Connection", "Transfer-Encoding"}

// goAdded returns where the names begin that net/http has added.
func goAdded(names []string) int {
	i := slices.Index(names, "Date")
	if i < 0 {
		return len(names)
	}
	last := -1
	for _, name := range names[i:] {
		at := slices.Index(goTail, name)
		if at <= last {
			return len(names) // the date is one of the site's own fields
		}
		last = at
	}
	return i
}

func madeByGo(names []string) bool {
	return slices.IsSorted(names[:goAdded(names)])
}

// goOrder returns the order net/http has over HTTP/2: by name, then what it adds.
func goOrder(names []string, header http.Header) []string {
	last := []string{"Content-Length"}
	if len(names) > 0 {
		added := names[goAdded(names):]
		if slices.Contains(added, "Content-Type") {
			last = append([]string{"Content-Type"}, last...)
		}
		if slices.Contains(added, "Date") {
			last = append(last, "Date")
		}
	} else {
		last = append(last, "Date")
	}
	sorted := slices.DeleteFunc(slices.Sorted(maps.Keys(header)), func(name string) bool { return slices.Contains(last, name) })
	return repeat(append(sorted, last...), header)
}

// isNginx reports whether the Server header names nginx or what is made from it.
func isNginx(server string) bool {
	return slices.ContainsFunc([]string{"nginx", "openresty", "angie", "tengine", "freenginx"}, func(name string) bool {
		return len(server) >= len(name) && strings.EqualFold(server[:len(name)], name)
	})
}

// maxRecordedHead is more than Go's client takes from most sites.
const maxRecordedHead = 64 << 10

// headRecorder is a connection to the site over HTTP/1.1. It keeps the head of the
// answer to the request at work.
type headRecorder struct {
	net.Conn
	mu     sync.Mutex
	on     bool
	head   []byte
	fields []string
}

// start is called before the request is sent.
func (c *headRecorder) start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.on, c.head, c.fields = true, nil, nil
}

func (c *headRecorder) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.on && n > 0 {
		c.record(p[:n])
	}
	return n, err
}

func (c *headRecorder) record(p []byte) {
	c.head = append(c.head, p[:min(len(p), maxRecordedHead-len(c.head))]...)
	for {
		end := bytes.Index(c.head, []byte("\r\n\r\n"))
		if end < 0 {
			if len(c.head) == maxRecordedHead {
				c.on, c.head = false, nil
			}
			return
		}
		head := string(c.head[:end])
		if status, _, _ := strings.Cut(strings.TrimPrefix(head, "HTTP/1.1 "), " "); len(status) == 3 && status[0] == '1' && status != "101" {
			c.head = c.head[end+4:] // the answer is still to come
			continue
		}
		for _, line := range strings.Split(head, "\r\n")[1:] {
			if name, _, ok := strings.Cut(line, ":"); ok && name != "" && name[0] != ' ' && name[0] != '\t' {
				c.fields = append(c.fields, textproto.CanonicalMIMEHeaderKey(name))
			}
		}
		c.on, c.head = false, nil
		return
	}
}

// names returns the names in the order they came, or nil.
func (c *headRecorder) names() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fields
}

// IsCaddy reports whether the header of an answer comes from Caddy, if it tells.
// Caddy leaves its name out of what it has from another server, but for Via.
// Where the name is hidden, its announcement of HTTP/3 tells, which is that of quic-go.
func IsCaddy(header http.Header) (caddy, known bool) {
	for _, via := range header["Via"] {
		if strings.HasSuffix(via, " Caddy") {
			return true, true
		}
	}
	server := header.Get("Server")
	if server == "" && strings.HasPrefix(header.Get("Alt-Svc"), `h3=":`) && strings.HasSuffix(header.Get("Alt-Svc"), `"; ma=2592000`) {
		return true, true
	}
	return strings.HasPrefix(server, "Caddy"), server != ""
}

// HangUp ends an answer that has not begun as the site did, which has closed its
// connection: nginx resets the stream of "return 444" as one with a protocol
// error, Caddy that of "abort" with an internal one, as every server in Go.
func HangUp(w http.ResponseWriter) {
	for w != nil {
		if stream, ok := w.(interface{ HangUp() }); ok {
			stream.HangUp()
			break
		}
		wrapper, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		w = wrapper.Unwrap()
	}
	panic(http.ErrAbortHandler)
}
