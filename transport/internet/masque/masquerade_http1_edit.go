package masque

import (
	"bufio"
	"bytes"
	"cmp"
	go_errors "errors"
	"io"
	"slices"
	"strconv"
	"strings"
)

// maxEditedLine is more than web servers take of a line.
const maxEditedLine = 64 << 10

// errUnclearRequest ends the requests of a visitor when it is not clear where the
// next one begins. The site has got the header, and refuses it.
var errUnclearRequest = go_errors.New("the end of the request is not clear")

// requestEditor passes the requests of an HTTP/1.1 visitor on as they are, but for
// the fields that say who he is or which host he asks. Those he wrote himself are
// left out, whatever the site makes of the request.
type requestEditor struct {
	forwardedFor string // the address of the visitor, or "" to pass his own fields on
	host         string // in place of the one he asks, or ""
}

// requestFraming is what a header says about the body.
type requestFraming struct {
	host    string
	length  string
	chunked bool
	unclear bool
	upgrade bool
	other   bool // than an upgrade that hides no requests
}

// copy returns nil at the end of r. switched reports whether the site has left
// HTTP after the first request; it waits for the answer.
func (e *requestEditor) copy(w io.Writer, r io.Reader, switched func() bool) error {
	c := &editedCopy{editor: e, r: bufio.NewReaderSize(r, 4096), w: bufio.NewWriter(w), out: w}
	err := c.requests(switched)
	if flushErr := c.w.Flush(); err == nil || err == io.EOF {
		err = flushErr
	}
	return err
}

type editedCopy struct {
	editor *requestEditor
	r      *bufio.Reader
	w      *bufio.Writer
	out    io.Writer // under w
	host   string    // in the first line of the request at work, which counts more than the field
	ends   []byte    // the last bytes of that line
}

func (c *editedCopy) requests(switched func() bool) error {
	for first := true; ; first = false {
		if err := c.startLine(); err != nil {
			return err
		}
		framing, err := c.fields(true)
		if err != nil {
			return err
		}
		switch {
		case framing.unclear || framing.chunked && framing.length != "" && !c.chunksCount():
			return errUnclearRequest
		case framing.chunked:
			err = c.chunks()
		case framing.length != "":
			var length uint64
			if length, err = strconv.ParseUint(framing.length, 10, 63); err != nil {
				return errUnclearRequest
			}
			err = c.body(int64(length))
		}
		if err != nil {
			return err
		}
		if first && framing.upgrade && !framing.other && switched != nil { // the site may want the body before it answers
			if err := c.fill(); err != nil { // a visitor who leaves is not waited for
				return err
			}
			if err := c.w.Flush(); err != nil {
				return err
			}
			if switched() {
				_, err := c.r.WriteTo(c.out)
				return err
			}
		}
	}
}

// chunksCount reports whether servers have to leave out a length beside chunks (RFC 9112,
// 6.3) or refuse the request. Before HTTP/1.1 there were no chunks, and Go takes the length.
func (c *editedCopy) chunksCount() bool {
	return string(bytes.TrimRight(c.ends, "\r\n")) == http1Version
}

// http1Version is how the first line of a request ends.
const http1Version = " HTTP/1.1"

// fill waits for more of the visitor. What he has sent does not wait with it.
func (c *editedCopy) fill() error {
	if c.r.Buffered() == 0 {
		if err := c.w.Flush(); err != nil {
			return err
		}
	}
	_, err := c.r.Peek(1)
	return err
}

// startLine passes the first line on as it comes, after any empty ones. One that
// names a host waits for its end.
func (c *editedCopy) startLine() error {
	var held []byte // until it is clear what is asked for
	c.host, c.ends = "", c.ends[:0]
	for empty, asked := true, false; ; {
		if err := c.fill(); err != nil {
			c.w.Write(held)
			return err
		}
		part, _ := c.r.Peek(c.r.Buffered())
		end := bytes.IndexByte(part, '\n')
		if end >= 0 {
			part = part[:end+1]
		}
		empty = empty && len(bytes.Trim(part, "\r\n")) == 0
		taken := len(part)
		if !asked && !empty {
			held = append(held, part...)
			whole, clear := targetHasHost(held)
			if end < 0 && len(held) < maxEditedLine && (whole || !clear) {
				c.r.Discard(taken)
				continue
			}
			if whole && end >= 0 {
				held = c.targetWithoutHost(held)
			}
			part, held, asked = held, nil, true
			if whole && end < 0 {
				c.w.Write(part)
				return errUnclearRequest
			}
		}
		if _, err := c.w.Write(part); err != nil {
			return err
		}
		const enough = len(http1Version + "\r\n")
		c.ends = append(c.ends, part[max(0, len(part)-enough):]...)
		c.ends = c.ends[max(0, len(c.ends)-enough):]
		c.r.Discard(taken)
		if end >= 0 && !empty {
			return nil
		}
	}
}

// targetHasHost reports whether the beginning of a first line asks for something
// that does not begin with a slash, and whether that is clear yet.
func targetHasHost(line []byte) (whole, clear bool) {
	line = bytes.TrimLeft(line, "\r\n")
	method := bytes.IndexFunc(line, func(c rune) bool { return !isLetter(c) && c != '-' && c != '_' })
	if method < 0 {
		return false, false
	}
	target := bytes.TrimLeft(line[method:], " \t")
	if len(target) == 0 {
		return false, false
	}
	return len(target) < len(line)-method && isLetter(rune(target[0])), true
}

func isLetter(c rune) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// targetWithoutHost notes the host in the target of a first line and returns the line
// as the site gets it.
func (c *editedCopy) targetWithoutHost(line []byte) []byte {
	begin := bytes.IndexAny(line, " \t")
	begin += len(line[begin:]) - len(bytes.TrimLeft(line[begin:], " \t"))
	target := line[begin:]
	if end := bytes.IndexAny(target, " \t\r\n"); end >= 0 {
		target = target[:end]
	}
	scheme := bytes.Index(target, []byte("://"))
	if scheme < 0 || bytes.ContainsFunc(target[:scheme], func(r rune) bool { return !isLetter(r) && !strings.ContainsRune("0123456789+-.", r) }) {
		return line // of a CONNECT, or for the site to refuse
	}
	host := target[scheme+len("://"):]
	path := []byte(nil)
	if end := bytes.IndexAny(host, "/?#"); end >= 0 {
		host, path = host[:end], host[end:]
	}
	c.host = string(host[bytes.LastIndexByte(host, '@')+1:])
	if c.editor.host == "" {
		return line
	}
	if len(path) == 0 || path[0] != '/' {
		path = append([]byte("/"), path...)
	}
	return slices.Concat(line[:begin], path, line[begin+len(target):])
}

// line returns a whole line with its end. A part of one is left out, but for one
// that is too long for any site.
func (c *editedCopy) line() (string, error) {
	var line []byte
	for {
		if err := c.fill(); err != nil {
			return "", err
		}
		part, _ := c.r.Peek(min(c.r.Buffered(), maxEditedLine-len(line)))
		end := bytes.IndexByte(part, '\n')
		if end >= 0 {
			part = part[:end+1]
		}
		line = append(line, part...)
		c.r.Discard(len(part))
		if end >= 0 {
			return string(line), nil
		}
		if len(line) == maxEditedLine {
			return string(line), errUnclearRequest
		}
	}
}

// fields passes on the header of a request, or the trailers.
func (c *editedCopy) fields(header bool) (f requestFraming, err error) {
	left := false // out, with what is folded into it
	for {
		line, err := c.line()
		if err == nil || err == errUnclearRequest {
			text := strings.TrimRight(line, "\r\n")
			switch {
			case text == "" && err == nil:
				if header {
					c.introduce(cmp.Or(c.host, f.host))
				}
				_, err := c.w.WriteString(line)
				return f, err
			case text != "" && (text[0] == ' ' || text[0] == '\t'):
				f.unclear = f.unclear || !left
			default:
				line, left = c.field(line, text, &f)
			}
			if !left {
				if _, err := c.w.WriteString(line); err != nil {
					return f, err
				}
			}
		}
		if err != nil {
			return f, err
		}
	}
}

// field returns the line of a field as the site gets it, or whether it does not.
func (c *editedCopy) field(line, text string, f *requestFraming) (string, bool) {
	name, value, _ := strings.Cut(text, ":")
	value = strings.Trim(value, " \t")
	// Servers know no spaces and letters but those of ASCII. They refuse a name with a
	// space after it, or take it for another one.
	known := lowerASCII(strings.Trim(name, " \t"))
	if len(known) != len(name) && (known == "content-length" || known == "transfer-encoding") {
		f.unclear = true
	}
	switch known {
	case "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded":
		return line, c.editor.forwardedFor != ""
	case "host":
		if f.host == "" {
			f.host = value
		}
		if c.editor.host != "" {
			line = "Host: " + c.editor.host + line[len(text):]
		}
	case "content-length":
		if f.length != "" && f.length != value || value == "" || strings.Trim(value, "0123456789") != "" {
			f.unclear = true
		}
		f.length = value
	case "transfer-encoding":
		f.unclear = f.unclear || f.chunked || lowerASCII(value) != "chunked"
		f.chunked = true
	case "upgrade":
		f.upgrade = true
		// Apache can switch to these, and requests would go on where nobody looks at them.
		to := lowerASCII(value)
		f.other = f.other || strings.Contains(to, "h2c") || strings.Contains(to, "tls") || strings.Contains(to, "http")
	}
	return line, false
}

func lowerASCII(s string) string {
	return strings.Map(func(c rune) rune {
		if c >= 'A' && c <= 'Z' {
			return c + 'a' - 'A'
		}
		return c
	}, s)
}

// introduce says who the visitor is, as ReverseProxy does over the other versions.
func (c *editedCopy) introduce(host string) {
	if c.editor.forwardedFor != "" {
		c.w.WriteString("X-Forwarded-For: " + c.editor.forwardedFor + "\r\nX-Forwarded-Host: " + host + "\r\nX-Forwarded-Proto: https\r\n")
	}
}

func (c *editedCopy) body(length int64) error {
	for length > 0 {
		if err := c.fill(); err != nil {
			return err
		}
		n, err := io.CopyN(c.w, c.r, min(length, int64(c.r.Buffered())))
		length -= n
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *editedCopy) chunks() error {
	for {
		line, err := c.line()
		if err != nil {
			return err
		}
		if _, err := c.w.WriteString(line); err != nil {
			return err
		}
		size, _, _ := strings.Cut(strings.TrimRight(line, "\r\n"), ";")
		length, err := strconv.ParseUint(strings.Trim(size, " \t"), 16, 62)
		if err != nil {
			return errUnclearRequest
		}
		if length == 0 {
			_, err := c.fields(false)
			return err
		}
		if err := c.body(int64(length)); err != nil {
			return err
		}
		if line, err = c.line(); err != nil {
			return err
		}
		if _, err := c.w.WriteString(line); err != nil {
			return err
		}
		if strings.TrimRight(line, "\r\n") != "" {
			return errUnclearRequest
		}
	}
}
