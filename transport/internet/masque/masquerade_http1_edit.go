package masque

import (
	"bufio"
	"bytes"
	go_errors "errors"
	"io"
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
}

// copy returns nil at the end of r. switched reports whether the site has left
// HTTP after the first request; it waits for the answer.
func (e *requestEditor) copy(w io.Writer, r io.Reader, switched func() bool) error {
	c := &editedCopy{editor: e, r: bufio.NewReaderSize(r, 4096), w: bufio.NewWriter(w)}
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
		if first && framing.upgrade && switched != nil {
			if err := c.fill(); err != nil { // a visitor who leaves is not waited for
				return err
			}
			if err := c.w.Flush(); err != nil {
				return err
			}
			if switched() {
				_, err := c.r.WriteTo(c.w)
				return err
			}
		}
		switch {
		case framing.unclear || framing.chunked && framing.length != "":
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
	}
}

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

// startLine passes the first line on as it comes, after any empty ones.
func (c *editedCopy) startLine() error {
	for empty := true; ; {
		if err := c.fill(); err != nil {
			return err
		}
		part, _ := c.r.Peek(c.r.Buffered())
		end := bytes.IndexByte(part, '\n')
		if end >= 0 {
			part = part[:end+1]
		}
		empty = empty && len(bytes.Trim(part, "\r\n")) == 0
		if _, err := c.w.Write(part); err != nil {
			return err
		}
		c.r.Discard(len(part))
		if end >= 0 && !empty {
			return nil
		}
	}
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
					c.introduce(f.host)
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
	switch strings.ToLower(strings.TrimSpace(name)) {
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
		if f.length != "" || value == "" || strings.Trim(value, "0123456789") != "" {
			f.unclear = true
		}
		f.length = value
	case "transfer-encoding":
		f.unclear = f.unclear || f.chunked || !strings.EqualFold(value, "chunked")
		f.chunked = true
	case "upgrade":
		f.upgrade = true
	}
	return line, false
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
