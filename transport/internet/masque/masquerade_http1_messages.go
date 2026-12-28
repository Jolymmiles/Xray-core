package masque

import (
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// debt is what the site of a connection still owes the visitor.
type debt int

const (
	owesNothing debt = iota
	owesAnswer
	owesUnclear // the messages cannot be told apart
)

// maxPendingRequests is how many unanswered requests of a connection are kept apart.
const maxPendingRequests = 1000

// exchange follows what a visitor and the site say to each other over HTTP/1.1, as far
// as it takes to know whether an answer is still to come. It changes nothing.
type exchange struct {
	learn    func(header http.Header) // gets what an answer says of the server
	mu       sync.Mutex
	requests messageReader
	answers  messageReader
	pending  []string // the methods of the requests without an answer, the last maybe not whole
	switched bool     // to another protocol
}

func newExchange(learn func(header http.Header)) *exchange {
	return &exchange{learn: learn, answers: messageReader{server: make(http.Header)}}
}

// asked takes what the visitor says, before the site gets it.
func (e *exchange) asked(p []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.switched {
		e.requests.read(p, e.beginRequest)
	}
}

// answered takes what the site says.
func (e *exchange) answered(p []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.switched {
		e.answers.read(p, e.beginAnswer)
		const version = "HTTP/1."
		if line := e.answers.line; e.answers.at == atStart && string(line[:min(len(line), len(version))]) != version[:min(len(line), len(version))] {
			e.answers.at = atUnclear // as an answer to HTTP/0.9, which has no lines of its own
		}
	}
}

// owes says what is to come, or that the site is done with all that was asked as a whole.
func (e *exchange) owes() debt {
	e.mu.Lock()
	defer e.mu.Unlock()
	whole := len(e.pending)
	if whole > 0 && e.requests.inBody() {
		whole--
	}
	switch {
	case e.switched:
		return owesNothing
	case e.answers.at == atUnclear:
		return owesUnclear
	case whole > 0 || e.answers.at != atStart || len(e.answers.line) > 0:
		return owesAnswer
	case e.requests.at == atUnclear:
		return owesUnclear
	}
	return owesNothing
}

func (e *exchange) beginRequest(m *messageReader) {
	method, target, _ := strings.Cut(m.start, " ")
	if m.at == atUnclear {
		if method == http.MethodGet && target != "" && !strings.Contains(target, " ") {
			e.pending = append(e.pending, method) // of HTTP/0.9, the last of its connection
		}
		return
	}
	if len(e.pending) == maxPendingRequests || m.chunked && m.length >= 0 {
		m.at = atUnclear
		return
	}
	e.pending = append(e.pending, method)
	m.beginBody(false)
}

func (e *exchange) beginAnswer(m *messageReader) {
	if m.at == atUnclear {
		return
	}
	_, rest, _ := strings.Cut(m.start, " ")
	status, err := strconv.Atoi(rest[:min(3, len(rest))])
	if err != nil {
		m.at = atUnclear
		return
	}
	if status < 200 && status != http.StatusSwitchingProtocols {
		m.at = atStart
		return
	}
	e.learn(m.server)
	var method string // none if the site speaks first, as after a timeout
	if len(e.pending) > 0 {
		method, e.pending = e.pending[0], e.pending[1:]
	}
	switch {
	case status == http.StatusSwitchingProtocols, method == http.MethodConnect && status < 300:
		e.switched = true
	case method == http.MethodHead, status == http.StatusNoContent, status == http.StatusNotModified:
		m.at = atStart
	default:
		m.beginBody(true)
	}
}

type messagePlace int

const (
	atStart messagePlace = iota // of a message
	atFields
	atBody      // of a known length, or of the rest of the connection
	atChunkSize // or what ends the chunk before it
	atChunk
	atTrailers
	atUnclear
)

// messageReader finds the ends of the messages one side sends.
type messageReader struct {
	at      messagePlace
	line    []byte // the beginning of the line at work
	start   string // the first line of the message
	length  int64  // of its body, or -1
	chunked bool
	server  http.Header // of an answer, the fields that tell the server; nil for requests
	left    int64       // of the body or the chunk, or -1 for the rest of the connection
}

// maxKeptLine is more than any line has of what is looked at. The start of a request
// is shortened to its ends.
const maxKeptLine = 256

func (m *messageReader) inBody() bool {
	return m.at > atFields && m.at < atUnclear
}

// read takes the next part. begin is called after the header of each message and says
// what follows it, or, with atUnclear, after a first line that is none of HTTP/1.
func (m *messageReader) read(p []byte, begin func(*messageReader)) {
	for len(p) > 0 && m.at != atUnclear {
		if m.at == atBody || m.at == atChunk {
			if m.left < 0 {
				return
			}
			n := min(m.left, int64(len(p)))
			p = p[n:]
			if m.left -= n; m.left == 0 {
				if m.at == atBody {
					m.at = atStart
				} else {
					m.at = atChunkSize
				}
			}
			continue
		}
		end := bytes.IndexByte(p, '\n')
		if end < 0 {
			m.keep(p)
			return
		}
		m.keep(p[:end])
		p = p[end+1:]
		line := strings.TrimSuffix(string(m.line), "\r")
		m.line = m.line[:0]
		m.takeLine(line, begin)
	}
}

// keep adds to the line at work. Of a long one the end stays as well: it has the version
// of a request.
func (m *messageReader) keep(p []byte) {
	const tail = 16
	if len(m.line)+len(p) <= maxKeptLine {
		m.line = append(m.line, p...)
		return
	}
	last := append(m.line[max(0, len(m.line)-tail):len(m.line):len(m.line)], p[max(0, len(p)-tail):]...)
	last = last[max(0, len(last)-tail):]
	m.line = append(m.line, p[:max(0, min(len(p), maxKeptLine-tail-len(m.line)))]...)
	m.line = append(m.line[:maxKeptLine-tail], last...)
}

func (m *messageReader) takeLine(line string, begin func(*messageReader)) {
	switch m.at {
	case atStart:
		switch {
		case line == "":
		case strings.HasPrefix(line, "HTTP/1.") || strings.Contains(line, " HTTP/1."): // an answer, or a request
			m.at, m.start, m.length, m.chunked = atFields, line, -1, false
			clear(m.server)
		default:
			m.at, m.start = atUnclear, line
			begin(m)
		}
	case atFields:
		if line == "" {
			begin(m)
			return
		}
		name, value, _ := strings.Cut(line, ":")
		value = strings.Trim(value, " \t")
		switch strings.ToLower(name) {
		case "content-length":
			length, err := strconv.ParseUint(value, 10, 62)
			if err != nil || m.length >= 0 && m.length != int64(length) { // Go takes the same one twice
				m.at = atUnclear
				return
			}
			m.length = int64(length)
		case "transfer-encoding":
			if !strings.EqualFold(value, "chunked") || m.chunked {
				m.at = atUnclear
				return
			}
			m.chunked = true
		case "server", "via", "alt-svc":
			if m.server != nil {
				m.server.Add(name, value)
			}
		}
	case atChunkSize:
		digits, _, _ := strings.Cut(line, ";")
		size, err := strconv.ParseUint(strings.Trim(digits, " \t"), 16, 62)
		switch {
		case err != nil:
			m.at = atUnclear
		case size == 0:
			m.at = atTrailers
		default:
			m.at, m.left = atChunk, int64(size)+2 // with the end of its line
		}
	case atTrailers:
		if line == "" {
			m.at = atStart
		}
	}
}

// beginBody goes on after a header. toEnd says that a body without a length lasts as
// long as the connection.
func (m *messageReader) beginBody(toEnd bool) {
	switch {
	case m.chunked:
		m.at = atChunkSize
	case m.length > 0 || m.length < 0 && toEnd:
		m.at, m.left = atBody, m.length
	default:
		m.at = atStart
	}
}
