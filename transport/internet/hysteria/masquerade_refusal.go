package hysteria

import (
	"context"
	gotls "crypto/tls"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// RefusedByNginx reports whether nginx answers a request over HTTP/2 or HTTP/3
// with its 400 page because of these fields. Go resets the stream for most of
// them, and serves the others. What came with MASQUE's own CONNECT is not looked
// at here.
func RefusedByNginx(fields []HeaderField) bool {
	pseudo := make(map[string]string, 4)
	var hosts, lengths []string
	regular := false
	for _, f := range fields {
		if strings.HasPrefix(f.Name, ":") {
			switch f.Name {
			case ":method", ":scheme", ":authority", ":path", ":protocol":
			default:
				return true
			}
			if _, twice := pseudo[f.Name]; twice || regular {
				return true
			}
			pseudo[f.Name] = f.Value
			continue
		}
		regular = true
		if f.Name != strings.ToLower(f.Name) || f.Name != "" && !httpguts.ValidHeaderFieldName(f.Name) {
			return true
		}
		switch f.Name {
		case "host":
			hosts = append(hosts, f.Value)
		case "content-length":
			lengths = append(lengths, f.Value)
		}
	}
	method, path := pseudo[":method"], pseudo[":path"]
	if method == "" || strings.Trim(method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_-") != "" || method == http.MethodConnect || pseudo[":scheme"] == "" {
		return true
	}
	if !strings.HasPrefix(path, "/") || strings.ContainsFunc(path, func(c rune) bool { return c <= ' ' || c == 0x7f }) {
		return true
	}
	if _, err := url.ParseRequestURI(path); err != nil {
		return true
	}
	authority, ok := pseudo[":authority"]
	if len(hosts) > 1 || ok && len(hosts) > 0 && hosts[0] != authority {
		return true
	}
	if !ok && len(hosts) > 0 {
		authority = hosts[0]
	}
	if !validHost(authority) || len(lengths) > 1 {
		return true
	}
	if len(lengths) > 0 {
		if _, err := strconv.ParseUint(lengths[0], 10, 63); err != nil {
			return true
		}
	}
	return false
}

func validHost(host string) bool {
	return host != "" && !strings.ContainsFunc(host, func(c rune) bool { return c <= ' ' || c > '~' || strings.ContainsRune("@%/", c) })
}

// ConnectionField returns the name of the first field that only HTTP/1.1 has, or
// "". Go refuses such a request, and nginx since 1.31.0.
func ConnectionField(fields []HeaderField) string {
	for _, name := range []string{"Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade", "Te"} {
		for _, f := range fields {
			if strings.EqualFold(f.Name, name) && (name != "Te" || f.Value != "trailers") {
				return name
			}
		}
	}
	return ""
}

// notRefused ends a request for a page that turned out not to be nginx's. It is what
// the site calls itself.
type notRefused string

// refusalWriter lets nothing pass but the 400 page of nginx.
type refusalWriter struct {
	http.ResponseWriter
	refuses func(server string) bool
	passed  bool
}

func (w *refusalWriter) WriteHeader(status int) {
	if server := w.Header().Get("Server"); !w.passed && (status != http.StatusBadRequest || !w.refuses(server)) {
		panic(notRefused(server))
	}
	w.passed = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *refusalWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK) // if there was none
	return w.ResponseWriter.Write(p)
}

func (w *refusalWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// ServeRefusal answers a request that nginx refuses with the page the site has for
// it, if the site is nginx. It reports whether it did, and what the site calls
// itself; if it did not, w is as it was. No client can send the request itself on,
// but nginx gives the same page to "GET *", which is well-formed otherwise.
func ServeRefusal(ctx context.Context, w http.ResponseWriter, fields []HeaderField, major int, remote string, state *gotls.ConnectionState, site http.Handler) (served bool, server string) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // the body of an answer that is not wanted
	r := (&http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Path: "*"},
		RequestURI: "*",
		ProtoMajor: major,
		Proto:      "HTTP/" + strconv.Itoa(major) + ".0",
		Header:     make(http.Header),
		Body:       http.NoBody,
		RemoteAddr: remote,
		TLS:        state,
	}).WithContext(ctx)
	if state != nil {
		r.Host = state.ServerName
	}
	for _, f := range fields {
		switch f.Name {
		case ":method":
			if f.Value == http.MethodHead {
				r.Method = f.Value
			}
		case ":authority", "host":
			if validHost(f.Value) {
				r.Host = f.Value
			}
		case "user-agent":
			if httpguts.ValidHeaderFieldValue(f.Value) {
				r.Header.Set("User-Agent", f.Value)
			}
		}
	}
	refuses := isNginx
	if !RefusedByNginx(fields) && (major == 2 || withoutBody(fields)) {
		refuses = refusesConnectionFields
	}
	refusal := &refusalWriter{ResponseWriter: w, refuses: refuses}
	header := w.Header().Clone()
	defer func() {
		if p := recover(); p != nil {
			name, ok := p.(notRefused)
			if !ok && (p != http.ErrAbortHandler || refusal.passed) {
				panic(p)
			}
			clear(w.Header())
			maps.Copy(w.Header(), header)
			served, server = false, string(name)
		}
	}()
	w.Header()["Content-Type"] = nil // the server would guess one the site did not give
	site.ServeHTTP(refusal, r)
	return refusal.passed, w.Header().Get("Server")
}

func withoutBody(fields []HeaderField) bool {
	return slices.Contains(fields, HeaderField{":method", http.MethodGet}) || slices.Contains(fields, HeaderField{":method", http.MethodHead})
}

// withoutConnectionFields returns the request of these fields, which has no body, as
// nginx before 1.31.0 takes it.
func withoutConnectionFields(ctx context.Context, fields []HeaderField, remote string, state *gotls.ConnectionState) (*http.Request, error) {
	r := &http.Request{ProtoMajor: 3, Proto: "HTTP/3.0", Header: make(http.Header), Body: http.NoBody, RemoteAddr: remote, TLS: state}
	var cookies []string
	for _, f := range fields {
		switch f.Name {
		case ":method":
			r.Method = f.Value
		case ":path":
			r.RequestURI = f.Value
			var err error
			if r.URL, err = url.ParseRequestURI(f.Value); err != nil {
				return nil, err
			}
		case ":authority", "host":
			r.Host = f.Value
		case "cookie":
			cookies = append(cookies, f.Value)
		default:
			if f.Name != "" && f.Name[0] != ':' && ConnectionField([]HeaderField{f}) == "" {
				if !httpguts.ValidHeaderFieldValue(f.Value) {
					return nil, http.ErrNotSupported
				}
				r.Header.Add(f.Name, f.Value)
			}
		}
	}
	if len(cookies) > 0 {
		r.Header.Set("Cookie", strings.Join(cookies, "; "))
	}
	return r.WithContext(ctx), nil
}

// refusesConnectionFields reports whether nginx of this name refuses a request over
// HTTP/2 or HTTP/3 for the fields that only HTTP/1.1 has. It does since 1.31.0.
func refusesConnectionFields(server string) bool {
	if !isNginx(server) {
		return false
	}
	_, version, _ := strings.Cut(server, "/")
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 3 || !strings.HasPrefix(server, "nginx/") {
		return true // the version is hidden, or counted otherwise
	}
	major, _ := strconv.Atoi(parts[0])
	minor, _ := strconv.Atoi(parts[1])
	return major > 1 || major == 1 && minor >= 31
}
