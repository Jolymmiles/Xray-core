package xdrive

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/transport/internet"
)

// cutNetwork connects clients to an HTTP/2 server over memory. The first
// connection of a client whose dialer cuts dies when cut is closed: it still
// takes what is written, and nothing comes back, not even an error.
type cutNetwork struct {
	listener chanListener
	server   *http.Server
	cut      chan struct{}
	cutOnce  sync.Once
	serving  sync.WaitGroup
	handlers sync.WaitGroup // the handlers that have started
	access   sync.Mutex
	links    []*cutConn
}

type chanListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (l chanListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l chanListener) Close() error   { return nil }
func (l chanListener) Addr() net.Addr { return placeholderAddr }

func newCutNetwork(handler http.HandlerFunc) *cutNetwork {
	n := &cutNetwork{
		listener: chanListener{conns: make(chan net.Conn), closed: make(chan struct{})},
		server:   &http.Server{Protocols: new(http.Protocols)},
		cut:      make(chan struct{}),
	}
	n.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.handlers.Add(1)
		defer n.handlers.Done()
		handler(w, r)
	})
	n.server.Protocols.SetUnencryptedHTTP2(true)
	n.serving.Go(func() { _ = n.server.Serve(n.listener) })
	return n
}

func (n *cutNetwork) kill() { n.cutOnce.Do(func() { close(n.cut) }) }

func (n *cutNetwork) close() {
	n.access.Lock()
	for _, link := range n.links {
		_ = link.Close()
	}
	n.access.Unlock()
	close(n.listener.closed)
	_ = n.server.Close()
	n.serving.Wait()
	// A handler can outlive its connection, as one that sleeps in
	// answerAndCut does. The bubble ends with an error if one is left when the
	// test returns, and its clock stands still from then on. Once every other
	// goroutine of the bubble is blocked, each handler that will run has
	// counted itself, and the clock moves on while close waits for them.
	synctest.Wait()
	n.handlers.Wait()
}

// pool returns the connection pool of a storage for service that dials n. Its
// first connection dies with the network if cuts is set.
func (n *cutNetwork) pool(service string, cuts bool) *connPool {
	settings := &internet.MemoryStreamConfig{ProtocolSettings: &Config{Service: service}}
	return newConnPool(nil, 0, func(ctx context.Context) *http.Client {
		client := newServiceClient(ctx, new(sync.Map), settings, driveTimeout, driveMaxInflight)
		client.Transport.(*serviceTransport).secure.(*http.Transport).DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
			local, peer := net.Pipe()
			n.listener.conns <- peer
			n.access.Lock()
			defer n.access.Unlock()
			if !cuts {
				return h2Conn{local}, nil
			}
			cuts = false
			link := &cutConn{h2Conn: h2Conn{local}, cut: n.cut, closed: make(chan struct{})}
			n.links = append(n.links, link)
			return link, nil
		}
		return client
	})
}

type cutConn struct {
	h2Conn
	cut    <-chan struct{}
	closed chan struct{}
	once   sync.Once
}

func (c *cutConn) Read(p []byte) (int, error) {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-c.cut:
			_ = c.SetReadDeadline(time.Now())
		case <-stop:
		}
	}()
	n, err := c.Conn.Read(p)
	select {
	case <-c.cut:
		<-c.closed
		return 0, net.ErrClosed
	default:
		return n, err
	}
}

func (c *cutConn) Write(p []byte) (int, error) {
	select {
	case <-c.cut:
		return len(p), nil
	default:
		return c.Conn.Write(p)
	}
}

func (c *cutConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// A session survives a connection to its storage that dies without a sign.
// The peer gives up a missing segment after 30 s and a full slot ring after a
// minute, so the client has to notice the death before that. Only an
// unanswered PING shows it: the requests on the connection just get no answer.
func TestSessionSurvivesASilentlyCutConnection(t *testing.T) {
	t.Run("template, between a segment and its commit", func(t *testing.T) {
		captureLogs(t)
		synctest.Test(t, func(t *testing.T) {
			objects := new(objectStore)
			var network *cutNetwork
			network = newCutNetwork(func(w http.ResponseWriter, r *http.Request) {
				name := strings.TrimPrefix(r.URL.Path, "/files/")
				switch {
				case r.URL.Path == "/list":
					type entry struct {
						Name string `json:"name"`
					}
					page := []entry{}
					for _, name := range objects.names("") {
						page = append(page, entry{name})
					}
					_ = json.NewEncoder(w).Encode(page)
				case r.Method == http.MethodPut:
					if objects.take(name, r.Body) && strings.HasSuffix(name, "000000000.seg") {
						answerAndCut(w, network)
					}
				case r.Method == http.MethodDelete:
					objects.delete(name)
				default:
					objects.write(w, name)
				}
			})
			defer network.close()
			storage := func(cuts bool) *templateStorage {
				s, err := newTemplateStorage(nil, &Config{RemoteFolder: "folder", Template: `{
					"flatten": true,
					"put": {"method": "PUT", "url": "https://service.invalid/files/{name}"},
					"get": {"method": "GET", "url": "https://service.invalid/files/{name}"},
					"delete": {"method": "DELETE", "url": "https://service.invalid/files/{name}"},
					"list": {"url": "https://service.invalid/list?prefix={prefix}", "namesRegex": "\"name\":\"([^\"]+)\""}
				}`})
				if err != nil {
					t.Fatal(err)
				}
				s.conns.Close()
				s.conns = network.pool("template", cuts)
				return s
			}
			writer, reader := storage(true), storage(false)
			defer writer.Close()
			defer reader.Close()
			expectDelivery(t, writer.session().(*templateStorage), reader.session().(*templateStorage), []byte("hello"))
		})
	})
	t.Run("s3, with a segment missing", func(t *testing.T) {
		captureLogs(t)
		synctest.Test(t, func(t *testing.T) {
			objects := new(objectStore)
			var lost sync.Once
			var network *cutNetwork
			network = newCutNetwork(func(w http.ResponseWriter, r *http.Request) {
				key := strings.TrimPrefix(r.URL.Path, "/bucket/")
				switch {
				case r.Method == http.MethodPut:
					first := false
					if strings.HasSuffix(key, "000000000.seg") {
						lost.Do(func() { first = true })
					}
					if first {
						<-r.Context().Done() // The cut takes this request with it.
						return
					}
					if objects.take(key, r.Body) && strings.HasSuffix(key, "000000001.seg") {
						answerAndCut(w, network)
					}
				case r.Method == http.MethodDelete:
					objects.delete(key)
					w.WriteHeader(http.StatusNoContent)
				case key == "":
					_, _ = io.WriteString(w, "<ListBucketResult>")
					for _, key := range objects.names(r.URL.Query().Get("prefix")) {
						_, _ = io.WriteString(w, "<Contents><Key>"+key+"</Key></Contents>")
					}
					_, _ = io.WriteString(w, "</ListBucketResult>")
				default:
					objects.write(w, key)
				}
			})
			defer network.close()
			storage := func(cuts bool) *s3Storage {
				s, err := newS3Storage(nil, &Config{
					RemoteFolder: "folder", Secrets: []string{"key", "secret"},
					S3: &S3Config{Endpoint: "https://service.invalid", Bucket: "bucket", PathStyle: true},
				})
				if err != nil {
					t.Fatal(err)
				}
				s.conns.Close()
				s.conns = network.pool("s3", cuts)
				return s
			}
			writer, reader := storage(true), storage(false)
			defer writer.Close()
			defer reader.Close()
			expectDelivery(t, writer.session().(*s3Storage), reader.session().(*s3Storage), make([]byte, defaultSegmentBytes+10))
		})
	})
	t.Run("Drive, with a full slot ring", func(t *testing.T) {
		captureLogs(t)
		synctest.Test(t, func(t *testing.T) {
			files := new(objectStore)
			network := newCutNetwork(func(w http.ResponseWriter, r *http.Request) {
				id := path.Base(r.URL.Path)
				w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
				if r.Method == http.MethodPost || r.Method == http.MethodPatch {
					var file driveFile
					_ = json.NewDecoder(r.Body).Decode(&file)
					if r.Method == http.MethodPost {
						id = file.ID
					}
					files.put(id, []byte(file.Description))
					_ = json.NewEncoder(w).Encode(driveFile{ID: id})
					return
				}
				description, ok := files.get(id)
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, "{}")
					return
				}
				_ = json.NewEncoder(w).Encode(driveFile{ID: id, Description: string(description)})
			})
			defer network.close()
			storage, err := newDriveStorage(nil, &Config{RemoteFolder: "folder", Secrets: []string{"a", "b", "c"}})
			if err != nil {
				t.Fatal(err)
			}
			defer storage.Close()
			storage.oauth.Store(&driveToken{AccessToken: "token", expires: time.Now().Add(1000 * time.Hour)})
			for lane := range storage.pools {
				storage.pools[lane].Close()
				storage.pools[lane] = network.pool("google-drive", lane == int(priorityLane))
			}
			storage.openClients()
			session := storage.session().(*driveStorage)
			defer session.Close()
			write := slotTable{Slots: []string{"w0", "w1"}, Watermark: "w", name: "streams/s/s2c"}
			read := slotTable{Slots: []string{"r0", "r1"}, Watermark: "r", name: "streams/s/c2s"}
			conn := newSlotConn(t.Context(), session, write, read, paramsForStorage(&Config{}, session), nil, nil, func() {})
			defer conn.Close()
			defer conn.fail(errors.New("the test is over"))
			for _, frame := range []string{"a", "b", "c"} {
				if _, err := conn.Write([]byte(frame)); err != nil {
					t.Fatal(err)
				}
				time.Sleep(100 * time.Millisecond)
			}
			// The writer waits for the peer to free a slot. The connection it
			// asks on dies before the answer can reach it.
			time.Sleep(16 * time.Second)
			credit, err := json.Marshal(slotCredit{Seq: 0}.watermark())
			if err != nil {
				t.Fatal(err)
			}
			files.put("w", credit)
			network.kill()
			time.Sleep(90 * time.Second)
			slot, _ := files.get("w0")
			if frame, ok := decodeSlot(string(slot)); conn.ctx.Err() != nil || !ok || string(frame.data) != "c" {
				t.Fatalf("the slot holds %q, want the third frame; the session ended with %v", frame.data, context.Cause(conn.ctx))
			}
		})
	})
}

// answerAndCut answers a request and lets its connection die right after.
func answerAndCut(w http.ResponseWriter, network *cutNetwork) {
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	time.Sleep(time.Millisecond)
	network.kill()
}

type walSession interface {
	Storage
	Close() error
}

func expectDelivery(t *testing.T, writer, reader walSession, data []byte) {
	t.Helper()
	params := paramsFromConfig(&Config{})
	a := newConn(t.Context(), writer, "streams/s/c2s", "streams/s/s2c", params, false, func() { _ = writer.Close() })
	b := newConn(t.Context(), reader, "streams/s/s2c", "streams/s/c2s", params, true, func() { _ = reader.Close() })
	defer func() {
		for _, conn := range []*Conn{a, b} {
			conn.fail(errors.New("the test is over"))
			_ = conn.Close()
		}
	}()
	if _, err := a.Write(data); err != nil {
		t.Fatal(err)
	}
	if n, err := io.ReadFull(b, make([]byte, len(data))); err != nil {
		t.Fatalf("the peer read %d of %d bytes: %v", n, len(data), err)
	}
}

// objectStore holds the objects of a storage service.
type objectStore struct {
	access  sync.Mutex
	objects map[string][]byte
}

func (s *objectStore) put(name string, data []byte) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.objects == nil {
		s.objects = make(map[string][]byte)
	}
	s.objects[name] = data
}

func (s *objectStore) take(name string, body io.Reader) bool {
	data, err := io.ReadAll(body)
	if err != nil {
		return false
	}
	s.put(name, data)
	return true
}

func (s *objectStore) get(name string) ([]byte, bool) {
	s.access.Lock()
	defer s.access.Unlock()
	data, ok := s.objects[name]
	return data, ok
}

func (s *objectStore) write(w http.ResponseWriter, name string) {
	data, ok := s.get(name)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
		return
	}
	_, _ = w.Write(data)
}

func (s *objectStore) delete(name string) {
	s.access.Lock()
	defer s.access.Unlock()
	delete(s.objects, name)
}

func (s *objectStore) names(prefix string) []string {
	s.access.Lock()
	defer s.access.Unlock()
	var names []string
	for name := range s.objects {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	return names
}
