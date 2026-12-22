package xdrive

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/log"
)

// logs keeps the log of a test: the default logger starts a goroutine that a
// synctest bubble would wait for.
type logs struct {
	mu       sync.Mutex
	messages []string
}

func (l *logs) Handle(m log.Message) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.messages = append(l.messages, m.String())
}

func (l *logs) containing(text string) (found []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, m := range l.messages {
		if strings.Contains(m, text) {
			found = append(found, m)
		}
	}
	return found
}

func captureLogs(t *testing.T) *logs {
	l := new(logs)
	log.RegisterHandler(l)
	t.Cleanup(func() { log.RegisterHandler(log.NewLogger(log.CreateStdoutLogWriter())) })
	return l
}

// fakeDrive keeps the descriptions of Drive files in memory and counts the
// media downloads.
type fakeDrive struct {
	mu        sync.Mutex
	files     map[string]string // file ID -> description
	media     map[string]string // file ID -> body
	downloads int
}

func (d *fakeDrive) set(id, description string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.files[id] = description
}

func (d *fakeDrive) get(id string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.files[id]
}

func (d *fakeDrive) RoundTrip(r *http.Request) (*http.Response, error) {
	status, reply := http.StatusOK, driveFile{ID: path.Base(r.URL.Path)}
	answer := func(status int, body string) (*http.Response, error) {
		return &http.Response{
			StatusCode: status, Request: r, Header: http.Header{"Date": {time.Now().UTC().Format(http.TimeFormat)}},
			Body: io.NopCloser(strings.NewReader(body)),
		}, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case r.Method == http.MethodPost || r.Method == http.MethodPatch:
		var file driveFile
		if err := json.NewDecoder(r.Body).Decode(&file); err != nil {
			return nil, err
		}
		if r.Method == http.MethodPost {
			reply.ID = file.ID
		}
		d.files[reply.ID] = file.Description
	case r.URL.Query().Get("alt") == "media":
		d.downloads++
		return answer(http.StatusOK, d.media[reply.ID])
	default:
		var ok bool
		if reply.Description, ok = d.files[reply.ID]; !ok {
			status = http.StatusNotFound
		}
	}
	body, err := json.Marshal(reply)
	if err != nil {
		return nil, err
	}
	return answer(status, string(body))
}

func (d *fakeDrive) storage(t *testing.T) *driveStorage {
	s, err := newDriveStorage(nil, &Config{RemoteFolder: "folder", Secrets: []string{"id", "secret", "refresh"}})
	if err != nil {
		t.Fatal(err)
	}
	s.oauth.Store(&driveToken{AccessToken: "token", expires: time.Now().Add(24 * time.Hour)})
	for i := range s.clients {
		s.clients[i] = &http.Client{Transport: d}
	}
	return s
}

// slotPair opens a connection whose peer the test plays through the files.
func (d *fakeDrive) slotPair(t *testing.T) *Conn {
	s := &driveStorage{driveShared: d.storage(t).driveShared, child: true}
	for i := range s.clients {
		s.clients[i] = &http.Client{Transport: d}
	}
	p := paramsForStorage(&Config{}, s)
	write := slotTable{Slots: []string{"w0", "w1"}, Watermark: "w", name: "streams/s/s2c"}
	read := slotTable{Slots: []string{"r0", "r1"}, Watermark: "r", name: "streams/s/c2s"}
	return newSlotConn(context.Background(), s, write, read, p, nil, nil, func() {})
}

func (d *fakeDrive) send(f slotFrame) {
	f.ack.Seq = -1
	d.set([]string{"r0", "r1"}[f.seq%2], base64.StdEncoding.EncodeToString(f.wireBytes()))
}

// What the peer still sends is discarded once this side has closed, so it buys
// the peer no time: Close ends slotStallTimeout after its own END at the latest.
func TestSlotConnCloseDoesNotWaitForAPeerThatKeepsSending(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		drive := &fakeDrive{files: make(map[string]string)}
		conn := drive.slotPair(t)
		var peer sync.WaitGroup
		peer.Go(func() {
			for seq := range int64(20) { // Each frame asks for credit well before the watchdog fires.
				drive.send(slotFrame{seq: seq, mode: slotInline, size: 1, data: []byte("a"), requestW1: true})
				time.Sleep(slotStallTimeout / 2)
			}
		})
		start := time.Now()
		conn.Close()
		if took := time.Since(start); took > slotStallTimeout+time.Second {
			t.Errorf("Close took %v while the peer kept sending, want at most %v", took, slotStallTimeout)
		}
		if f, ok := decodeSlot(drive.get("w0")); !ok || f.mode != slotEnd {
			t.Error("Close sent no END")
		}
		peer.Wait()
	})
}

// The watchdog counts from the last progress of this side's own data: a peer
// that takes it slowly, but takes it, still gets all of it and the END.
func TestSlotConnCloseDeliversItsLastDataToASlowPeer(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		drive := &fakeDrive{files: make(map[string]string)}
		conn := drive.slotPair(t)
		for _, b := range []string{"a", "b", "c"} { // The third frame waits for the first slot.
			if _, err := conn.Write([]byte(b)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
		}
		var peer sync.WaitGroup
		peer.Go(func() {
			for seq := range int64(2) {
				time.Sleep(slotStallTimeout * 2 / 3)
				watermark, _ := json.Marshal(slotCredit{Seq: seq}.watermark())
				drive.set("w", string(watermark))
			}
			time.Sleep(slotStallTimeout / 2)
			drive.send(slotFrame{mode: slotEnd})
		})
		start := time.Now()
		if err := conn.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if took := time.Since(start); took < slotStallTimeout {
			t.Errorf("Close took %v, the peer was meant to need more than %v", took, slotStallTimeout)
		}
		if f, ok := decodeSlot(drive.get("w0")); !ok || f.seq != 2 || string(f.data) != "c" {
			t.Errorf("the last frame was not delivered: seq %d, data %q", f.seq, f.data)
		}
		if f, ok := decodeSlot(drive.get("w1")); !ok || f.seq != 3 || f.mode != slotEnd {
			t.Errorf("the END was not delivered: seq %d, mode %d", f.seq, f.mode)
		}
		peer.Wait()
	})
}
