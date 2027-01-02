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

// fakeDrive keeps the descriptions of Drive files in memory, lists the
// announcements it is given and counts the media downloads.
type fakeDrive struct {
	mu        sync.Mutex
	files     map[string]string // file ID -> description
	listing   []driveFile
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
		body, ok := d.media[reply.ID]
		if !ok {
			return answer(http.StatusNotFound, "{}")
		}
		return answer(http.StatusOK, body)
	case reply.ID == "files":
		page, err := json.Marshal(map[string]any{"files": d.listing})
		if err != nil {
			return nil, err
		}
		return answer(http.StatusOK, string(page))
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

func (d *fakeDrive) CloseIdleConnections() {}

func (d *fakeDrive) storage(t *testing.T) *driveStorage {
	s, err := newDriveStorage(nil, &Config{Endpoint: "folder", Secrets: []string{"id", "secret", "refresh"}})
	if err != nil {
		t.Fatal(err)
	}
	s.oauth.Store(&driveToken{AccessToken: "token", expires: time.Now().Add(24 * time.Hour)})
	for i, pool := range s.pools {
		pool.Close()
		s.pools[i] = newConnPool(nil, 0, func(ctx context.Context) *http.Client {
			ctx, cancel := context.WithCancel(ctx)
			return &http.Client{Transport: &serviceTransport{ctx: ctx, cancel: cancel, secure: d, h1Hosts: new(sync.Map), stall: driveTimeout}}
		})
	}
	return s.openClients()
}

// The cooldown is shared by every session of a storage profile, so a server's
// Retry-After cannot set it further ahead than S3's.
func TestDriveCooldownCapsRetryAfter(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		for value, want := range map[string]time.Duration{
			"5":                       5 * time.Second,
			"999999999":               driveMaxBackoff,
			"99999999999999999999999": driveMaxBackoff,
			time.Now().Add(5 * time.Second).UTC().Format(http.TimeFormat): 5 * time.Second,
			"Fri, 31 Dec 2099 23:59:59 GMT":                               driveMaxBackoff,
		} {
			s := &driveStorage{driveShared: new(driveShared)}
			s.delayRequests(http.Header{"Retry-After": {value}})
			if delay := time.Until(s.coolUntil); delay != want {
				t.Errorf("Retry-After %q delays requests by %v, want %v", value, delay, want)
			}
		}
	})
}

// The listener reports a bad announcement once and downloads it again only after
// a pause, for a valid copy may show up later; upstream's pause did not cover one
// over the size limit. One that it could not download is tried at every poll.
func TestListenerRereadsABadDriveAnnouncementAfterAPause(t *testing.T) {
	const polls = 5
	for name, c := range map[string]struct {
		description string
		media       map[string]string
		downloads   int
	}{
		"inline, not Base64": {description: "!"},
		"inline, no ring":    {description: base64.StdEncoding.EncodeToString([]byte("{}"))},
		"media, no ring":     {media: map[string]string{"a": "{}"}, downloads: 1},
		"media, too large":   {media: map[string]string{"a": strings.Repeat(" ", driveMaxAnnounce+1)}, downloads: 1},
		"media, missing":     {downloads: polls},
	} {
		t.Run(name, func(t *testing.T) {
			logged := captureLogs(t)
			drive := &fakeDrive{media: c.media, listing: []driveFile{{
				ID: "a", Name: flatten(announceName(strings.Repeat("0", 32), time.Now())), Description: c.description,
				MimeType: "application/octet-stream", CreatedTime: time.Now().UTC().Format(time.RFC3339Nano),
			}}}
			l := &Listener{
				ctx: context.Background(), storage: &storageOwner{backend: drive.storage(t), sessions: map[string]int{"": 1}},
				params: paramsFromConfig(&Config{}), handled: make(map[string]time.Time), announcements: make(map[string]seenAnnouncement),
			}
			poll := func() {
				t.Helper()
				if accepted, err := l.acceptPending(context.Background()); accepted || err != nil {
					t.Fatalf("acceptPending returned %v, %v", accepted, err)
				}
			}
			for range polls {
				poll()
			}
			if drive.downloads != c.downloads {
				t.Errorf("%d polls downloaded the announcement %d times, want %d", polls, drive.downloads, c.downloads)
			}
			for name, a := range l.announcements { // The pause is over.
				a.retryAt = time.Now()
				l.announcements[name] = a
			}
			poll()
			if want := min(c.downloads+1, c.downloads*2); drive.downloads != want {
				t.Errorf("the poll after the pause left %d downloads, want %d", drive.downloads, want)
			}
			if warnings := logged.containing("failed to accept the announcement"); len(warnings) != 1 {
				t.Errorf("%d polls logged %d warnings, want 1: %q", polls, len(warnings), warnings)
			}
		})
	}
}
