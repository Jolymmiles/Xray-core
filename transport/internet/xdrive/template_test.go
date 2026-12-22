package xdrive

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// objectService is a storage service with JSON listings. It takes an object's
// name from the path below /files/ or from the "path" query parameter.
type objectService struct {
	*httptest.Server
	mu       sync.Mutex
	objects  map[string]string
	requests []string // Method and target as sent.
}

func newObjectService(t *testing.T, names ...string) *objectService {
	s := &objectService{objects: make(map[string]string)}
	for _, name := range names {
		s.objects[name] = ""
	}
	s.Server = httptest.NewServer(s)
	t.Cleanup(s.Close)
	return s
}

func (s *objectService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.RequestURI)
	if r.URL.Path == "/list" {
		type object struct {
			Name string `json:"name"`
		}
		var page []object
		for _, name := range slices.Sorted(maps.Keys(s.objects)) {
			page = append(page, object{name})
		}
		_ = json.NewEncoder(w).Encode(page)
		return
	}
	name, inPath := strings.CutPrefix(r.URL.Path, "/files/")
	if !inPath {
		name = r.URL.Query().Get("path")
	}
	body, found := s.objects[name]
	switch {
	case r.Method == http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		s.objects[name] = string(b)
	case !found:
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodDelete:
		delete(s.objects, name)
	default:
		_, _ = io.WriteString(w, body)
	}
}

func (s *objectService) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.objects))
}

// storage places names in target, below the service's URL.
func (s *objectService) storage(t *testing.T, target string, flatten bool, secrets ...string) *templateStorage {
	object := func(method string) map[string]any {
		return map[string]any{"method": method, "url": s.URL + target, "headers": map[string]string{"X-Object": "{name}"}}
	}
	return newTestTemplate(t, map[string]any{
		"flatten": flatten,
		"put":     object("PUT"),
		"get":     object("GET"),
		"delete":  object("DELETE"),
		"list":    map[string]any{"url": s.URL + "/list?prefix={prefix}", "namesRegex": `"name":"((?:[^"\\]|\\.)+)"`},
	}, secrets...)
}

func newTestTemplate(t *testing.T, template map[string]any, secrets ...string) *templateStorage {
	raw, err := json.Marshal(template)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newTemplateStorage(nil, &Config{RemoteFolder: "folder", Template: string(raw), Secrets: secrets})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// Anyone who can write to the storage chooses names that the server's Delete
// finds in a listing. They are data: no placeholder in them expands, and they
// add nothing to the URL but the name.
func TestTemplateDeletePlacesListedNamesAsData(t *testing.T) {
	for name, target := range map[string]string{"path": "/files/{name}", "query": "/files?path={name}&x=1"} {
		t.Run(name, func(t *testing.T) {
			service := newObjectService(t,
				"streams~s~c2s~000000000.seg", "streams~s~{secret0}", "streams~s~{folder}", "streams~s~a?x=2",
				"streams~s~a#b", "streams~s~a b+c;d=e", "streams~s~é", "streams~other")
			storage := service.storage(t, target, true, "TOP-SECRET")
			if err := storage.Delete(context.Background(), "streams/s"); err != nil {
				t.Fatal(err)
			}
			if left := service.names(); !slices.Equal(left, []string{"streams~other"}) {
				t.Errorf("objects left: %q", left)
			}
			for _, request := range service.requests {
				if strings.Contains(request, "TOP-SECRET") {
					t.Errorf("a listed name put the secret into %q", request)
				}
			}
		})
	}
}

// The template does not say how its listing encodes names, so a name that reads
// differently in another encoding, or has a separator that flattening removes,
// could address another object. It is left alone, and the rest is deleted.
func TestTemplateDeleteRefusesAmbiguousListedNames(t *testing.T) {
	for _, name := range []string{"streams~s~/../../files/victim", "streams~s~..%2Fvictim", "streams~s~a&b", `streams~s~a"b`, `streams~s~a\b`, "streams~s~a\nb"} {
		t.Run(name, func(t *testing.T) {
			service := newObjectService(t, "streams~s~a", name, "streams~s~z", "victim")
			err := service.storage(t, "/files/{name}", true).Delete(context.Background(), "streams/s")
			if err == nil {
				t.Error("Delete reported no error")
			}
			if left, want := service.names(), slices.Sorted(slices.Values([]string{name, "victim"})); !slices.Equal(left, want) {
				t.Errorf("objects left: %q, want %q", left, want)
			}
			want := []string{"GET /list?prefix=streams~s~", "DELETE /files/streams~s~a", "DELETE /files/streams~s~z", "DELETE /files/streams~s"}
			if !slices.Equal(service.requests, want) {
				t.Errorf("requests: %q, want %q", service.requests, want)
			}
		})
	}
}

// XDRIVE's own names go out as they always have, in a path and in a query:
// the "/" of a name stays a separator unless the template flattens names.
func TestTemplateKeepsTheTargetsOfItsOwnNames(t *testing.T) {
	const name = "streams/0123abcd/c2s/000000001.seg"
	for _, c := range []struct {
		target, sent string
		flatten      bool
	}{
		{"/files/{name}", "/files/streams/0123abcd/c2s/000000001.seg", false},
		{"/files/{name}", "/files/streams~0123abcd~c2s~000000001.seg", true},
		{"/files?path={name}", "/files?path=streams/0123abcd/c2s/000000001.seg", false},
		{"/files?path={name}", "/files?path=streams~0123abcd~c2s~000000001.seg", true},
	} {
		service := newObjectService(t)
		storage, ctx := service.storage(t, c.target, c.flatten), context.Background()
		if err := storage.Put(ctx, name, []byte("data")); err != nil {
			t.Fatal(err)
		}
		if data, err := storage.Get(ctx, name); err != nil || string(data) != "data" {
			t.Fatalf("Get returned %q, %v", data, err)
		}
		if err := storage.Delete(ctx, name); err != nil {
			t.Fatal(err)
		}
		if _, err := storage.Get(ctx, name); err != errNotFound {
			t.Fatalf("Get after Delete returned %v", err)
		}
		requests := slices.DeleteFunc(service.requests, func(r string) bool { return strings.HasPrefix(r, "GET /list") })
		if want := []string{"PUT " + c.sent, "GET " + c.sent, "DELETE " + c.sent, "GET " + c.sent}; !slices.Equal(requests, want) {
			t.Errorf("requests: %q, want %q", requests, want)
		}
	}
}

func TestSubstExpandsTheTemplateOnce(t *testing.T) {
	vars := map[string]string{"folder": "{name}", "name": "{secret0}{secret1}", "secret0": "{secret1}", "secret1": "{folder}"}
	for range 32 { // The result must not depend on the order of the map.
		if got, want := subst("{folder}/{name}?{secret0}{unknown}", vars), "{name}/{secret0}{secret1}?{secret1}{unknown}"; got != want {
			t.Fatalf("subst returned %q, want %q", got, want)
		}
	}
}

// redirectingServices are a storage service that sends every request on, with
// status, to a second service on another host, and what each of them received.
type redirectingServices struct {
	origin, other *httptest.Server
	mu            sync.Mutex
	kept, left    []*http.Request
	leftBody      string
}

func newRedirectingServices(t *testing.T, status int) *redirectingServices {
	s := new(redirectingServices)
	answer := func(w http.ResponseWriter) { _, _ = io.WriteString(w, `{"access_token":"issued"}`) }
	s.other = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.left, s.leftBody = append(s.left, r), string(body)
		answer(w)
	}))
	t.Cleanup(s.other.Close)
	s.origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.kept = append(s.kept, r)
		switch path, moves := strings.CutPrefix(r.URL.Path, "/moves"); {
		case !moves:
			answer(w)
		case strings.HasPrefix(path, "/away"):
			http.Redirect(w, r, s.other.URL+path, status)
		default:
			http.Redirect(w, r, path, status)
		}
	}))
	t.Cleanup(s.origin.Close)
	return s
}

func (s *redirectingServices) storage(t *testing.T, path, putBody string) *templateStorage {
	object := map[string]any{"url": s.origin.URL + path + "/{name}?key={secret0}", "headers": map[string]string{"X-Key": "{secret0}"}}
	put := maps.Clone(object)
	put["method"], put["body"] = "PUT", putBody
	return newTestTemplate(t, map[string]any{
		"auth": map[string]any{
			"type": "oauth2", "tokenUrl": s.origin.URL + path + "/token?key=TOP-SECRET",
			"form": map[string]string{"refresh_token": "{secret0}"}, "header": map[string]string{"X-Token": "{token}"},
		},
		"put": put, "get": object, "delete": object,
		"list": map[string]any{"url": s.origin.URL, "namesRegex": "(x)"},
	}, "TOP-SECRET")
}

func TestTemplateTokenRequestStaysWithItsHost(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		services := newRedirectingServices(t, status)
		if token, _, err := services.storage(t, "/moves/away", "").fetchTemplateToken(context.Background()); err == nil {
			t.Errorf("status %d: the token request followed a redirect to another host and got %q", status, token)
		}
		if len(services.left) != 0 {
			t.Errorf("status %d: another host received the token request: %s with body %q and Referer %q", status, services.left[0].Method, services.leftBody, services.left[0].Referer())
		}
	}
	services := newRedirectingServices(t, http.StatusTemporaryRedirect)
	if token, _, err := services.storage(t, "/moves", "").fetchTemplateToken(context.Background()); err != nil || token != "issued" {
		t.Errorf("a redirect on the same host returned token %q, %v", token, err)
	}
}

// A service can keep its objects on another host. A redirect there works, but
// what the template sent to the first host stays there.
func TestTemplateRedirectLeavesSecretsBehind(t *testing.T) {
	ctx := context.Background()
	t.Run("another host", func(t *testing.T) {
		services := newRedirectingServices(t, http.StatusTemporaryRedirect)
		storage := services.storage(t, "/moves/away", "")
		storage.token, storage.tokenExpiry = "issued", time.Now().Add(time.Hour)
		if _, err := storage.Get(ctx, "a"); err != nil {
			t.Errorf("Get: %v", err)
		}
		if err := storage.session().(*templateStorage).Put(ctx, "a", []byte("data")); err != nil {
			t.Errorf("Put: %v", err)
		}
		if len(services.left) != 2 || services.leftBody != "data" {
			t.Fatalf("the other host received %d requests, the last with body %q", len(services.left), services.leftBody)
		}
		for _, r := range services.left {
			for _, name := range []string{"X-Key", "X-Token", "Referer"} {
				if value := r.Header.Get(name); value != "" {
					t.Errorf("%s sent %s %q to another host", r.Method, name, value)
				}
			}
		}
	})
	t.Run("another host, body from the template", func(t *testing.T) {
		services := newRedirectingServices(t, http.StatusTemporaryRedirect)
		storage := services.storage(t, "/moves/away", `{"key":"{secret0}","data":"{data}"}`)
		storage.token, storage.tokenExpiry = "issued", time.Now().Add(time.Hour)
		if err := storage.Put(ctx, "a", []byte("data")); err == nil || len(services.left) != 0 {
			t.Errorf("Put returned %v, another host received body %q", err, services.leftBody)
		}
	})
	t.Run("same host", func(t *testing.T) {
		services := newRedirectingServices(t, http.StatusTemporaryRedirect)
		storage := services.storage(t, "/moves", "")
		storage.token, storage.tokenExpiry = "issued", time.Now().Add(time.Hour)
		if _, err := storage.Get(ctx, "a"); err != nil {
			t.Fatal(err)
		}
		if last := services.kept[len(services.kept)-1]; last.Header.Get("X-Key") != "TOP-SECRET" || last.Header.Get("X-Token") != "issued" {
			t.Errorf("a redirect on the same host lost the headers: %v", last.Header)
		}
	})
}

// A template can have secrets in its URLs, and errors go to the log.
func TestTemplateErrorsHoldNoURL(t *testing.T) {
	captureLogs(t)
	for name, host := range map[string]string{"unreachable": "http://service.invalid", "invalid": "http://user:TOP-SECRET/x@service.invalid"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { // For the backoff between the attempts.
				object := map[string]any{"url": host + "/{name}?key={secret0}"}
				storage := newTestTemplate(t, map[string]any{
					"auth": map[string]any{"type": "oauth2", "tokenUrl": host + "/token?key=TOP-SECRET"},
					"put":  object, "get": object, "delete": object, "list": map[string]any{"url": host, "namesRegex": "(x)"},
				}, "TOP-SECRET")
				fail := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF })
				storage.client.Transport.(*serviceTransport).plain.RegisterProtocol("http", fail)
				_, _, tokenErr := storage.fetchTemplateToken(t.Context())
				storage.token, storage.tokenExpiry = "issued", time.Now().Add(time.Hour)
				_, err := storage.Get(t.Context(), "a")
				for _, err := range []error{tokenErr, err} {
					if err == nil || strings.Contains(err.Error(), "TOP-SECRET") {
						t.Errorf("error: %v", err)
					}
				}
			})
		})
	}
}
