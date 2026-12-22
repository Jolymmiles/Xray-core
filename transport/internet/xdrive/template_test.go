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
