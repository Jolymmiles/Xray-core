package xdrive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The root client serves the listener and the token requests. Its connections
// end with the storage, like those of the sessions, also while a request runs.
func TestStorageCloseEndsTheRootConnections(t *testing.T) {
	for name, open := range map[string]func(url string) (backend, error){
		"s3": func(url string) (backend, error) {
			return newS3Storage(nil, &Config{RemoteFolder: "folder", Secrets: []string{"key", "secret"}, S3: &S3Config{Endpoint: url, Bucket: "bucket", PathStyle: true}})
		},
		"template": func(url string) (backend, error) {
			op := `{"url":"` + url + `/{name}"}`
			return newTemplateStorage(nil, &Config{Template: `{"put":` + op + `,"get":` + op + `,"delete":` + op + `,"list":{"url":"` + url + `","namesRegex":"(x)"}}`})
		},
	} {
		t.Run(name, func(t *testing.T) {
			started, ended := make(chan struct{}), make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				close(started)
				<-r.Context().Done() // The client's connection is gone.
				close(ended)
			}))
			defer server.Close()
			storage, err := open(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			listed := make(chan struct{})
			go func() {
				defer close(listed)
				_, _ = storage.List(ctx, "sessions")
			}()
			defer func() {
				cancel()
				<-listed
			}()
			<-started
			if err := storage.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Error("the connection of the root client outlived the storage")
			}
		})
	}
}
