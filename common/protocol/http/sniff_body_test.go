package http

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/session"
)

// The fork reads headers for routing attributes in a loop of its own
// (sniffHTTPAttributes). Like the host loop, it stops at the CRLF that ends
// the headers (upstream's 6298aebd): what follows is the body, and a line of
// it is no header.
func TestSniffHTTPAttributesStopAtTheEndOfTheHeaders(t *testing.T) {
	content := new(session.Content)
	ctx := session.ContextWithContent(context.Background(), content)
	payload := []byte("POST /form HTTP/1.1\r\nHost: example.com\r\nContent-Length: 24\r\n\r\nHost: localhost\r\nX-Body: 1")
	header, err := SniffHTTP(payload, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := header.Domain(); got != "example.com" {
		t.Fatalf("domain = %q, want example.com", got)
	}
	if got := content.Attributes["host"]; got != "example.com" {
		t.Fatalf("host attribute = %q, want example.com", got)
	}
	if got, ok := content.Attributes["x-body"]; ok {
		t.Fatalf("a line of the body became the attribute x-body = %q", got)
	}
}
