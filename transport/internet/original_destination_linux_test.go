//go:build linux

package internet_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common"
	_ "github.com/xtls/xray-core/core" // Install the default transport table.
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/raw"
)

// Moved from transport/internet/tcp with GetOriginalDestination (b813aa5f).
func TestGetOriginalDestination(t *testing.T) {
	tcpServer := tcp.Server{}
	dest, err := tcpServer.Start()
	common.Must(err)
	defer tcpServer.Close()

	config, err := internet.ToMemoryStreamConfig(nil)
	common.Must(err)
	conn, err := raw.Dial(context.Background(), dest, config)
	common.Must(err)
	defer conn.Close()

	originalDest, err := internet.GetOriginalDestination(conn)
	if !(dest == originalDest || (err != nil && strings.Contains(err.Error(), "failed to call getsockopt"))) {
		t.Error("unexpected state")
	}
}
