package splithttp

import (
	"encoding/json"
	"net/http"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/http2"
)

// flowServerReceiveWindow is what a governed server grants for uploads unless
// configured otherwise: the most Linux autotuning lets one TCP socket buffer
// (tcp_rmem). Go's own 1 MiB per connection caps every upload on it at
// 1 MiB per round trip; the governor still holds the window to what is read.
const flowServerReceiveWindow = 6 << 20

// h2FlowOn reports whether the governor runs on this inbound or outbound:
// "h2Flow.enabled" if set, XRAY_XHTTP_FLOW=on otherwise.
func (c *Config) h2FlowOn() bool {
	switch c.GetH2Flow().GetMode() {
	case 1:
		return true
	case 2:
		return false
	}
	return flowEnabled.Load()
}

// flowServerSendWindow is what a governed server lets one connection's client
// hold of its data unless configured otherwise: the window a Go client grants
// one stream. A client under a memory limit, such as a phone's network
// extension, holds a few connections of that and stays within tens of MiB.
const flowServerSendWindow = 4 << 20

// h2SendWindow returns what one connection's client may hold of a governed
// server's data, 0 for no limit: "h2Flow.maxConnectionSendWindow", where -1
// lifts the limit and unset means flowServerSendWindow.
func (c *Config) h2SendWindow() int64 {
	switch w := c.GetH2Flow().GetMaxConnectionSendWindow(); {
	case w < 0:
		return 0
	case w == 0:
		return flowServerSendWindow
	default:
		return int64(w)
	}
}

// h2ConnWindow is the connection receive window net/http grants for h2: a
// value outside [65535, 2^31-1], which a proto config can carry, is its
// default, as in its setDefault.
func h2ConnWindow(h2 *http.HTTP2Config) int32 {
	if h2 != nil && h2.MaxReceiveBufferPerConnection >= h2InitWindow && h2.MaxReceiveBufferPerConnection <= h2MaxWindow {
		return int32(h2.MaxReceiveBufferPerConnection)
	}
	return 1 << 20 // Go's default
}

// h2ReceiveConfig returns the HTTP/2 receive windows this side grants, or nil
// to keep Go's defaults.
func (c *Config) h2ReceiveConfig(server bool) *http.HTTP2Config {
	f := c.GetH2Flow()
	stream, conn := int(f.GetMaxStreamReceiveWindow()), int(f.GetMaxConnectionReceiveWindow())
	if server && c.h2FlowOn() {
		if stream == 0 {
			stream = flowServerReceiveWindow
		}
		if conn == 0 {
			conn = flowServerReceiveWindow
		}
	}
	if stream == 0 && conn == 0 {
		return nil
	}
	return &http.HTTP2Config{
		MaxReceiveBufferPerStream:     stream,
		MaxReceiveBufferPerConnection: conn,
	}
}

// serverHTTP2Config returns the HTTP/2 settings of an XHTTP server over TCP,
// or nil to keep Go's defaults. Upstream's h2Params is the base; a receive
// window set in h2Flow overrides it, and with the governor on its defaults
// fill a window still unset. A governed server must not advertise more
// concurrent streams than the governor tracks.
func (c *Config) serverHTTP2Config() (*http.HTTP2Config, error) {
	var conf *http.HTTP2Config
	if len(c.H2Params) > 0 {
		conf = new(http.HTTP2Config)
		if err := json.Unmarshal(c.H2Params, conf); err != nil {
			return nil, errors.New("failed to parse h2Params").Base(err)
		}
	}
	f := c.GetH2Flow()
	stream, conn := int(f.GetMaxStreamReceiveWindow()), int(f.GetMaxConnectionReceiveWindow())
	governed := c.h2FlowOn()
	if conf == nil && stream == 0 && conn == 0 && !governed {
		return nil, nil
	}
	if conf == nil {
		conf = new(http.HTTP2Config)
	}
	if stream != 0 {
		conf.MaxReceiveBufferPerStream = stream
	}
	if conn != 0 {
		conf.MaxReceiveBufferPerConnection = conn
	}
	if governed {
		if conf.MaxReceiveBufferPerStream == 0 {
			conf.MaxReceiveBufferPerStream = flowServerReceiveWindow
		}
		if conf.MaxReceiveBufferPerConnection == 0 {
			conf.MaxReceiveBufferPerConnection = flowServerReceiveWindow
		}
		if conf.MaxConcurrentStreams > flowMaxStreams {
			return nil, errors.New("h2Params MaxConcurrentStreams ", conf.MaxConcurrentStreams, " exceeds the ", flowMaxStreams, " streams the h2Flow governor tracks")
		}
	}
	return conf, nil
}

// clientHTTP2Config returns the HTTP/2 settings of an XHTTP client: upstream's
// h2Params, with a receive window that h2Flow sets on top, or nil to keep the
// defaults.
func (c *Config) clientHTTP2Config(h2Params *http.HTTP2Config) *http.HTTP2Config {
	windows := c.h2ReceiveConfig(false)
	if windows == nil {
		return h2Params
	}
	conf := new(http.HTTP2Config)
	if h2Params != nil {
		*conf = *h2Params
	}
	if windows.MaxReceiveBufferPerStream != 0 {
		conf.MaxReceiveBufferPerStream = windows.MaxReceiveBufferPerStream
	}
	if windows.MaxReceiveBufferPerConnection != 0 {
		conf.MaxReceiveBufferPerConnection = windows.MaxReceiveBufferPerConnection
	}
	return conf
}

// newH2Transport returns the XHTTP client's HTTP/2 transport granting the
// given receive windows, as dialer.go builds it for a Chromium fingerprint:
// under the governor it gives credit back as it reads.
func newH2Transport(conf *http.HTTP2Config, governed bool) *http2.Transport {
	return &http2.Transport{HTTP2: conf, Browser: http2.Chromium, CreditAsRead: governed}
}
