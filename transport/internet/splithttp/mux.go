package splithttp

import (
	"context"
	"crypto/rand"
	"math"
	"math/big"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
)

type XmuxConn interface {
	IsClosed() bool
}

type XmuxClient struct {
	XmuxConn     XmuxConn
	Running      atomic.Int32
	leftUsage    int32
	LeftRequests atomic.Int32
	UnreusableAt time.Time
	NotUsed      atomic.Bool
	// uploads counts the packet-up POSTs in flight. They do not count as
	// running for maxConcurrency, but a retired client closes only once they
	// end or xmuxRetiredUploadTimeout passes (docs/FORK.md).
	uploads      atomic.Int32
	drainExpired atomic.Bool
	drainTimer   atomic.Pointer[time.Timer]
	closeOnce    sync.Once
	closed       atomic.Bool
}

// xmuxRetiredUploadTimeout bounds how long a retired client stays open for
// its POSTs in flight. A POST normally ends one round trip after its body;
// a peer that withholds the responses must not keep a connection open per
// rotation.
var xmuxRetiredUploadTimeout = 30 * time.Second

func (c *XmuxClient) AddRunning() {
	c.Running.Add(1)
}

func (c *XmuxClient) DoneRunning() {
	c.Running.Add(-1)
	c.maybeClose()
}

// tryAddUpload counts a POST in the client unless XMUX has retired it.
func (c *XmuxClient) tryAddUpload() bool {
	c.uploads.Add(1)
	if c.NotUsed.Load() {
		c.doneUpload()
		return false
	}
	return true
}

func (c *XmuxClient) doneUpload() {
	c.uploads.Add(-1)
	c.maybeClose()
}

// retire takes the client out of use. It closes once its running dials and
// its POSTs end, or its dials end and the drain for its POSTs expires.
func (c *XmuxClient) retire() {
	c.NotUsed.Store(true)
	if c.uploads.Load() > 0 {
		timer := time.AfterFunc(xmuxRetiredUploadTimeout, c.expireUploads)
		c.drainTimer.Store(timer)
		// The last POST may have closed the client since the count, before
		// the timer was there to stop.
		if c.closed.Load() {
			timer.Stop()
		}
	}
	c.maybeClose()
}

// expireUploads lets the retired client close with POSTs in flight, which
// closing it ends.
func (c *XmuxClient) expireUploads() {
	c.drainExpired.Store(true)
	c.maybeClose()
}

// close the XmuxConn if it is not used and has no running requests or POSTs
func (c *XmuxClient) maybeClose() {
	if c.NotUsed.Load() && c.Running.Load() <= 0 && (c.uploads.Load() <= 0 || c.drainExpired.Load()) {
		c.close()
	}
}

// close closes the XmuxConn once, however many of retirement, the end of
// its last dial or POST, the drain and the dialer close reach it.
func (c *XmuxClient) close() {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if timer := c.drainTimer.Load(); timer != nil {
			timer.Stop()
		}
		common.Close(c.XmuxConn)
	})
}

type XmuxManager struct {
	xmuxConfig  *XmuxConfig
	concurrency int32
	connections int32
	newConnFunc func() XmuxConn
	xmuxClients []*XmuxClient
}

func NewXmuxManager(xmuxConfig *XmuxConfig, newConnFunc func() XmuxConn) *XmuxManager {
	return &XmuxManager{
		xmuxConfig:  xmuxConfig,
		concurrency: xmuxConfig.GetNormalizedMaxConcurrency().rand(),
		connections: xmuxConfig.GetNormalizedMaxConnections().rand(),
		newConnFunc: newConnFunc,
		xmuxClients: make([]*XmuxClient, 0),
	}
}

func (m *XmuxManager) detachClients() []*XmuxClient {
	clients := m.xmuxClients
	m.xmuxClients = nil
	return clients
}

func closeXmuxClients(clients []*XmuxClient) {
	for _, xmuxClient := range clients {
		xmuxClient.NotUsed.Store(true)
		xmuxClient.close()
	}
}

func (m *XmuxManager) newXmuxClient() *XmuxClient {
	xmuxClient := &XmuxClient{
		XmuxConn:  m.newConnFunc(),
		leftUsage: -1,
	}
	if x := m.xmuxConfig.GetNormalizedCMaxReuseTimes().rand(); x > 0 {
		xmuxClient.leftUsage = x - 1
	}
	xmuxClient.LeftRequests.Store(math.MaxInt32)
	if x := m.xmuxConfig.GetNormalizedHMaxRequestTimes().rand(); x > 0 {
		xmuxClient.LeftRequests.Store(x)
	}
	if x := m.xmuxConfig.GetNormalizedHMaxReusableSecs().rand(); x > 0 {
		xmuxClient.UnreusableAt = time.Now().Add(time.Duration(x) * time.Second)
	}
	m.xmuxClients = append(m.xmuxClients, xmuxClient)
	return xmuxClient
}

func (m *XmuxManager) GetXmuxClient(ctx context.Context) *XmuxClient { // when locking
	return m.getXmuxClient(ctx, true)
}

func (m *XmuxManager) GetExistingXmuxClient(ctx context.Context) *XmuxClient {
	return m.getXmuxClient(ctx, false)
}

func (m *XmuxManager) getXmuxClient(ctx context.Context, create bool) *XmuxClient {
	for i := 0; i < len(m.xmuxClients); {
		xmuxClient := m.xmuxClients[i]
		if xmuxClient.XmuxConn.IsClosed() ||
			xmuxClient.leftUsage == 0 ||
			xmuxClient.LeftRequests.Load() <= 0 ||
			(xmuxClient.UnreusableAt != time.Time{} && time.Now().After(xmuxClient.UnreusableAt)) {
			errors.LogDebug(ctx, "XMUX: removing xmuxClient, IsClosed() = ", xmuxClient.XmuxConn.IsClosed(),
				", Running = ", xmuxClient.Running.Load(),
				", leftUsage = ", xmuxClient.leftUsage,
				", LeftRequests = ", xmuxClient.LeftRequests.Load(),
				", UnreusableAt = ", xmuxClient.UnreusableAt)
			xmuxClient.retire()
			m.xmuxClients = append(m.xmuxClients[:i], m.xmuxClients[i+1:]...)
		} else {
			i++
		}
	}

	if len(m.xmuxClients) == 0 {
		if !create {
			return nil
		}
		errors.LogDebug(ctx, "XMUX: creating xmuxClient because xmuxClients is empty")
		return m.newXmuxClient()
	}

	if create && m.connections > 0 && len(m.xmuxClients) < int(m.connections) {
		errors.LogDebug(ctx, "XMUX: creating xmuxClient because maxConnections was not hit, xmuxClients = ", len(m.xmuxClients))
		return m.newXmuxClient()
	}

	xmuxClients := make([]*XmuxClient, 0)
	if m.concurrency > 0 {
		for _, xmuxClient := range m.xmuxClients {
			if xmuxClient.Running.Load() < m.concurrency {
				xmuxClients = append(xmuxClients, xmuxClient)
			}
		}
	} else {
		xmuxClients = m.xmuxClients
	}

	if len(xmuxClients) == 0 {
		if !create {
			return nil
		}
		errors.LogDebug(ctx, "XMUX: creating xmuxClient because maxConcurrency was hit, xmuxClients = ", len(m.xmuxClients))
		return m.newXmuxClient()
	}

	i, _ := rand.Int(rand.Reader, big.NewInt(int64(len(xmuxClients))))
	xmuxClient := xmuxClients[i.Int64()]
	if xmuxClient.leftUsage > 0 {
		xmuxClient.leftUsage -= 1
	}
	return xmuxClient
}
