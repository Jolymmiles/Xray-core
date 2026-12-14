package dispatcher

import (
	"context"

	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/protocol/bittorrent"
	"github.com/xtls/xray-core/common/protocol/discord"
	"github.com/xtls/xray-core/common/protocol/http"
	"github.com/xtls/xray-core/common/protocol/quic"
	"github.com/xtls/xray-core/common/protocol/stun"
	"github.com/xtls/xray-core/common/protocol/tls"
)

type SniffResult interface {
	Protocol() string
	Domain() string
}

type protocolSniffer func(context.Context, []byte) (SniffResult, error)

// datagramSniffer sniffs a UDP flow from its datagrams kept apart; payload
// concatenates them, as a protocolSniffer reads them.
type datagramSniffer func(ctx context.Context, payload []byte, datagrams [][]byte) (SniffResult, error)

type protocolSnifferWithMetadata struct {
	protocolSniffer protocolSniffer
	// datagramSniffer, when set, takes the place of protocolSniffer when the
	// datagrams of a UDP flow can be told apart.
	datagramSniffer datagramSniffer
	fastHTTP        bool
	// A Metadata sniffer will be invoked on connection establishment only, with nil body,
	// for both TCP and UDP connections
	// It will not be shown as a traffic type for routing unless there is no other successful sniffing.
	metadataSniffer bool
	network         net.Network
}

type Sniffer struct {
	sniffer     []protocolSnifferWithMetadata
	fastHTTP    protocolSniffer
	hasMetadata bool
}

var defaultProtocolSniffers = [...]protocolSnifferWithMetadata{
	{protocolSniffer: func(_ context.Context, b []byte) (SniffResult, error) { return tls.SniffTLS(b) }, network: net.Network_TCP},
	{protocolSniffer: sniffHTTPOrTracker, fastHTTP: true, network: net.Network_TCP},
	{protocolSniffer: func(_ context.Context, b []byte) (SniffResult, error) { return bittorrent.SniffBittorrent(b) }, network: net.Network_TCP},
	{protocolSniffer: func(_ context.Context, b []byte) (SniffResult, error) { return stun.SniffSTUN(b) }, network: net.Network_TCP},
	{
		protocolSniffer: func(_ context.Context, b []byte) (SniffResult, error) { return quic.SniffQUIC(b) },
		datagramSniffer: func(_ context.Context, _ []byte, datagrams [][]byte) (SniffResult, error) {
			return quic.SniffQUICDatagrams(datagrams)
		},
		network: net.Network_UDP,
	},
	{
		protocolSniffer: func(_ context.Context, b []byte) (SniffResult, error) { return bittorrent.SniffUTP(b) },
		// A SYN is a whole datagram: read the first one, not the batch.
		datagramSniffer: func(_ context.Context, payload []byte, datagrams [][]byte) (SniffResult, error) {
			if len(datagrams) == 0 {
				return bittorrent.SniffUTP(payload)
			}
			return bittorrent.SniffUTPDatagram(datagrams[0])
		},
		network: net.Network_UDP,
	},
	{protocolSniffer: func(_ context.Context, b []byte) (SniffResult, error) { return bittorrent.SniffDHT(b) }, network: net.Network_UDP},
	{protocolSniffer: func(_ context.Context, b []byte) (SniffResult, error) { return bittorrent.SniffUDPTracker(b) }, network: net.Network_UDP},
	{
		protocolSniffer: func(_ context.Context, b []byte) (SniffResult, error) { return stun.SniffSTUN(b) },
		// A STUN message over UDP is its first datagram. An empty list of
		// datagrams (the cache's first buffer is longer than the scratch)
		// has no first datagram to read whole, and a stream reader would
		// take a datagram that only starts with one. A nil list (an empty
		// cache) goes to the stream reader, as for every sniffer.
		datagramSniffer: func(_ context.Context, _ []byte, datagrams [][]byte) (SniffResult, error) {
			if len(datagrams) == 0 {
				return nil, errUnknownContent
			}
			return stun.SniffSTUNDatagram(datagrams[0])
		},
		network: net.Network_UDP,
	},
	{
		protocolSniffer: func(_ context.Context, b []byte) (SniffResult, error) { return bittorrent.SniffLSD(b) },
		// An announce is a whole datagram: read the first one, and turn down
		// an empty list rather than read a batch as one.
		datagramSniffer: func(_ context.Context, _ []byte, datagrams [][]byte) (SniffResult, error) {
			if len(datagrams) == 0 {
				return nil, errUnknownContent
			}
			return bittorrent.SniffLSDDatagram(datagrams[0])
		},
		network: net.Network_UDP,
	},
	{
		protocolSniffer: func(_ context.Context, b []byte) (SniffResult, error) { return discord.SniffIPDiscovery(b) },
		// The request is the first datagram of a voice flow.
		datagramSniffer: func(_ context.Context, payload []byte, datagrams [][]byte) (SniffResult, error) {
			if len(datagrams) == 0 {
				return discord.SniffIPDiscovery(payload)
			}
			return discord.SniffIPDiscovery(datagrams[0])
		},
		network: net.Network_UDP,
	},
}

// sniffHTTPOrTracker is SniffHTTP but for an HTTP tracker request, which is
// BitTorrent (BEP 3) riding on HTTP: its protocol is bittorrent, and its
// domain is the HTTP Host, overridden as HTTP's is. Like SniffHTTP it decides
// from the request line, so it may stand in the HTTP precheck.
func sniffHTTPOrTracker(c context.Context, b []byte) (SniffResult, error) {
	tracker, trackerErr := bittorrent.SniffHTTPTracker(b)
	h, err := http.SniffHTTP(b, c)
	if err == nil && trackerErr == nil {
		return CompositeResult(h, tracker), nil
	}
	if err == nil {
		return h, nil
	}
	if trackerErr != nil {
		return nil, err
	}
	if err == common.ErrNoClue || err == protocol.ErrProtoNeedMoreData {
		return nil, err
	}
	return tracker, nil
}

func NewSniffer(ctx context.Context, fakeDNS dns.FakeDNSEngine) *Sniffer {
	ret := newSniffer(ctx, fakeDNS)
	return &ret
}

func newSniffer(ctx context.Context, fakeDNS dns.FakeDNSEngine) Sniffer {
	ret := Sniffer{
		sniffer:  defaultProtocolSniffers[:],
		fastHTTP: defaultProtocolSniffers[1].protocolSniffer,
	}
	if sniffer, err := newFakeDNSSniffer(fakeDNS); err == nil {
		ret.hasMetadata = true
		others := ret.sniffer
		ret.sniffer = append(ret.sniffer, sniffer)
		fakeDNSThenOthers, err := newFakeDNSThenOthers(ctx, sniffer, others)
		if err == nil {
			ret.sniffer = append([]protocolSnifferWithMetadata{fakeDNSThenOthers}, ret.sniffer...)
		}
	}
	return ret
}

var errUnknownContent = errors.New("unknown content")

func (s *Sniffer) Sniff(c context.Context, payload []byte, network net.Network) (SniffResult, error) {
	return s.SniffDatagrams(c, payload, nil, network)
}

// SniffDatagrams is Sniff for a payload that concatenates the datagrams of a
// UDP flow, given apart as well: a sniffer that reads datagrams on their own
// gets them, the others the payload.
func (s *Sniffer) SniffDatagrams(c context.Context, payload []byte, datagrams [][]byte, network net.Network) (SniffResult, error) {
	var pendingSniffer []protocolSnifferWithMetadata
	var precheckedHTTPResult SniffResult
	var precheckedHTTPError error
	httpPrechecked := false
	if network == net.Network_TCP && len(payload) != 0 && payload[0] != 0x16 {
		if s.fastHTTP != nil {
			precheckedHTTPResult, precheckedHTTPError = s.fastHTTP(c, payload)
			httpPrechecked = true
			if precheckedHTTPError == nil && precheckedHTTPResult != nil {
				return precheckedHTTPResult, nil
			}
		} else {
			for _, si := range s.sniffer {
				if !si.fastHTTP || si.metadataSniffer || si.network != network {
					continue
				}
				precheckedHTTPResult, precheckedHTTPError = si.protocolSniffer(c, payload)
				httpPrechecked = true
				if precheckedHTTPError == nil && precheckedHTTPResult != nil {
					return precheckedHTTPResult, nil
				}
				break
			}
		}
	}
	for _, si := range s.sniffer {
		protocolSniffer := si.protocolSniffer
		if si.metadataSniffer || si.network != network {
			continue
		}
		result, err := precheckedHTTPResult, precheckedHTTPError
		switch {
		case si.fastHTTP && httpPrechecked:
		case si.datagramSniffer != nil && datagrams != nil:
			result, err = si.datagramSniffer(c, payload, datagrams)
		default:
			result, err = protocolSniffer(c, payload)
		}
		if err == common.ErrNoClue {
			pendingSniffer = append(pendingSniffer, si)
			continue
		} else if err == protocol.ErrProtoNeedMoreData { // Sniffer protocol matched, but need more data to complete sniffing
			s.sniffer = []protocolSnifferWithMetadata{si}
			return nil, err
		}

		if err == nil && result != nil {
			return result, nil
		}
	}

	if len(pendingSniffer) > 0 {
		s.sniffer = pendingSniffer
		return nil, common.ErrNoClue
	}

	return nil, errUnknownContent
}

func (s *Sniffer) SniffMetadata(c context.Context) (SniffResult, error) {
	if !s.hasMetadata {
		return nil, common.ErrNoClue
	}
	var pendingSniffer []protocolSnifferWithMetadata
	for _, si := range s.sniffer {
		s := si.protocolSniffer
		if !si.metadataSniffer {
			pendingSniffer = append(pendingSniffer, si)
			continue
		}
		result, err := s(c, nil)
		if err == common.ErrNoClue {
			pendingSniffer = append(pendingSniffer, si)
			continue
		}

		if err == nil && result != nil {
			return result, nil
		}
	}

	if len(pendingSniffer) > 0 {
		s.sniffer = pendingSniffer
		return nil, common.ErrNoClue
	}

	return nil, errUnknownContent
}

func CompositeResult(domainResult SniffResult, protocolResult SniffResult) SniffResult {
	return &compositeResult{domainResult: domainResult, protocolResult: protocolResult}
}

type compositeResult struct {
	domainResult   SniffResult
	protocolResult SniffResult
}

func (c compositeResult) Protocol() string {
	return c.protocolResult.Protocol()
}

func (c compositeResult) Domain() string {
	return c.domainResult.Domain()
}

func (c compositeResult) ProtocolForDomainResult() string {
	return c.domainResult.Protocol()
}

type SnifferResultComposite interface {
	ProtocolForDomainResult() string
}

type SnifferIsProtoSubsetOf interface {
	IsProtoSubsetOf(protocolName string) bool
}

type snifferNormalizedDomain interface {
	DomainNormalized() bool
}

type simpleNormalizedSniffResult interface {
	NormalizedProtocolDomain() (protocol, domain string)
}
