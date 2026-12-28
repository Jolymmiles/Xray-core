package congestion

import (
	"fmt"
	"strings"

	"github.com/apernet/quic-go"
	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/brutal"
)

const (
	TypeBBR  = "bbr"
	TypeReno = "reno"
)

func NormalizeType(congestionType string) (string, error) {
	switch normalized := strings.ToLower(congestionType); normalized {
	case "", TypeBBR:
		return TypeBBR, nil
	case TypeReno:
		return TypeReno, nil
	default:
		return "", fmt.Errorf("unsupported congestion type %q", congestionType)
	}
}

func NormalizeBBRProfile(profile string) (string, error) {
	normalized, err := bbr.ParseProfile(profile)
	if err != nil {
		return "", err
	}
	return string(normalized), nil
}

func UseBBR(conn *quic.Conn, profile bbr.Profile) {
	conn.SetCongestionControl(newBBR(seedPacketSize(conn.InitialPacketSize(), bbr.GetInitialPacketSize(conn.RemoteAddr())), profile))
}

func newBBR(size quiccongestion.ByteCount, profile bbr.Profile) *sizedSender {
	return &sizedSender{bbr.NewBbrSender(bbr.DefaultClock{}, size, profile), size}
}

func newBrutal(size quiccongestion.ByteCount, tx uint64, disableLossCompensation bool) *sizedSender {
	sender := brutal.NewBrutalSender(tx, disableLossCompensation)
	sender.SetMaxDatagramSize(size)
	return &sizedSender{sender, size}
}

// sizedSender learns the size of the packets from those that arrive. quic-go tells it
// only when path MTU discovery finds a larger one, which is over by the time a visitor
// of some while opens his first tunnel.
type sizedSender struct {
	quiccongestion.CongestionControlEx
	size quiccongestion.ByteCount
}

func (s *sizedSender) OnCongestionEventEx(priorInFlight quiccongestion.ByteCount, eventTime monotime.Time, acked []quiccongestion.AckedPacketInfo, lost []quiccongestion.LostPacketInfo) {
	for _, packet := range acked {
		s.SetMaxDatagramSize(packet.BytesAcked)
	}
	s.CongestionControlEx.OnCongestionEventEx(priorInFlight, eventTime, acked, lost)
}

// SetMaxDatagramSize never lowers the size: BBR panics on it.
func (s *sizedSender) SetMaxDatagramSize(size quiccongestion.ByteCount) {
	if size > s.size {
		s.size = size
		s.CongestionControlEx.SetMaxDatagramSize(size)
	}
}

func seedPacketSize(quicSize, byAddr quiccongestion.ByteCount) quiccongestion.ByteCount {
	if quicSize <= 0 {
		return byAddr
	}
	return min(quicSize, byAddr)
}

func UseBrutal(conn *quic.Conn, tx uint64, disableLossCompensation bool) {
	conn.SetCongestionControl(newBrutal(seedPacketSize(conn.InitialPacketSize(), quiccongestion.InitialPacketSize), tx, disableLossCompensation))
}

func UseConfigured(conn *quic.Conn, congestionType, bbrProfile string) {
	switch congestionType {
	case TypeReno:
		return
	default:
		UseBBR(conn, bbr.Profile(bbrProfile))
	}
}
