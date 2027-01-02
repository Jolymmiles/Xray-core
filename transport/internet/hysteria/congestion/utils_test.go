package congestion

import (
	"testing"
	"time"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
)

type shortRTT struct {
	quiccongestion.RTTStatsProvider
}

func (shortRTT) MinRTT() time.Duration      { return time.Microsecond }
func (shortRTT) SmoothedRTT() time.Duration { return time.Microsecond }

type toldSize struct {
	quiccongestion.CongestionControlEx
	size quiccongestion.ByteCount
}

func (s *toldSize) SetMaxDatagramSize(size quiccongestion.ByteCount) {
	s.size = size
	s.CongestionControlEx.SetMaxDatagramSize(size)
}

// A sender that comes after path MTU discovery is told of no size. With a window of one
// small packet Brutal sent one packet at a time.
func TestSenderLearnsThePacketSize(t *testing.T) {
	const small, large = 1200, 1439
	for name, s := range map[string]*sizedSender{
		"BBR":    newBBR(small, bbr.ProfileStandard),
		"Brutal": newBrutal(small, 1000, false),
	} {
		t.Run(name, func(t *testing.T) {
			told := &toldSize{CongestionControlEx: s.CongestionControlEx}
			s.CongestionControlEx = told
			s.SetRTTStatsProvider(shortRTT{})
			if window := s.GetCongestionWindow(); name == "Brutal" && window != small {
				t.Errorf("the smallest window is %d at first, want %d", window, small)
			}
			now := monotime.Now()
			s.OnPacketSent(now, 0, 1, large, true)
			s.OnCongestionEventEx(large, now.Add(time.Millisecond), []quiccongestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: large, ReceivedTime: now}}, nil)
			if window := s.GetCongestionWindow(); name == "Brutal" && window != large {
				t.Errorf("the smallest window is %d, want %d", window, large)
			} else if told.size != large || window < large {
				t.Errorf("the size is %d and the window %d, want %d", told.size, window, large)
			}
			s.SetMaxDatagramSize(small) // BBR panics if it hears of it
			if told.size != large {
				t.Errorf("the size falls to %d", told.size)
			}
		})
	}
}

func TestBBRSeedPacketSizePreventsPMTUDecreasePanic(t *testing.T) {
	tests := []struct {
		name             string
		quicSize, byAddr quiccongestion.ByteCount
		want             quiccongestion.ByteCount
	}{
		{name: "QUIC smaller", quicSize: 1200, byAddr: 1252, want: 1200},
		{name: "address smaller", quicSize: 1252, byAddr: 1200, want: 1200},
		{name: "unknown QUIC size", quicSize: 0, byAddr: 1200, want: 1200},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := seedPacketSize(test.quicSize, test.byAddr); got != test.want {
				t.Fatalf("seedPacketSize(%d, %d) = %d, want %d", test.quicSize, test.byAddr, got, test.want)
			}
		})
	}
}
