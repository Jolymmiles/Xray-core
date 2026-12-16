package conf

import "testing"

// A bandwidth whose bytes per second do not fit in a uint64 is a config error,
// as in Hysteria 2.14.1 (apernet/hysteria#1746): converting the overflowing
// float gave an arbitrary rate for Brutal instead.
func TestBandwidthRejectsOverflow(t *testing.T) {
	for _, test := range []struct {
		value Bandwidth
		want  uint64
		fail  bool
	}{
		// Valid whether a unit is 1000 or 1024 of the next smaller one.
		{"100 mbps", 100 * Megabyte / 8, false},
		// Its bits pass 2^64, its bytes per second do not.
		{"20000000 tbps", 20000000 * (Terabyte / 8), false},
		// The largest uint64 of bits: ParseFloat rounds it up to 2^64.
		{"18446744073709551615 bps", 1 << 61, false},
		{"200000000 tbps", 0, true},
		{"999999999999999999999 bps", 0, true},
	} {
		got, err := test.value.Bps()
		if test.fail {
			if err == nil {
				t.Errorf("%q = %d, want an error", test.value, got)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("%q = %d (%v), want %d", test.value, got, err, test.want)
		}
	}
}
