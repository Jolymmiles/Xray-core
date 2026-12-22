package conf

import (
	"strings"
	"testing"
)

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
		// Exact near the limit, where a float rounds either way.
		{"18446744073709551615 bps", 2305843009213693951, false},
		{"147573952589676412927 bps", 18446744073709551615, false},
		{"147573952589676412928 bps", 0, true},
		{"5.4 mbps", 54 * Megabyte / 80, false},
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

// A rate too large for a float64 fails in strconv.ParseFloat, before the
// exact check; it gets the same message naming the config value.
func TestBandwidthNamesAFloatOverflow(t *testing.T) {
	value := Bandwidth("1" + strings.Repeat("0", 400) + " bps")
	_, err := value.Bps()
	if err == nil {
		t.Fatalf("%.12q... = nil error, want bandwidth out of range", value)
	}
	if want := "bandwidth out of range: " + string(value); !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want it to contain %.40q...", err, want)
	}
}
