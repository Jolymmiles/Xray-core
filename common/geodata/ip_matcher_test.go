package geodata

import (
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
)

func buildIPMatcher(rawRules ...string) IPMatcher {
	rules, err := ParseIPRules(rawRules)
	common.Must(err)

	matcher, err := newIPRegistry().BuildIPMatcher(rules)
	common.Must(err)

	return matcher
}

func sortIPStrings(ips []net.IP) []string {
	output := make([]string, 0, len(ips))
	for _, ip := range ips {
		output = append(output, ip.String())
	}
	slices.Sort(output)
	return output
}

func TestIPMatcher(t *testing.T) {
	matcher := buildIPMatcher(
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.168.0.0/16",
		"192.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"8.8.8.8/32",
		"91.108.4.0/16",
	)

	testCases := []struct {
		Input  string
		Output bool
	}{
		{
			Input:  "192.168.1.1",
			Output: true,
		},
		{
			Input:  "192.0.0.0",
			Output: true,
		},
		{
			Input:  "192.0.1.0",
			Output: false,
		},
		{
			Input:  "0.1.0.0",
			Output: true,
		},
		{
			Input:  "1.0.0.1",
			Output: false,
		},
		{
			Input:  "8.8.8.7",
			Output: false,
		},
		{
			Input:  "8.8.8.8",
			Output: true,
		},
		{
			Input:  "2001:cdba::3257:9652",
			Output: false,
		},
		{
			Input:  "91.108.255.254",
			Output: true,
		},
	}

	for _, test := range testCases {
		if v := matcher.Match(xnet.ParseAddress(test.Input).IP()); v != test.Output {
			t.Error("unexpected output: ", v, " for test case ", test)
		}
	}
}

func TestIPMatcherFullCIDR4(t *testing.T) {
	matcher := buildIPMatcher(
		"0.0.0.0/0",
	)

	testCases := []struct {
		Input  string
		Output bool
	}{
		{
			Input:  "192.168.1.1",
			Output: true,
		},
		{
			Input:  "0.0.0.0",
			Output: true,
		},
		{
			Input:  "255.255.255.255",
			Output: true,
		},
		{
			Input:  "2001:cdba::3257:9652",
			Output: false,
		},
		{
			Input:  "::0",
			Output: false,
		},
		{
			Input:  "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
			Output: false,
		},
	}

	for _, test := range testCases {
		if v := matcher.Match(xnet.ParseAddress(test.Input).IP()); v != test.Output {
			t.Error("unexpected output: ", v, " for test case ", test)
		}
	}
}

func TestIPMatcherFullCIDR6(t *testing.T) {
	matcher := buildIPMatcher(
		"::0/0",
	)

	testCases := []struct {
		Input  string
		Output bool
	}{
		{
			Input:  "192.168.1.1",
			Output: false,
		},
		{
			Input:  "0.0.0.0",
			Output: false,
		},
		{
			Input:  "255.255.255.255",
			Output: false,
		},
		{
			Input:  "2001:cdba::3257:9652",
			Output: true,
		},
		{
			Input:  "::0",
			Output: true,
		},
		{
			Input:  "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
			Output: true,
		},
	}

	for _, test := range testCases {
		if v := matcher.Match(xnet.ParseAddress(test.Input).IP()); v != test.Output {
			t.Error("unexpected output: ", v, " for test case ", test)
		}
	}
}

func TestIPMatcherRegression(t *testing.T) {
	matcher := buildIPMatcher(
		"98.108.20.0/22",
		"98.108.20.0/23",
	)

	testCases := []struct {
		Input  string
		Output bool
	}{
		{
			Input:  "98.108.22.11",
			Output: true,
		},
		{
			Input:  "98.108.25.0",
			Output: false,
		},
	}

	for _, test := range testCases {
		if v := matcher.Match(xnet.ParseAddress(test.Input).IP()); v != test.Output {
			t.Error("unexpected output: ", v, " for test case ", test)
		}
	}
}

func TestIPReverseMatcher(t *testing.T) {
	matcher := buildIPMatcher(
		"8.8.8.8/32",
		"91.108.4.0/16",
	)
	matcher.SetReverse(true)

	testCases := []struct {
		Input  string
		Output bool
	}{
		{
			Input:  "8.8.8.8",
			Output: false,
		},
		{
			Input:  "2001:cdba::3257:9652",
			Output: false,
		},
		{
			Input:  "91.108.255.254",
			Output: false,
		},
	}

	for _, test := range testCases {
		if v := matcher.Match(xnet.ParseAddress(test.Input).IP()); v != test.Output {
			t.Error("unexpected output: ", v, " for test case ", test)
		}
	}
}

func TestIPReverseMatcher2(t *testing.T) {
	matcher := buildIPMatcher(
		"8.8.8.8/32",
		"91.108.4.0/16",
		"fe80::", // Keep IPv6 family non-empty so reverse matching can evaluate IPv6 input.
	)
	matcher.SetReverse(true)

	testCases := []struct {
		Input  string
		Output bool
	}{
		{
			Input:  "8.8.8.8",
			Output: false,
		},
		{
			Input:  "2001:cdba::3257:9652",
			Output: true,
		},
		{
			Input:  "91.108.255.254",
			Output: false,
		},
	}

	for _, test := range testCases {
		if v := matcher.Match(xnet.ParseAddress(test.Input).IP()); v != test.Output {
			t.Error("unexpected output: ", v, " for test case ", test)
		}
	}
}

func TestIPCustomReverseMatcher(t *testing.T) {
	matcher := buildIPMatcher("!8.8.8.8/32")

	testCases := []struct {
		Input  string
		Output bool
	}{
		{
			Input:  "8.8.8.8",
			Output: false,
		},
		{
			Input:  "1.1.1.1",
			Output: true,
		},
		{
			Input:  "2001:cdba::3257:9652",
			Output: false,
		},
	}

	for _, test := range testCases {
		if v := matcher.Match(xnet.ParseAddress(test.Input).IP()); v != test.Output {
			t.Error("unexpected output: ", v, " for test case ", test)
		}
	}
}

func TestIPMatcherAnyMatchAndMatches(t *testing.T) {
	matcher := buildIPMatcher(
		"8.8.8.8/32",
		"2001:4860:4860::8888/128",
	)
	ip := func(raw string) net.IP {
		return xnet.ParseAddress(raw).IP()
	}

	if matcher.AnyMatch(nil) {
		t.Fatal("expect AnyMatch(nil) to be false")
	}

	if !matcher.AnyMatch([]net.IP{
		{},
		ip("1.1.1.1"),
		ip("8.8.8.8"),
	}) {
		t.Fatal("expect AnyMatch to ignore invalid IPs and return true when one valid IP matches")
	}

	if matcher.AnyMatch([]net.IP{
		ip("1.1.1.1"),
		ip("2001:db8::1"),
	}) {
		t.Fatal("expect AnyMatch to be false when no valid IP matches")
	}

	if !matcher.Matches([]net.IP{
		ip("8.8.8.8"),
		ip("2001:4860:4860::8888"),
	}) {
		t.Fatal("expect Matches to be true when all valid IPs match")
	}

	if matcher.Matches([]net.IP{
		ip("8.8.8.8"),
		ip("1.1.1.1"),
	}) {
		t.Fatal("expect Matches to be false when one valid IP does not match")
	}

	if matcher.Matches([]net.IP{
		ip("8.8.8.8"),
		{},
	}) {
		t.Fatal("expect Matches to be false when any IP is invalid")
	}
}

func TestIPMatcherFilterIPs(t *testing.T) {
	matcher := buildIPMatcher(
		"8.8.8.8/32",
		"91.108.4.0/16",
		"2001:4860:4860::8888/128",
	)
	ip := func(raw string) net.IP {
		return xnet.ParseAddress(raw).IP()
	}

	matched, unmatched := matcher.FilterIPs([]net.IP{
		{},
		ip("8.8.8.8"),
		ip("91.108.255.254"),
		ip("1.1.1.1"),
		ip("2001:4860:4860::8888"),
		ip("2001:db8::1"),
	})

	wantMatched := []string{
		"2001:4860:4860::8888",
		"8.8.8.8",
		"91.108.255.254",
	}
	slices.Sort(wantMatched)
	if v := sortIPStrings(matched); !reflect.DeepEqual(v, wantMatched) {
		t.Error("unexpected output: ", v, " want ", wantMatched)
	}

	wantUnmatched := []string{
		"1.1.1.1",
		"2001:db8::1",
	}
	slices.Sort(wantUnmatched)
	if v := sortIPStrings(unmatched); !reflect.DeepEqual(v, wantUnmatched) {
		t.Error("unexpected output: ", v, " want ", wantUnmatched)
	}
}

func TestIPMatcher4CN(t *testing.T) {
	t.Setenv("xray.location.asset", filepath.Join("..", "..", "resources"))

	matcher := buildIPMatcher("geoip:cn")

	if matcher.Match([]byte{8, 8, 8, 8}) {
		t.Error("expect CN geoip doesn't contain 8.8.8.8, but actually does")
	}
}

func TestIPMatcher6RU(t *testing.T) {
	t.Setenv("xray.location.asset", filepath.Join("..", "..", "resources"))

	matcher := buildIPMatcher("geoip:ru")

	if !matcher.Match(xnet.ParseAddress("2a02:6b8::feed:0ff").IP()) {
		t.Error("expect RU geoip contain 2a02:6b8::feed:0ff, but actually not")
	}
}

type strictUnmappedIPv4Matcher struct {
	target netip.Addr
}

func (*strictUnmappedIPv4Matcher) Match(net.IP) bool                       { return false }
func (*strictUnmappedIPv4Matcher) AnyMatch([]net.IP) bool                  { return false }
func (*strictUnmappedIPv4Matcher) Matches([]net.IP) bool                   { return false }
func (*strictUnmappedIPv4Matcher) FilterIPs([]net.IP) ([]net.IP, []net.IP) { return nil, nil }
func (*strictUnmappedIPv4Matcher) ToggleReverse()                          {}
func (*strictUnmappedIPv4Matcher) SetReverse(bool)                         {}

func (m *strictUnmappedIPv4Matcher) MatchAddr(ip netip.Addr) bool {
	return ip.IsValid() && ip.Is4() && ip == m.target
}

func buildRawOptimizedIPMatcher(t *testing.T, rawRules ...string) IPMatcher {
	t.Helper()
	rules, err := ParseIPRules(rawRules)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := buildOptimizedIPMatcher(newIPSetFactory(), rules)
	if err != nil {
		t.Fatal(err)
	}
	return matcher
}

func TestIPMatcherMatchAddrIPv4Mapped(t *testing.T) {
	mappedLoopback := netip.MustParseAddr("::ffff:127.0.0.1")
	mappedLoopbackWithZone := netip.MustParseAddr("::ffff:127.0.0.1%lo")
	mappedPrivate10 := netip.MustParseAddr("::ffff:10.1.2.3")
	mappedPublic := netip.MustParseAddr("::ffff:8.8.8.8")
	trueIPv6Loopback := netip.MustParseAddr("::1")
	trueIPv6Public := netip.MustParseAddr("2001:4860:4860::8888")
	var invalid netip.Addr

	// Unwrapped *HeuristicIPMatcher instances (bypassing DynamicIPMatcher so each
	// matcher's own unmapping is verified directly).
	rawSingleCIDR := buildRawOptimizedIPMatcher(t, "127.0.0.0/8")
	if _, ok := rawSingleCIDR.(*HeuristicIPMatcher); !ok {
		t.Fatalf("rawSingleCIDR type = %T, want *HeuristicIPMatcher", rawSingleCIDR)
	}
	rawSingleHost := buildRawOptimizedIPMatcher(t, "127.0.0.1/32")
	rawMultiCIDR := buildRawOptimizedIPMatcher(t, "10.0.0.0/8", "127.0.0.0/8", "::1/128")
	rawReverseCIDR := buildRawOptimizedIPMatcher(t, "!127.0.0.0/8")

	// Unwrapped *HeuristicMultiIPMatcher (mixed positive + negative rules).
	rawHeuristicMulti := buildRawOptimizedIPMatcher(t, "127.0.0.0/8", "!8.8.8.8/32")
	if _, ok := rawHeuristicMulti.(*HeuristicMultiIPMatcher); !ok {
		t.Fatalf("rawHeuristicMulti type = %T, want *HeuristicMultiIPMatcher", rawHeuristicMulti)
	}

	// Strict stub requiring its caller to unmap and validate before delegating.
	strictLoopback := &strictUnmappedIPv4Matcher{target: netip.MustParseAddr("127.0.0.1")}
	generalMultiStrict := &GeneralMultiIPMatcher{matchers: []IPMatcher{strictLoopback}}
	dynamicStrict := NewDynamicIPMatcher(nil, strictLoopback)

	// Built-in private IP matcher used by freedom defaultBlockPrivateRule.
	privateMatcher := GetPrivateIPMatcher()

	cases := []struct {
		name    string
		matcher IPMatcher
		addr    netip.Addr
		want    bool
	}{
		{"heuristic-single-cidr/mapped-loopback", rawSingleCIDR, mappedLoopback, true},
		{"heuristic-single-cidr/mapped-loopback-zone", rawSingleCIDR, mappedLoopbackWithZone, true},
		{"heuristic-single-cidr/mapped-public", rawSingleCIDR, mappedPublic, false},
		{"heuristic-single-cidr/true-ipv6", rawSingleCIDR, trueIPv6Loopback, false},
		{"heuristic-single-cidr/invalid", rawSingleCIDR, invalid, false},

		{"heuristic-single-host/mapped-loopback", rawSingleHost, mappedLoopback, true},
		{"heuristic-single-host/mapped-public", rawSingleHost, mappedPublic, false},

		{"heuristic-multi-cidr/mapped-loopback", rawMultiCIDR, mappedLoopback, true},
		{"heuristic-multi-cidr/mapped-private10", rawMultiCIDR, mappedPrivate10, true},
		{"heuristic-multi-cidr/mapped-public", rawMultiCIDR, mappedPublic, false},
		{"heuristic-multi-cidr/true-ipv6-loopback", rawMultiCIDR, trueIPv6Loopback, true},
		{"heuristic-multi-cidr/true-ipv6-public", rawMultiCIDR, trueIPv6Public, false},

		{"heuristic-reverse/mapped-loopback", rawReverseCIDR, mappedLoopback, false},
		{"heuristic-reverse/mapped-public", rawReverseCIDR, mappedPublic, true},
		{"heuristic-reverse/true-ipv6", rawReverseCIDR, trueIPv6Public, false},

		{"heuristic-multi/mapped-loopback", rawHeuristicMulti, mappedLoopback, true},
		{"heuristic-multi/mapped-loopback-zone", rawHeuristicMulti, mappedLoopbackWithZone, true},
		{"heuristic-multi/mapped-public-excluded-by-reverse", rawHeuristicMulti, mappedPublic, false},
		{"heuristic-multi/mapped-private10-matched-by-reverse", rawHeuristicMulti, mappedPrivate10, true},
		{"heuristic-multi/invalid", rawHeuristicMulti, invalid, false},

		{"general-multi-strict/mapped-loopback", generalMultiStrict, mappedLoopback, true},
		{"general-multi-strict/mapped-loopback-zone", generalMultiStrict, mappedLoopbackWithZone, true},
		{"general-multi-strict/mapped-public", generalMultiStrict, mappedPublic, false},
		{"general-multi-strict/invalid", generalMultiStrict, invalid, false},

		{"dynamic-strict/mapped-loopback", dynamicStrict, mappedLoopback, true},
		{"dynamic-strict/mapped-loopback-zone", dynamicStrict, mappedLoopbackWithZone, true},
		{"dynamic-strict/mapped-public", dynamicStrict, mappedPublic, false},
		{"dynamic-strict/invalid", dynamicStrict, invalid, false},

		{"private/mapped-loopback", privateMatcher, mappedLoopback, true},
		{"private/mapped-loopback-zone", privateMatcher, mappedLoopbackWithZone, true},
		{"private/mapped-private10", privateMatcher, mappedPrivate10, true},
		{"private/mapped-public", privateMatcher, mappedPublic, false},
		{"private/true-ipv6-loopback", privateMatcher, trueIPv6Loopback, true},
		{"private/true-ipv6-public", privateMatcher, trueIPv6Public, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.matcher.MatchAddr(tc.addr); got != tc.want {
				t.Fatalf("MatchAddr(%v) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}

func BenchmarkIPMatcher4CN(b *testing.B) {
	b.Setenv("xray.location.asset", filepath.Join("..", "..", "resources"))

	matcher := buildIPMatcher("geoip:cn")
	ip := net.IP{8, 8, 8, 8}

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_ = matcher.Match(ip)
	}
}

func BenchmarkIPMatcher6RU(b *testing.B) {
	b.Setenv("xray.location.asset", filepath.Join("..", "..", "resources"))

	matcher := buildIPMatcher("geoip:ru")
	ip := xnet.ParseAddress("2a02:6b8::feed:0ff").IP()

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_ = matcher.Match(ip)
	}
}
