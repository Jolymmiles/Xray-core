package encoding_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"strconv"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/vless"
	. "github.com/xtls/xray-core/proxy/vless/encoding"
)

func buildBinaryIPv6VLESSHeader(t testing.TB, command protocol.RequestCommand, flow string, port net.Port, rawIP [16]byte) []byte {
	t.Helper()
	var addonsBytes []byte
	if flow != "" {
		addonsBuf := buf.StackNew()
		defer addonsBuf.Release()
		if err := EncodeHeaderAddons(&addonsBuf, &Addons{Flow: flow}); err != nil {
			t.Fatal(err)
		}
		addonsBytes = append([]byte(nil), addonsBuf.Bytes()...)
	} else {
		addonsBytes = []byte{0}
	}

	user := behaviorUser(t)
	idBytes := user.Account.(*vless.MemoryAccount).ID.Bytes()

	wire := make([]byte, 0, 1+16+len(addonsBytes)+1+2+1+16)
	wire = append(wire, Version)
	wire = append(wire, idBytes...)
	wire = append(wire, addonsBytes...)
	wire = append(wire, byte(command))
	wire = binary.BigEndian.AppendUint16(wire, uint16(port))
	wire = append(wire, byte(protocol.AddressTypeIPv6))
	wire = append(wire, rawIP[:]...)
	return wire
}

func assertDecodedAddress(t *testing.T, addr net.Address, wantFamily net.AddressFamily, wantString string, wantAddr netip.Addr) {
	t.Helper()
	if addr == nil {
		t.Fatal("decoded address is nil")
	}
	if addr.Family() != wantFamily {
		t.Fatalf("Family() = %v, want %v (String=%q)", addr.Family(), wantFamily, addr.String())
	}
	if addr.String() != wantString {
		t.Fatalf("String() = %q, want %q", addr.String(), wantString)
	}
	gotNetIP, ok := net.AddressToNetIPAddr(addr)
	if !ok {
		t.Fatalf("AddressToNetIPAddr(%T) returned ok=false", addr)
	}
	if gotNetIP != wantAddr {
		t.Fatalf("AddressToNetIPAddr() = %v (is4=%v, is4in6=%v), want %v", gotNetIP, gotNetIP.Is4(), gotNetIP.Is4In6(), wantAddr)
	}
	if wantFamily == net.AddressFamilyIPv4 && len(addr.IP()) != 4 {
		t.Fatalf("len(IP()) = %d, want 4", len(addr.IP()))
	}
	if wantFamily == net.AddressFamilyIPv6 && len(addr.IP()) != 16 {
		t.Fatalf("len(IP()) = %d, want 16", len(addr.IP()))
	}
}

func TestDecodeRequestHeaderIPv4MappedIPv6NormalizesToIPv4(t *testing.T) {
	user := behaviorUser(t)
	validator := new(vless.MemoryValidator)
	if err := validator.Add(user); err != nil {
		t.Fatal(err)
	}

	mappedLoopback := [16]byte{10: 0xff, 11: 0xff, 12: 127, 13: 0, 14: 0, 15: 1}
	mappedTestNet := [16]byte{10: 0xff, 11: 0xff, 12: 192, 13: 0, 14: 2, 15: 9}
	trueLoopback6 := [16]byte{15: 1}
	trueDoc6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}
	// Non-mapped prefix differing in byte 10 (0x00 instead of 0xff) must stay IPv6.
	compatIPv4 := [16]byte{12: 127, 13: 0, 14: 0, 15: 1}

	addresses := []struct {
		name       string
		raw        [16]byte
		wantFamily net.AddressFamily
		wantString string
		wantAddr   netip.Addr
	}{
		{
			name:       "mapped-loopback",
			raw:        mappedLoopback,
			wantFamily: net.AddressFamilyIPv4,
			wantString: "127.0.0.1",
			wantAddr:   netip.MustParseAddr("127.0.0.1"),
		},
		{
			name:       "mapped-testnet",
			raw:        mappedTestNet,
			wantFamily: net.AddressFamilyIPv4,
			wantString: "192.0.2.9",
			wantAddr:   netip.MustParseAddr("192.0.2.9"),
		},
		{
			name:       "true-ipv6-loopback",
			raw:        trueLoopback6,
			wantFamily: net.AddressFamilyIPv6,
			wantString: "[::1]",
			wantAddr:   netip.MustParseAddr("::1"),
		},
		{
			name:       "true-ipv6-doc",
			raw:        trueDoc6,
			wantFamily: net.AddressFamilyIPv6,
			wantString: "[2001:db8::1]",
			wantAddr:   netip.MustParseAddr("2001:db8::1"),
		},
		{
			name:       "ipv4-compatible-stays-ipv6",
			raw:        compatIPv4,
			wantFamily: net.AddressFamilyIPv6,
			wantString: "[::7f00:1]",
			wantAddr:   netip.AddrFrom16(compatIPv4),
		},
	}

	commands := []struct {
		name    string
		command protocol.RequestCommand
	}{
		{name: "tcp", command: protocol.RequestCommandTCP},
		{name: "udp", command: protocol.RequestCommandUDP},
	}

	payload := []byte("first-payload-bytes")

	for _, cmd := range commands {
		for _, tc := range addresses {
			t.Run(cmd.name+"/"+tc.name, func(t *testing.T) {
				plainWire := buildBinaryIPv6VLESSHeader(t, cmd.command, "", 443, tc.raw)
				visionWire := buildBinaryIPv6VLESSHeader(t, cmd.command, vless.XRV, 443, tc.raw)

				t.Run("DecodeRequestHeaderFromFirst/plain", func(t *testing.T) {
					for _, allowFallback := range []bool{false, true} {
						first := buf.FromBytes(append(bytes.Clone(plainWire), payload...))
						storage := first.Bytes()
						reader := &buf.BufferedReader{
							Reader: buf.NewReader(bytes.NewReader(nil)),
							Buffer: buf.MultiBuffer{first},
						}
						_, request, _, fallback, err := DecodeRequestHeaderFromFirst(first, reader, validator, allowFallback)
						if err != nil {
							t.Fatal(err)
						}
						defer ReleaseRequestHeader(request)
						if fallback {
							t.Fatal("valid request classified as fallback")
						}
						// Mutate original first buffer to prove decoded address does not alias it.
						for i := range storage {
							storage[i] = 0xaa
						}
						assertDecodedAddress(t, request.Address, tc.wantFamily, tc.wantString, tc.wantAddr)
						if request.Command != cmd.command || request.Port != 443 {
							t.Fatalf("command=%v port=%v, want %v:443", request.Command, request.Port, cmd.command)
						}
						rest, err := io.ReadAll(reader)
						if err != nil {
							t.Fatal(err)
						}
						if len(rest) != len(payload) {
							t.Fatalf("remaining payload len = %d, want %d", len(rest), len(payload))
						}
					}
				})

				t.Run("DecodeRequestHeaderFromFirst/vision-addons", func(t *testing.T) {
					first := buf.FromBytes(append(bytes.Clone(visionWire), payload...))
					reader := &buf.BufferedReader{
						Reader: buf.NewReader(bytes.NewReader(nil)),
						Buffer: buf.MultiBuffer{first},
					}
					_, request, addons, fallback, err := DecodeRequestHeaderFromFirst(first, reader, validator, false)
					if err != nil {
						t.Fatal(err)
					}
					defer ReleaseRequestHeader(request)
					if fallback || addons.Flow != vless.XRV {
						t.Fatalf("fallback=%v flow=%q", fallback, addons.Flow)
					}
					assertDecodedAddress(t, request.Address, tc.wantFamily, tc.wantString, tc.wantAddr)
					rest, err := io.ReadAll(reader)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(rest, payload) {
						t.Fatalf("remaining payload = %q, want %q", rest, payload)
					}
				})

				t.Run("DecodeRequestHeader/reader-only", func(t *testing.T) {
					input := append(bytes.Clone(plainWire), payload...)
					reader := bytes.NewReader(input)
					_, request, _, fallback, err := DecodeRequestHeader(false, nil, reader, validator)
					if err != nil {
						t.Fatal(err)
					}
					defer ReleaseRequestHeader(request)
					if fallback {
						t.Fatal("valid request classified as fallback")
					}
					assertDecodedAddress(t, request.Address, tc.wantFamily, tc.wantString, tc.wantAddr)
					rest, err := io.ReadAll(reader)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(rest, payload) {
						t.Fatalf("remaining payload = %q, want %q", rest, payload)
					}
				})

				t.Run("DecodeRequestHeader/fragmented", func(t *testing.T) {
					for split := 17; split < len(plainWire); split++ {
						t.Run(strconv.Itoa(split), func(t *testing.T) {
							first := buf.FromBytes(bytes.Clone(plainWire[:split]))
							remaining := make([]byte, 0, len(plainWire)-split+len(payload))
							remaining = append(remaining, plainWire[split:]...)
							remaining = append(remaining, payload...)
							reader := &buf.BufferedReader{
								Reader: buf.NewReader(bytes.NewReader(remaining)),
								Buffer: buf.MultiBuffer{first},
							}
							_, request, _, fallback, err := DecodeRequestHeader(true, first, reader, validator)
							if err != nil {
								t.Fatal(err)
							}
							defer ReleaseRequestHeader(request)
							if fallback {
								t.Fatal("valid fragmented request classified as fallback")
							}
							assertDecodedAddress(t, request.Address, tc.wantFamily, tc.wantString, tc.wantAddr)
							rest, err := io.ReadAll(reader)
							if err != nil {
								t.Fatal(err)
							}
							if !bytes.Equal(rest, payload) {
								t.Fatalf("remaining payload = %q, want %q", rest, payload)
							}
						})
					}
				})
			})
		}
	}
}
