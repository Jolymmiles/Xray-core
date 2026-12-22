package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
)

func buildOutbound(t *testing.T, protocol, settings, extra string) error {
	t.Helper()
	config := new(OutboundDetourConfig)
	if err := json.Unmarshal([]byte(`{"protocol": "`+protocol+`", "settings": {`+settings+`}`+extra+`}`), config); err != nil {
		t.Fatal(err)
	}
	_, err := config.Build()
	return err
}

// Flat outbound settings name their server in "address". Left out, it would
// build as 0.0.0.0, which Linux dials as loopback.
func TestOutboundNeedsAServerAddress(t *testing.T) {
	const (
		tls       = `, "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "example.com"}}`
		hysteria  = `, "streamSettings": {"method": "hysteria", "hysteriaSettings": {"version": 2, "auth": "a"}, "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h3"]}}`
		masque    = `, "streamSettings": {"method": "masque", "security": "tls", "tlsSettings": {"serverName": "example.com"}}`
		vlessUser = `, "port": 443, ` + xdriveID
	)
	for _, test := range []struct{ name, protocol, settings, extra string }{
		{"vless", "vless", vlessUser + `, "encryption": "none"`, tls},
		{"vless reverse", "vless", vlessUser + `, "encryption": "none", "reverse": {"tag": "r"}`, tls},
		{"vless over xdrive", "vless", vlessUser + `, ` + xdriveEnc, `, ` + xdriveStream},
		{"vmess", "vmess", vlessUser, tls},
		{"trojan", "trojan", `, "port": 443, "password": "p"`, tls},
		{"shadowsocks", "shadowsocks", `, "port": 443, "method": "aes-128-gcm", "password": "p"`, ""},
		{"shadowsocks 2022", "shadowsocks", `, "port": 443, "method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA=="`, ""},
		{"socks", "socks", `, "port": 1080`, ""},
		{"http", "http", `, "port": 8080`, ""},
		{"masque", "masque", `, "port": 443`, masque},
		{"hysteria", "hysteria", `, "port": 443, "version": 2`, hysteria},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, address := range []string{`"level": 0`, `"address": null`, `"adress": "example.com"`} {
				err := buildOutbound(t, test.protocol, address+test.settings, test.extra)
				if err == nil || !strings.Contains(err.Error(), `"address" is not set`) {
					t.Errorf(`with %s: err = %v, want one that says "address" is not set`, address, err)
				}
			}
			for _, address := range []string{`"example.com"`, `"192.0.2.1"`, `"2001:db8::1"`, `"0.0.0.0"`} {
				if err := buildOutbound(t, test.protocol, `"address": `+address+test.settings, test.extra); err != nil {
					t.Errorf("with address %s: %v", address, err)
				}
			}
		})
	}
}

// These settings name no server, or name it elsewhere.
func TestOutboundWithoutAServerNeedsNoAddress(t *testing.T) {
	const key = `"secretKey": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="`
	for _, test := range []struct{ name, protocol, settings string }{
		{"freedom", "freedom", ``},
		{"freedom redirect to a port", "freedom", `"redirect": ":3366"`},
		{"freedom redirect", "freedom", `"redirect": "127.0.0.1:3366"`},
		{"blackhole", "blackhole", ``},
		{"dns", "dns", ``},
		{"loopback", "loopback", `"inboundTag": "in"`},
		{"wireguard", "wireguard", key + `, "peers": [{"publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "endpoint": "192.0.2.1:51820"}]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := buildOutbound(t, test.protocol, test.settings, ""); err != nil {
				t.Fatal(err)
			}
		})
	}
}
