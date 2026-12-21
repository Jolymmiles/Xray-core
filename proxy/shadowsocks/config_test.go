package shadowsocks_test

import (
	"crypto/rand"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/proxy/shadowsocks"
)

func TestAEADCipherUDP(t *testing.T) {
	rawAccount := &shadowsocks.Account{
		CipherType: shadowsocks.CipherType_AES_128_GCM,
		Password:   "test",
	}
	account, err := rawAccount.AsAccount()
	common.Must(err)

	cipher := account.(*shadowsocks.MemoryAccount).Cipher

	key := make([]byte, cipher.KeySize())
	common.Must2(rand.Read(key))

	payload := make([]byte, 1024)
	common.Must2(rand.Read(payload))

	b1 := buf.New()
	common.Must2(b1.ReadFullFrom(rand.Reader, cipher.IVSize()))
	common.Must2(b1.Write(payload))
	common.Must(cipher.EncodePacket(key, b1))

	common.Must(cipher.DecodePacket(key, b1))
	if diff := cmp.Diff(b1.Bytes(), payload); diff != "" {
		t.Error(diff)
	}
}

func TestAEADPacketTagCapacity(t *testing.T) {
	account, err := (&shadowsocks.Account{CipherType: shadowsocks.CipherType_AES_128_GCM, Password: "test"}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	cipher := account.(*shadowsocks.MemoryAccount).Cipher
	key := make([]byte, cipher.KeySize())
	const tagSize = 16
	b := buf.New()
	defer b.Release()
	clear(b.Extend(b.Cap() - (tagSize - 1)))
	if err := cipher.EncodePacket(key, b); err == nil || b.Available() != tagSize-1 {
		t.Fatalf("one byte short: err=%v, remaining=%d", err, b.Available())
	}
	b.Resize(0, b.Len()-1)
	if err := cipher.EncodePacket(key, b); err != nil || b.Available() != 0 {
		t.Fatalf("exact capacity: err=%v, remaining=%d", err, b.Available())
	}
}
