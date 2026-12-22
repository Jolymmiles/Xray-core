package shadowsocks_2022

import (
	"reflect"
	"testing"

	"lukechampine.com/blake3"
)

// Key derivation allocates blake3 hashers for every session, on UDP before
// the packet is authenticated. blake3 v1.5 grew the hasher from about 3 KiB to
// 18 KiB for inputs this repository never hashes (docs/FORK.md).
func TestKeyDerivationHasherStaysSmall(t *testing.T) {
	const limit = 4 << 10
	if size := reflect.TypeFor[blake3.Hasher]().Size(); size > limit {
		t.Fatalf("blake3.Hasher takes %d bytes, more than %d: every derived key allocates two", size, limit)
	}
}
