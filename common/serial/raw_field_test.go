package serial_test

import (
	"slices"
	"testing"

	. "github.com/xtls/xray-core/common/serial"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestRawFieldValues(t *testing.T) {
	var message []byte
	varint := func(field protowire.Number, value uint64) {
		message = protowire.AppendVarint(protowire.AppendTag(message, field, protowire.VarintType), value)
	}
	varint(6, 300)
	varint(5, 1)
	message = protowire.AppendString(protowire.AppendTag(message, 6, protowire.BytesType), "other type")
	varint(6, 2)

	values, err := RawFieldValues(message, 6, protowire.VarintType)
	if err != nil {
		t.Fatal(err)
	}
	var got []uint64
	for _, value := range values {
		v, n := protowire.ConsumeVarint(value)
		if n != len(value) {
			t.Fatalf("value %x holds more than one varint", value)
		}
		got = append(got, v)
	}
	if want := []uint64{300, 2}; !slices.Equal(got, want) {
		t.Fatalf("values of field 6 = %v, want %v", got, want)
	}
	for size := range message {
		// Cut anywhere, the message ends or fails, and never panics.
		_, _ = RawFieldValues(message[:size], 6, protowire.VarintType)
	}
	if _, err := RawFieldValues(message[:len(message)-1], 6, protowire.VarintType); err == nil {
		t.Fatal("a message without its last byte was accepted")
	}
}
