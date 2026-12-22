package serial

import "google.golang.org/protobuf/encoding/protowire"

// RawFieldValues returns the encoded values of every occurrence of a field in
// message, in order. With the unknown fields of a decoded message it finds
// what a peer or a saved config set in a field that the schema has removed.
func RawFieldValues(message []byte, field protowire.Number, kind protowire.Type) ([][]byte, error) {
	var values [][]byte
	for len(message) > 0 {
		n, k, tag := protowire.ConsumeTag(message)
		if tag < 0 {
			return nil, protowire.ParseError(tag)
		}
		message = message[tag:]
		size := protowire.ConsumeFieldValue(n, k, message)
		if size < 0 {
			return nil, protowire.ParseError(size)
		}
		if n == field && k == kind {
			values = append(values, message[:size])
		}
		message = message[size:]
	}
	return values, nil
}
