package buf

import "github.com/xtls/xray-core/common"

// Link is a utility for connecting between an inbound and an outbound proxy handler.
type Link struct {
	Reader Reader
	Writer Writer
}

// CancelWriter ends the writer of a link whose outbound was canceled, as by
// its idle timer. A writer that marks the end of a finished response on the
// wire (the VMess server's) implements Cancel and leaves that mark out; any
// other writer is closed.
func CancelWriter(writer Writer) {
	if w, ok := writer.(interface{ Cancel() }); ok {
		w.Cancel()
		return
	}
	common.Close(writer)
}
